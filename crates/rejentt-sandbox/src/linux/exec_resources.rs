//! Optional aggregate controls for an already-authorized native Linux session.
//! This owner never selects an executable, authorizes a request, or spawns a payload.
use super::cgroup::{cpu_usage_usec, OptionalCgroupControls, Supervisor};
use super::recovery::{ExecutionLease, HostLeaseError};
use crate::{
    CgroupMemoryEventEvidence, SandboxControl, SandboxEvidenceStatus, SandboxIsolationEvidence,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, AtomicU8, Ordering},
    Arc, Mutex,
};
use std::thread::JoinHandle;
use std::time::Duration;
use uuid::Uuid;

/// None means no additional controller for that resource, not an implicit zero/unlimited grant.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxExecResourceLimits {
    pub cpu_ms: Option<u64>,
    pub memory_bytes: Option<u64>,
    pub process_count: Option<u64>,
}

#[derive(Debug)]
pub struct LinuxExecResourceError {
    pub error: io::Error,
    pub recovery_hold: bool,
}

impl From<io::Error> for LinuxExecResourceError {
    fn from(error: io::Error) -> Self {
        Self {
            error,
            recovery_hold: false,
        }
    }
}

impl From<HostLeaseError> for LinuxExecResourceError {
    fn from(error: HostLeaseError) -> Self {
        match error {
            HostLeaseError::Unavailable(error) => error.into(),
            HostLeaseError::CleanupUnconfirmed(error) => Self {
                error,
                recovery_hold: true,
            },
        }
    }
}

#[derive(Clone, Default)]
pub struct LinuxExecBudgetOutcome {
    pub cpu_exceeded: bool,
    pub accounting_failed: bool,
    pub process_limit_observed: bool,
    pub memory: Option<CgroupMemoryEventEvidence>,
}

/// This file descriptor is inherited only across fork: the trusted child writes its own
/// membership before exec. CLOEXEC and the general launcher keep it out of the payload.
pub struct LinuxExecResourceGuard {
    limits: LinuxExecResourceLimits,
    inner: Mutex<Inner>,
    attached: AtomicBool,
    acknowledgement: Mutex<File>,
    stopped: Arc<AtomicBool>,
    cpu_state: Arc<AtomicU8>,
}
struct Inner {
    supervisor: Supervisor,
    lease: ExecutionLease,
    monitor: Option<JoinHandle<()>>,
    finish: Option<(bool, LinuxExecBudgetOutcome)>,
}

impl LinuxExecResourceGuard {
    pub fn prepare(
        id: Uuid,
        limits: LinuxExecResourceLimits,
        workspace: &File,
        command: &mut Command,
    ) -> Result<Self, LinuxExecResourceError> {
        Self::prepare_inner(id, limits, workspace, command, false)
    }

    /// A scoped host broker needs the same cleanup lease even without hard resource axes.
    pub fn prepare_managed_route(
        id: Uuid,
        limits: LinuxExecResourceLimits,
        workspace: &File,
        command: &mut Command,
    ) -> Result<Self, LinuxExecResourceError> {
        Self::prepare_inner(id, limits, workspace, command, true)
    }

    fn prepare_inner(
        id: Uuid,
        limits: LinuxExecResourceLimits,
        workspace: &File,
        command: &mut Command,
        managed_route: bool,
    ) -> Result<Self, LinuxExecResourceError> {
        if (!managed_route && limits == LinuxExecResourceLimits::default())
            || limits.memory_bytes == Some(0)
            || limits.process_count == Some(0)
            || limits.cpu_ms == Some(0)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid native aggregate limits",
            )
            .into());
        }
        let budget = limits
            .cpu_ms
            .map(|ms| {
                ms.checked_mul(1000).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "aggregate CPU budget overflow")
                })
            })
            .transpose()?;
        validate_workspace(workspace)?;
        let mut lease = ExecutionLease::acquire(id)?;
        let mut supervisor = Supervisor::create_optional(
            lease.unit(),
            OptionalCgroupControls {
                memory_bytes: limits.memory_bytes,
                processes: limits.process_count,
                cpu_budget_usec: budget,
                managed_route,
            },
        )
        .map_err(|error| LinuxExecResourceError {
            error,
            recovery_hold: lease.clear_if_confirmed_absent().is_err(),
        })?;
        let setup = (|| -> io::Result<_> {
            lease.record_group(supervisor.service_group())?;
            let group = supervisor.group().to_owned();
            let attach = OpenOptions::new()
                .write(true)
                .open(group.join("cgroup.procs"))?;
            // Duplicate above every general launcher's fixed dup2 destination.
            let attach = pin(&attach)?;
            let (reader, writer) = acknowledgement_pipe()?;
            let ack = pin(&writer)?;
            let state = Arc::new(AtomicU8::new(0));
            let admission = Arc::clone(&state);
            // SAFETY: lock-free byte-atomic load, async-signal-safe writes and
            // errno inspection only. Child sees the owner's state at fork;
            // the host monitor stays armed for a concurrent failure.
            // Command owns both close-on-exec descriptors until spawn returns.
            unsafe {
                command.pre_exec(move || {
                    check_budget_admission(&admission)?;
                    if libc::write(attach.as_raw_fd(), c"0".as_ptr().cast(), 1) != 1
                        || libc::write(ack.as_raw_fd(), c"1".as_ptr().cast(), 1) != 1
                    {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            if limits.memory_bytes.is_some() {
                supervisor.capture_memory_event_baseline();
            }
            let stopped = Arc::new(AtomicBool::new(false));
            let monitor = if let Some(budget) = budget {
                let unit = lease.unit().to_owned();
                // Pin the exact delegated kill control before arming. Reset
                // its offset for later revocations on this same descriptor.
                let mut kill = OpenOptions::new()
                    .write(true)
                    .open(group.join("cgroup.kill"))?;
                let stop = Arc::clone(&stopped);
                let result = Arc::clone(&state);
                Some(
                    std::thread::Builder::new()
                        .name("rejentt-cpu-budget".into())
                        .spawn(move || {
                            while !stop.load(Ordering::Acquire) {
                                if result.load(Ordering::Acquire) == 0 {
                                    let cause = match cpu_usage_usec(&group) {
                                        Ok(used) if used < budget => 0,
                                        Ok(_) => 1,
                                        Err(_) => 2,
                                    };
                                    if cause != 0 {
                                        result.store(cause, Ordering::Release);
                                    }
                                }
                                // Do not retire after killing the current
                                // members. A prepared payload or broker may
                                // still attach concurrently with this sample.
                                // Keep revocation armed until owner cleanup.
                                if result.load(Ordering::Acquire) != 0
                                    && !std::fs::read_to_string(group.join("cgroup.events"))
                                        .is_ok_and(|events| {
                                            events.lines().any(|line| line == "populated 0")
                                        })
                                    && kill
                                        .seek(SeekFrom::Start(0))
                                        .and_then(|_| kill.write_all(b"1"))
                                        .is_err()
                                {
                                    result.store(2, Ordering::Release);
                                    // The delegated controller can disappear. Use the same
                                    // manager-owned unit to stop all payload descendants.
                                    let _ = super::process::bounded_host(
                                        crate::host::host_command("/usr/bin/systemctl")
                                            .args(["--user", "stop", &unit]),
                                    );
                                }
                                std::thread::sleep(Duration::from_millis(10));
                            }
                        })?,
                )
            } else {
                None
            };
            Ok((reader, stopped, state, monitor))
        })();
        match setup {
            Ok((reader, stopped, cpu_state, monitor)) => Ok(Self {
                limits,
                inner: Mutex::new(Inner {
                    supervisor,
                    lease,
                    monitor,
                    finish: None,
                }),
                attached: AtomicBool::new(false),
                acknowledgement: Mutex::new(reader),
                stopped,
                cpu_state,
            }),
            Err(error) => {
                let clean = supervisor.clean() && lease.clear_after_cleanup().is_ok();
                Err(LinuxExecResourceError {
                    error,
                    recovery_hold: !clean,
                })
            }
        }
    }

    /// Build the pinned broker launch against this owner's exact live aggregate cgroup.
    pub fn prepare_route_broker(
        &self,
        route: &mut crate::LinuxNetworkRoute,
    ) -> io::Result<Command> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("native resource owner unavailable"))?;
        if inner.finish.is_some() {
            return Err(io::Error::other("native resource owner settled"));
        }
        check_budget_admission(&self.cpu_state)?;
        route.take_broker_command(inner.supervisor.group(), Arc::clone(&self.cpu_state))
    }

    /// Re-check the same aggregate CPU owner immediately before trusted route release.
    /// A concurrent post-check exhaustion remains covered by the sticky monitor.
    pub fn check_route_admission(&self) -> io::Result<()> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        check_budget_admission(&self.cpu_state)
    }

    /// Called by the existing process-session cleanup probe and on prelaunch error paths.
    pub fn finish(&self) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        if let Some((clean, outcome)) = inner.finish.clone() {
            if clean {
                return true;
            }
            // Retain the original accounting sample, but retry transient cleanup
            // failures without declaring the lease clean or reading a removed cgroup.
            let clean = inner.supervisor.clean() && inner.lease.clear_after_cleanup().is_ok();
            inner.finish = Some((clean, outcome));
            return clean;
        }
        self.stopped.store(true, Ordering::Release);
        if inner
            .monitor
            .take()
            .is_some_and(|handle| handle.join().is_err())
        {
            self.cpu_state.store(2, Ordering::Release);
        }
        // The payload may have exited between polls. Sample final aggregate CPU
        // time before removing the payload cgroup; never reinterpret a failed
        // sample as proof that the budget was respected.
        if let Some(budget) = self.limits.cpu_ms.and_then(|ms| ms.checked_mul(1000)) {
            if self.cpu_state.load(Ordering::Acquire) == 0 {
                self.cpu_state.store(
                    match cpu_usage_usec(inner.supervisor.group()) {
                        Ok(used) if used < budget => 0,
                        Ok(_) => 1,
                        Err(_) => 2,
                    },
                    Ordering::Release,
                );
            }
        }
        let mut events = Vec::new();
        if self.limits.process_count.is_some() {
            super::cgroup::record_cgroup_limit_events(inner.supervisor.group(), &mut events);
        }
        let outcome = LinuxExecBudgetOutcome {
            process_limit_observed: events.contains(&crate::SandboxResource::Processes),
            cpu_exceeded: self.cpu_state.load(Ordering::Acquire) == 1,
            accounting_failed: self.cpu_state.load(Ordering::Acquire) == 2,
            memory: self
                .limits
                .memory_bytes
                .map(|_| inner.supervisor.memory_event_evidence()),
        };
        let clean = inner.supervisor.clean() && inner.lease.clear_after_cleanup().is_ok();
        inner.finish = Some((clean, outcome));
        clean
    }

    pub fn outcome(&self) -> Option<LinuxExecBudgetOutcome> {
        self.inner
            .lock()
            .ok()?
            .finish
            .as_ref()
            .map(|(_, outcome)| outcome.clone())
    }

    pub fn record_evidence(&self, evidence: &mut SandboxIsolationEvidence) {
        self.record_live_evidence(evidence);
        if self
            .inner
            .lock()
            .ok()
            .is_some_and(|inner| inner.finish.as_ref().is_some_and(|(clean, _)| *clean))
        {
            evidence.set_status(
                SandboxControl::CgroupCleanup,
                SandboxEvidenceStatus::Applied,
            );
        }
    }

    /// Refresh acknowledged attachment without finalizing a running session.
    pub fn record_live_evidence(&self, evidence: &mut SandboxIsolationEvidence) {
        if !self.attached.load(Ordering::Acquire) {
            let mut byte = [0u8];
            if self
                .acknowledgement
                .lock()
                .ok()
                .is_some_and(|mut fd| fd.read(&mut byte).ok() == Some(1) && byte[0] == b'1')
            {
                self.attached.store(true, Ordering::Release);
            }
        }
        let status = if self.attached.load(Ordering::Acquire) {
            SandboxEvidenceStatus::Applied
        } else {
            SandboxEvidenceStatus::Requested
        };
        for (required, control) in [
            (self.limits.cpu_ms.is_some(), SandboxControl::CpuLimit),
            (
                self.limits.memory_bytes.is_some(),
                SandboxControl::SwapLimit,
            ),
            (
                self.limits.memory_bytes.is_some(),
                SandboxControl::MemoryLimit,
            ),
            (
                self.limits.process_count.is_some(),
                SandboxControl::ProcessLimit,
            ),
        ] {
            if required {
                let status = if control == SandboxControl::CpuLimit
                    && self.cpu_state.load(Ordering::Acquire) == 2
                {
                    SandboxEvidenceStatus::Unavailable
                } else {
                    status
                };
                evidence.set_status(control, status);
            }
        }
    }
}

pub(crate) fn check_budget_admission(state: &AtomicU8) -> io::Result<()> {
    if state.load(Ordering::Acquire) == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(libc::EPERM))
    }
}

impl Drop for LinuxExecResourceGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

fn pin(file: &File) -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::fcntl(
            file.as_raw_fd(),
            libc::F_DUPFD_CLOEXEC,
            crate::runner_contract::FIRST_PINNED_FD,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn acknowledgement_pipe() -> io::Result<(File, File)> {
    let mut fds = [-1; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) })
}

fn validate_workspace(workspace: &File) -> io::Result<()> {
    // Inspect the same pinned object that will be bound into the payload, not a
    // path which could have been replaced after the working directory was opened.
    let root = workspace.metadata()?;
    let resolved_workspace =
        std::fs::canonicalize(format!("/proc/self/fd/{}", workspace.as_raw_fd()))?;
    let uid = crate::host::effective_uid();
    let runtime = std::path::PathBuf::from(format!("/run/user/{uid}"));
    for sensitive in [runtime.as_path(), Path::new("/sys/fs/cgroup")] {
        let directory = File::open(sensitive)?;
        let resolved = std::fs::canonicalize(format!("/proc/self/fd/{}", directory.as_raw_fd()))?;
        // Disjoint siblings on one mount are allowed. An alternate mount of the
        // same filesystem may be a bind alias and is not assumed independent.
        // General workspace preparation already rejects nested mounts.
        let possible_alias = root.dev() == directory.metadata()?.dev()
            && mount_id(workspace)? != mount_id(&directory)?;
        if possible_alias
            || resolved_workspace.starts_with(&resolved)
            || resolved.starts_with(&resolved_workspace)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "writable workspace overlaps the host resource-control filesystem",
            ));
        }
    }
    Ok(())
}

fn mount_id(file: &File) -> io::Result<u64> {
    std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
        .ok_or_else(|| io::Error::other("workspace mount identity unavailable"))
}

#[cfg(test)]
mod late_attach_tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::time::Instant;

    struct FixtureDir(PathBuf);
    impl FixtureDir {
        fn new() -> Self {
            let directory =
                std::env::temp_dir().join(format!("rejentt-late-attach-{}", Uuid::new_v4()));
            std::fs::create_dir(&directory).unwrap();
            Self(directory)
        }
    }
    impl Drop for FixtureDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn marker_command(marker: &Path) -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "printf admitted > \"$1\"", "fixture"])
            .arg(marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }

    #[test]
    fn terminal_budget_fork_snapshot_denies_real_child_before_exec() {
        let fixture = FixtureDir::new();
        let marker = fixture.0.join("marker");
        for state in [0, 1, 2] {
            let mut command = marker_command(&marker);
            let admission = AtomicU8::new(state);
            // SAFETY: lock-free byte load and errno; no allocation or lock.
            unsafe {
                command.pre_exec(move || check_budget_admission(&admission));
            }
            match command.spawn() {
                Ok(mut child) => {
                    assert!(child.wait().unwrap().success());
                    assert_eq!(state, 0);
                    assert_eq!(std::fs::read(&marker).unwrap(), b"admitted");
                    std::fs::remove_file(&marker).unwrap();
                }
                Err(error) => {
                    assert_ne!(state, 0);
                    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
                    assert!(!marker.exists());
                }
            }
        }
    }

    #[test]
    fn scoped_broker_preexec_refuses_terminal_budget_before_membership_write() {
        let fixture = FixtureDir::new();
        let membership = fixture.0.join("cgroup.procs");
        let runner = crate::SandboxRunnerPin::from_open_file(
            File::open(std::env::current_exe().unwrap()).unwrap(),
        )
        .unwrap();
        for terminal in [1, 2] {
            std::fs::write(&membership, b"unchanged").unwrap();
            let state = Arc::new(AtomicU8::new(0));
            let mut broker = crate::managed_connect::build_broker_command(
                &runner,
                ["--version"],
                &fixture.0,
                Some(Arc::clone(&state)),
            )
            .unwrap();
            state.store(terminal, Ordering::Release);
            let denied = match broker.spawn() {
                Err(error) => error,
                Ok(mut child) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("broker was admitted after terminal CPU state");
                }
            };
            assert_eq!(denied.raw_os_error(), Some(libc::EPERM));
            assert_eq!(std::fs::read(&membership).unwrap(), b"unchanged");
        }
    }

    #[test]
    #[ignore = "requires provisioned non-root delegated systemd/cgroup v2 host"]
    fn real_native_budget_denies_payload_after_earlier_members_exhaust_cpu() {
        assert_eq!(std::env::var("REJENTT_REAL_SANDBOX").as_deref(), Ok("1"));
        assert_ne!(crate::host::effective_uid(), 0);
        let fixture = FixtureDir::new();
        let workspace = File::open(&fixture.0).unwrap();
        let marker = fixture.0.join("marker");
        // Positive control: same real trusted marker command can execute with
        // a fresh admitted budget, and the exact cgroup/lease cleanup succeeds.
        let mut positive = marker_command(&marker);
        let positive_guard = LinuxExecResourceGuard::prepare(
            Uuid::new_v4(),
            LinuxExecResourceLimits {
                cpu_ms: Some(1500),
                ..Default::default()
            },
            &workspace,
            &mut positive,
        )
        .unwrap();
        assert!(positive_guard.check_route_admission().is_ok());
        assert!(positive.status().unwrap().success());
        assert_eq!(std::fs::read(&marker).unwrap(), b"admitted");
        assert!(positive_guard.finish());
        let mut evidence = SandboxIsolationEvidence::new(None);
        positive_guard.record_evidence(&mut evidence);
        for control in [SandboxControl::CpuLimit, SandboxControl::CgroupCleanup] {
            assert!(evidence
                .controls()
                .iter()
                .any(|entry| entry.control == control
                    && entry.status == SandboxEvidenceStatus::Applied));
        }
        std::fs::remove_file(&marker).unwrap();

        // Prepare the late payload first, then admit only a fixture-owned
        // prior member to actually consume aggregate CPU in the exact cgroup.
        // The independent trusted fixture phase makes the existing
        // prepare-to-spawn race reproducible without changing host policy.
        let mut late = marker_command(&marker);
        let guard = LinuxExecResourceGuard::prepare(
            Uuid::new_v4(),
            LinuxExecResourceLimits {
                cpu_ms: Some(30),
                ..Default::default()
            },
            &workspace,
            &mut late,
        )
        .unwrap();
        let group = guard.inner.lock().unwrap().supervisor.group().to_owned();
        let spawn_member = || {
            let attach = OpenOptions::new()
                .write(true)
                .open(group.join("cgroup.procs"))
                .unwrap();
            let attach = pin(&attach).unwrap();
            let mut member = Command::new("/bin/sh");
            member
                .args(["-c", "while :; do :; done"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            // SAFETY: exact pinned delegated membership fd, one async-signal-safe write.
            // Fixture-only bypass of the fork state check to model a trusted
            // child forked just before a concurrent budget state change.
            unsafe {
                member.pre_exec(move || {
                    if libc::write(attach.as_raw_fd(), c"0".as_ptr().cast(), 1) == 1 {
                        Ok(())
                    } else {
                        Err(io::Error::last_os_error())
                    }
                });
            }
            member.spawn().expect("actual preflight cgroup member")
        };
        let await_revoked = |mut member: std::process::Child| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while member.try_wait().unwrap().is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if member.try_wait().unwrap().is_none() {
                let _ = member.kill();
                member.wait().unwrap();
                panic!("terminal aggregate CPU budget did not stop the cgroup member");
            }
        };
        await_revoked(spawn_member());
        assert_eq!(
            guard.cpu_state.load(Ordering::Acquire),
            1,
            "earlier member must exhaust CPU, not fail setup"
        );
        assert!(check_budget_admission(&guard.cpu_state).is_err());
        assert!(guard.check_route_admission().is_err());
        let denied = match late.spawn() {
            Err(error) => error,
            Ok(mut child) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("late payload was admitted after terminal sampled budget");
            }
        };
        assert_eq!(denied.raw_os_error(), Some(libc::EPERM));
        assert!(!marker.exists());
        // Actual delayed cgroup membership after the first kill models the
        // fork/attach race. The monitor must not have retired on the first
        // kill, and the fixture proves a new member is also revoked.
        await_revoked(spawn_member());
        assert!(guard.finish());
        assert!(guard.outcome().unwrap().cpu_exceeded);
        assert!(check_budget_admission(&guard.cpu_state).is_err());
    }
}
