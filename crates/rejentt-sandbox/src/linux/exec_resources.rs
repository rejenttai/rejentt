//! Optional aggregate controls for an already-authorized native Linux session.
//! This owner never selects an executable, authorizes a request, or spawns a payload.
use super::cgroup::{
    block_io_sample, cpu_usage_usec, BlockIoSample, OptionalCgroupControls, Supervisor,
};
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
use std::time::{Duration, Instant};
use uuid::Uuid;

/// None means no additional controller for that resource, not an implicit zero/unlimited grant.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxExecResourceLimits {
    pub cpu_ms: Option<u64>,
    pub memory_bytes: Option<u64>,
    pub process_count: Option<u64>,
    /// Sampled sum of kernel-accounted block read/write bytes, not logical
    /// filesystem I/O, disk usage, or an instantaneous throughput ceiling.
    pub block_io_bytes: Option<u64>,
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
    pub block_io_exceeded: bool,
    pub block_io_accounting_failed: bool,
    pub block_io_bytes_observed: Option<u64>,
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
    block_io_state: Arc<AtomicU8>,
    block_io_last: Arc<Mutex<BlockIoSample>>,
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
            || limits.block_io_bytes == Some(0)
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
                block_io_budget_bytes: limits.block_io_bytes,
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
            let cpu_state = Arc::new(AtomicU8::new(0));
            let io_state = Arc::new(AtomicU8::new(0));
            let preflight_cpu = Arc::clone(&cpu_state);
            let preflight_io = Arc::clone(&io_state);
            // SAFETY: only lock-free byte-atomic loads, async-signal-safe
            // writes and errno inspection occur in the child. Snapshot monitor
            // failure state at fork; the host monitor stays armed for a failure
            // that races this snapshot and actual attachment.
            // Command owns both close-on-exec descriptors until spawn returns.
            unsafe {
                command.pre_exec(move || {
                    check_budget_admission(&preflight_cpu, &preflight_io)?;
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
            let io_last = Arc::new(Mutex::new(BlockIoSample::default()));
            let io_budget = limits.block_io_bytes;
            if let Some(limit) = io_budget {
                // Re-read on the exact delegated group before admitting
                // either command or optional managed-route broker.
                if sample_block_io(&group, limit, &io_last) != 0 {
                    return Err(io::Error::other(
                        "required block I/O budget unavailable before launch",
                    ));
                }
            }
            let monitor = if budget.is_some() || io_budget.is_some() {
                let unit = lease.unit().to_owned();
                // Pin the exact delegated kill control before arming.
                let mut kill = OpenOptions::new()
                    .write(true)
                    .open(group.join("cgroup.kill"))?;
                let stop = Arc::clone(&stopped);
                let cpu_result = Arc::clone(&cpu_state);
                let io_result = Arc::clone(&io_state);
                let last = Arc::clone(&io_last);
                Some(
                    std::thread::Builder::new()
                        .name("rejentt-aggregate-budget".into())
                        .spawn(move || {
                            while !stop.load(Ordering::Acquire) {
                                let cpu_cause =
                                    budget.map_or(0, |budget| match cpu_usage_usec(&group) {
                                        Ok(used) if used < budget => 0,
                                        Ok(_) => 1,
                                        Err(_) => 2,
                                    });
                                let io_cause = io_budget
                                    .map_or(0, |budget| sample_block_io(&group, budget, &last));
                                if cpu_cause != 0 && cpu_result.load(Ordering::Acquire) == 0 {
                                    cpu_result.store(cpu_cause, Ordering::Release);
                                }
                                if io_cause != 0 && io_result.load(Ordering::Acquire) == 0 {
                                    io_result.store(io_cause, Ordering::Release);
                                }
                                // Terminal state is sticky: a failure can happen
                                // before a child (or broker) has attached. Never
                                // retire after killing an empty group: keep the
                                // monitor active until the owning cleanup starts.
                                let cpu_failed = cpu_result.load(Ordering::Acquire) != 0;
                                let io_failed = io_result.load(Ordering::Acquire) != 0;
                                if cpu_failed || io_failed {
                                    let empty =
                                        std::fs::read_to_string(group.join("cgroup.events"))
                                            .is_ok_and(|data| {
                                                data.lines().any(|line| line == "populated 0")
                                            });
                                    if !empty
                                        && kill
                                            .seek(SeekFrom::Start(0))
                                            .and_then(|_| kill.write_all(b"1"))
                                            .is_err()
                                    {
                                        if cpu_failed {
                                            cpu_result.store(2, Ordering::Release);
                                        }
                                        if io_failed {
                                            io_result.store(2, Ordering::Release);
                                        }
                                        // If the delegated controller disappears,
                                        // use the same manager-owned unit to stop
                                        // all descendants. The owner still settles
                                        // the lease and confirms actual cleanup.
                                        let _ = super::process::bounded_host(
                                            crate::host::host_command("/usr/bin/systemctl")
                                                .args(["--user", "stop", &unit]),
                                        );
                                    }
                                }
                                std::thread::sleep(Duration::from_millis(10));
                            }
                        })?,
                )
            } else {
                None
            };
            Ok((reader, stopped, cpu_state, io_state, io_last, monitor))
        })();
        match setup {
            Ok((reader, stopped, cpu_state, block_io_state, block_io_last, monitor)) => Ok(Self {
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
                block_io_state,
                block_io_last,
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
        check_budget_admission(&self.cpu_state, &self.block_io_state)?;
        let mut command = route.take_broker_command(inner.supervisor.group())?;
        let cpu = Arc::clone(&self.cpu_state);
        let block_io = Arc::clone(&self.block_io_state);
        // SAFETY: lock-free byte-atomic loads and errno error only.
        unsafe {
            command.pre_exec(move || check_budget_admission(&cpu, &block_io));
        }
        Ok(command)
    }

    /// Host rechecks together with its existing owner/grant before route ACK.
    pub fn admission_is_current(&self) -> bool {
        check_budget_admission(&self.cpu_state, &self.block_io_state).is_ok()
            && self
                .inner
                .lock()
                .ok()
                .is_some_and(|inner| inner.finish.is_none())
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
            if self.limits.cpu_ms.is_some() {
                self.cpu_state.store(2, Ordering::Release);
            }
            if self.limits.block_io_bytes.is_some() {
                self.block_io_state.store(2, Ordering::Release);
            }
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
        if let Some(budget) = self.limits.block_io_bytes {
            if self.block_io_state.load(Ordering::Acquire) == 0 {
                // Quiesce the exact payload/broker group before the final
                // sample. Never report a successful budget after a missing or
                // regressed sample. Deferred writeback is explicitly outside
                // the sampled kernel-accounted contract.
                let cause = if quiesce_for_block_io_sample(inner.supervisor.group()) {
                    sample_block_io(inner.supervisor.group(), budget, &self.block_io_last)
                } else {
                    2
                };
                self.block_io_state.store(cause, Ordering::Release);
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
            block_io_exceeded: self.block_io_state.load(Ordering::Acquire) == 1,
            block_io_accounting_failed: self.block_io_state.load(Ordering::Acquire) == 2,
            block_io_bytes_observed: self
                .limits
                .block_io_bytes
                .and_then(|_| self.block_io_last.lock().ok().map(|sample| sample.total)),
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
                self.limits.block_io_bytes.is_some(),
                SandboxControl::BlockIoBudget,
            ),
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
                let status = if (control == SandboxControl::CpuLimit
                    && self.cpu_state.load(Ordering::Acquire) == 2)
                    || (control == SandboxControl::BlockIoBudget
                        && self.block_io_state.load(Ordering::Acquire) == 2)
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

fn check_budget_admission(cpu: &AtomicU8, block_io: &AtomicU8) -> io::Result<()> {
    if cpu.load(Ordering::Acquire) == 0 && block_io.load(Ordering::Acquire) == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(libc::EPERM))
    }
}

// 0: below selected budget; 1: observed budget reached; 2: unverified
// accounting (including counter reset, disappearing device, or unreadable file).
fn sample_block_io(group: &Path, budget: u64, last: &Mutex<BlockIoSample>) -> u8 {
    let Ok(sample) = block_io_sample(group) else {
        return 2;
    };
    let Ok(mut previous) = last.lock() else {
        return 2;
    };
    if !sample.covers(&previous) {
        return 2;
    }
    let used = sample.total;
    *previous = sample;
    if used >= budget {
        1
    } else {
        0
    }
}

fn quiesce_for_block_io_sample(group: &Path) -> bool {
    let empty = || {
        std::fs::read_to_string(group.join("cgroup.events"))
            .is_ok_and(|data| data.lines().any(|line| line == "populated 0"))
    };
    if empty() {
        return true;
    }
    if std::fs::write(group.join("cgroup.kill"), b"1").is_err() {
        return false;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if empty() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    empty()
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
mod block_io_tests {
    use super::*;

    #[test]
    fn sampled_io_counts_every_device_and_rejects_regression_or_loss() {
        let root = std::env::temp_dir().join(format!("rejentt-io-sample-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let file = root.join("io.stat");
        let last = Mutex::new(BlockIoSample::default());
        std::fs::write(&file, "").unwrap();
        assert_eq!(sample_block_io(&root, 20, &last), 0);
        std::fs::write(&file, "8:0 rbytes=8 wbytes=4\n8:16 rbytes=1 wbytes=2\n").unwrap();
        assert_eq!(sample_block_io(&root, 20, &last), 0);
        assert_eq!(last.lock().unwrap().total, 15);
        std::fs::write(&file, "8:0 rbytes=8 wbytes=4\n8:16 rbytes=3 wbytes=5\n").unwrap();
        assert_eq!(sample_block_io(&root, 20, &last), 1);
        std::fs::write(&file, "8:0 rbytes=8 wbytes=4\n").unwrap();
        assert_eq!(sample_block_io(&root, 100, &last), 2);
        assert_eq!(last.lock().unwrap().total, 20);
        std::fs::remove_file(file).unwrap();
        assert_eq!(sample_block_io(&root, 100, &last), 2);
        std::fs::remove_dir(root).unwrap();
    }
}
