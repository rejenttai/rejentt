//! Required aggregate controls for a generic native Linux execution.
//!
//! Unlike the fixed profile supervisor, this path imposes only explicitly selected
//! host controls and has no synthetic execution deadline. systemd v254+ supports
//! DelegateSubgroup=, placing the trusted pipe keeper outside the payload cgroup.

use super::super::process::{bounded_host, reap, ManagedChild};
use super::{control_group_path, cpu_usage_usec};
use crate::host::host_command;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const KEEPER: &str = "keeper";
const PAYLOAD: &str = "payload";
const HOST_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::linux) struct OptionalCgroupControls {
    pub(in crate::linux) memory_bytes: Option<u64>,
    pub(in crate::linux) processes: Option<u64>,
    pub(in crate::linux) cpu_budget_usec: Option<u64>,
    pub(in crate::linux) managed_route: bool,
    pub(in crate::linux) block_io_budget_bytes: Option<u64>,
}

impl OptionalCgroupControls {
    fn validate(self) -> io::Result<()> {
        if self == Self::default()
            || self.memory_bytes == Some(0)
            || self.processes == Some(0)
            || self.cpu_budget_usec == Some(0)
            || self.block_io_budget_bytes == Some(0)
        {
            return Err(io::Error::other(
                "invalid required aggregate resource controls",
            ));
        }
        if let Some(bytes) = self.memory_bytes {
            memory_ceiling(bytes)?;
        }
        Ok(())
    }

    fn required_controllers(self) -> Vec<&'static str> {
        let mut required = Vec::new();
        // Aggregate CPU accounting is provided by cpu.stat even when the CPU
        // controller is not enabled. Do not impose a throughput quota.
        if self.memory_bytes.is_some() {
            required.push("memory");
        }
        if self.processes.is_some() {
            required.push("pids");
        }
        if self.block_io_budget_bytes.is_some() {
            required.push("io");
        }
        required
    }
}

fn memory_ceiling(bytes: u64) -> io::Result<u64> {
    // SAFETY: sysconf reads a process-independent native page size.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page = u64::try_from(page)
        .ok()
        .filter(|page| *page > 0)
        .ok_or_else(|| io::Error::other("native memory accounting page size unavailable"))?;
    let ceiling = bytes / page * page;
    if ceiling == 0 {
        return Err(io::Error::other(
            "required memory ceiling is smaller than a native page",
        ));
    }
    Ok(ceiling)
}

pub(super) struct OptionalSupervisor {
    pub(super) service_group: PathBuf,
    controls: OptionalCgroupControls,
    keeper_client: Option<ManagedChild>,
    writer: Option<ChildStdin>,
    keeper_pid: Option<u32>,
}

struct UnitState {
    group: PathBuf,
    main_pid: u32,
}

impl OptionalSupervisor {
    pub(super) fn new(controls: OptionalCgroupControls) -> io::Result<Self> {
        controls.validate()?;
        Ok(Self {
            service_group: PathBuf::new(),
            controls,
            keeper_client: None,
            writer: None,
            keeper_pid: None,
        })
    }

    pub(super) fn start(&mut self, unit: &str) -> io::Result<PathBuf> {
        let mut command = host_command("/usr/bin/systemd-run");
        append_unit_args(&mut command, unit);
        let mut client = ManagedChild::new(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        self.writer = client.child_mut()?.stdin.take();
        self.keeper_client = Some(client);
        let writer = self
            .writer
            .as_ref()
            .ok_or_else(|| io::Error::other("missing private keeper pipe"))?;
        verify_owner_writer(writer)?;

        let deadline = Instant::now() + HOST_WAIT;
        let state = loop {
            if self
                .keeper_client
                .as_mut()
                .expect("keeper client retained")
                .child_mut()?
                .try_wait()?
                .is_some()
            {
                return Err(io::Error::other(
                    "delegated resource keeper exited before setup",
                ));
            }
            if let Ok(state) = query_unit_state(unit) {
                break state;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other(
                    "delegated resource keeper did not become ready",
                ));
            }
            thread::sleep(Duration::from_millis(20));
        };
        self.service_group = state.group;
        self.keeper_pid = Some(state.main_pid);
        self.verify_keeper(unit)?;
        verify_attach_ancestry(&self.service_group)?;
        verify_writable(&self.service_group.join("cgroup.kill"))?;

        let required = self.controls.required_controllers();
        if !required.is_empty() {
            let available = fs::read_to_string(self.service_group.join("cgroup.controllers"))?;
            if required
                .iter()
                .any(|name| !available.split_whitespace().any(|c| c == *name))
            {
                return Err(io::Error::other(
                    "requested native cgroup controller unavailable",
                ));
            }
            let enable = required
                .iter()
                .map(|name| format!("+{name}"))
                .collect::<Vec<_>>()
                .join(" ");
            fs::write(self.service_group.join("cgroup.subtree_control"), enable)?;
            let enabled = fs::read_to_string(self.service_group.join("cgroup.subtree_control"))?;
            if required
                .iter()
                .any(|name| !enabled.split_whitespace().any(|c| c == *name))
            {
                return Err(io::Error::other("required cgroup controller not enabled"));
            }
        }

        let group = self.service_group.join(PAYLOAD);
        fs::create_dir(&group)?;
        if let Some(bytes) = self.controls.memory_bytes {
            fs::write(group.join("memory.max"), memory_ceiling(bytes)?.to_string())?;
            fs::write(group.join("memory.swap.max"), b"0")?;
        }
        if let Some(processes) = self.controls.processes {
            fs::write(group.join("pids.max"), processes.to_string())?;
        }
        self.verify(unit, &group)?;
        Ok(group)
    }

    fn verify_keeper(&self, unit: &str) -> io::Result<()> {
        let state = query_unit_state(unit)?;
        if state.group != self.service_group || Some(state.main_pid) != self.keeper_pid {
            return Err(io::Error::other("delegated service identity changed"));
        }
        let root_procs = fs::read_to_string(self.service_group.join("cgroup.procs"))?;
        let keeper = self.service_group.join(KEEPER);
        let keeper_procs = fs::read_to_string(keeper.join("cgroup.procs"))?;
        if !root_procs.trim().is_empty()
            || keeper_procs.split_whitespace().collect::<Vec<_>>() != [state.main_pid.to_string()]
        {
            return Err(io::Error::other(
                "resource keeper is not the only process in its subgroup",
            ));
        }
        let proc = PathBuf::from(format!("/proc/{}", state.main_pid));
        let membership = fs::read_to_string(proc.join("cgroup"))?;
        let actual = membership
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .map(Path::new)
            .ok_or_else(|| io::Error::other("keeper cgroup identity unavailable"))?;
        if control_group_path(actual)? != keeper {
            return Err(io::Error::other("resource keeper cgroup identity changed"));
        }
        let executable = fs::metadata(proc.join("exe"))?;
        let trusted_cat = fs::metadata("/usr/bin/cat")?;
        if (executable.dev(), executable.ino()) != (trusted_cat.dev(), trusted_cat.ino())
            || !trusted_cat.is_file()
            || trusted_cat.uid() != 0
            || trusted_cat.mode() & 0o022 != 0
            || trusted_cat.mode() & 0o111 == 0
        {
            return Err(io::Error::other("resource keeper executable not verified"));
        }
        let writer = self
            .writer
            .as_ref()
            .ok_or_else(|| io::Error::other("resource keeper pipe writer unavailable"))?;
        let owner = fs::metadata(format!("/proc/self/fd/{}", writer.as_raw_fd()))?;
        let stdin = fs::metadata(proc.join("fd/0"))?;
        let fdinfo = fs::read_to_string(proc.join("fdinfo/0"))?;
        let input_flags = fdinfo
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .and_then(|value| u32::from_str_radix(value.trim(), 8).ok());
        if !owner.file_type().is_fifo()
            || !stdin.file_type().is_fifo()
            || (owner.dev(), owner.ino()) != (stdin.dev(), stdin.ino())
            || !input_flags
                .is_some_and(|flags| flags & libc::O_ACCMODE as u32 == libc::O_RDONLY as u32)
        {
            return Err(io::Error::other(
                "resource keeper private EOF boundary not verified",
            ));
        }
        verify_owner_writer(writer)
    }

    pub(super) fn verify(&self, unit: &str, group: &Path) -> io::Result<()> {
        self.verify_keeper(unit)?;
        if group != self.service_group.join(PAYLOAD) {
            return Err(io::Error::other("invalid delegated payload group"));
        }
        verify_controls(group, self.controls)?;
        verify_attach_ancestry(group)?;
        verify_writable(&self.service_group.join("cgroup.kill"))
    }

    pub(super) fn clean(&mut self, unit: &str) -> bool {
        let payload = self.service_group.join(PAYLOAD);
        // Close the owner pipe even when the manager cannot be reached. The inert
        // keeper exits on EOF; KillMode=control-group revokes the entire service.
        drop(self.writer.take());
        if !self.service_group.as_os_str().is_empty()
            && matches!(self.service_group.try_exists(), Ok(true))
        {
            let _ = fs::write(self.service_group.join("cgroup.kill"), b"1");
        }
        let _ = bounded_host(host_command("/usr/bin/systemctl").args(["--user", "stop", unit]));
        let client_cleaned = self.keeper_client.take().is_none_or(|mut client| {
            client.child_mut().is_ok_and(|child| {
                if reap(child) {
                    return true;
                }
                let _ = child.kill();
                reap(child)
            })
        });
        let inactive = bounded_host(host_command("/usr/bin/systemctl").args([
            "--user",
            "show",
            unit,
            "--property=ActiveState",
            "--value",
        ]))
        .is_ok_and(|state| matches!(state.trim(), "inactive" | "failed"));
        if self.service_group.as_os_str().is_empty() {
            // Initial receipt still binds this exact unit and recovery handles
            // uncertainty when the manager does not acknowledge inactivity.
            return inactive && client_cleaned;
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match self.service_group.try_exists() {
                Ok(false) => return inactive && client_cleaned,
                Ok(true) => {}
                Err(_) => return false,
            }
            if group_is_empty(&self.service_group) {
                if matches!(payload.try_exists(), Ok(true)) && group_is_empty(&payload) {
                    let _ = fs::remove_dir(&payload);
                }
                if matches!(payload.try_exists(), Ok(false)) {
                    return inactive && client_cleaned;
                }
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn append_unit_args(command: &mut Command, unit: &str) {
    command.args([
        "--user",
        "--quiet",
        "--collect",
        "--pipe",
        "--wait",
        "--service-type=exec",
        "--unit",
        unit,
        "-p",
        "Delegate=yes",
        "-p",
        "DelegateSubgroup=keeper",
        "-p",
        "RuntimeMaxSec=infinity",
        "-p",
        "KillMode=control-group",
        "-p",
        "TimeoutStartSec=5",
        "-p",
        "TimeoutStopSec=1",
        "-p",
        "SendSIGKILL=yes",
        "-p",
        "Restart=no",
        "--",
        "/usr/bin/cat",
    ]);
}

fn query_unit_state(unit: &str) -> io::Result<UnitState> {
    let state = bounded_host(host_command("/usr/bin/systemctl").args([
        "--user",
        "show",
        unit,
        "--property=LoadState,ActiveState,ControlGroup,MainPID,RuntimeMaxUSec,KillMode,Delegate,DelegateSubgroup,Restart,SendSIGKILL",
    ]))?;
    let field = |name: &str| {
        state.lines().find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key == name).then_some(value)
        })
    };
    if field("LoadState") != Some("loaded")
        || field("ActiveState") != Some("active")
        || field("RuntimeMaxUSec") != Some("infinity")
        || field("KillMode") != Some("control-group")
        || field("Delegate") != Some("yes")
        || field("DelegateSubgroup") != Some(KEEPER)
        || field("Restart") != Some("no")
        || field("SendSIGKILL") != Some("yes")
    {
        return Err(io::Error::other(
            "required delegated unit state unavailable",
        ));
    }
    let group = field("ControlGroup")
        .map(Path::new)
        .ok_or_else(|| io::Error::other("delegated unit group unavailable"))?;
    let group = control_group_path(group)?;
    if group.file_name().and_then(|name| name.to_str()) != Some(unit)
        || fs::canonicalize(&group)? != group
    {
        return Err(io::Error::other("invalid delegated unit group identity"));
    }
    let main_pid = field("MainPID")
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|pid| *pid > 0)
        .ok_or_else(|| io::Error::other("delegated unit keeper unavailable"))?;
    Ok(UnitState { group, main_pid })
}

fn verify_owner_writer(writer: &ChildStdin) -> io::Result<()> {
    let fd = writer.as_raw_fd();
    // SAFETY: the borrowed pipe writer remains live; F_GETFD/F_GETFL take
    // no pointer and query only descriptor flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    let mode = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || mode < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::FD_CLOEXEC == 0 || mode & libc::O_ACCMODE != libc::O_WRONLY {
        return Err(io::Error::other(
            "resource keeper writer must be host-only close-on-exec",
        ));
    }
    Ok(())
}

fn verify_attach_ancestry(group: &Path) -> io::Result<()> {
    let membership = fs::read_to_string("/proc/thread-self/cgroup")?;
    let relative = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(|| io::Error::other("cgroup v2 membership unavailable"))?;
    let current = control_group_path(Path::new(relative))?;
    let common = group
        .ancestors()
        .find(|ancestor| current.starts_with(ancestor))
        .ok_or_else(|| io::Error::other("cgroup attachment ancestry unavailable"))?;
    verify_writable(&common.join("cgroup.procs")).map_err(|_| {
        io::Error::other("caller must run inside a writable delegated user-manager cgroup subtree")
    })
}

fn verify_writable(path: &Path) -> io::Result<()> {
    OpenOptions::new().write(true).open(path)?;
    Ok(())
}

fn group_is_empty(group: &Path) -> bool {
    fs::read_to_string(group.join("cgroup.events"))
        .is_ok_and(|state| state.lines().any(|line| line == "populated 0"))
}

fn verify_ceiling(path: &Path, requested: u64) -> io::Result<()> {
    let effective = fs::read_to_string(path)?.trim().parse::<u64>().ok();
    if !effective.is_some_and(|value| value > 0 && value <= requested) {
        return Err(io::Error::other(
            "required native cgroup ceiling not verified",
        ));
    }
    Ok(())
}

fn verify_controls(group: &Path, controls: OptionalCgroupControls) -> io::Result<()> {
    if !group_is_empty(group)
        || !fs::read_to_string(group.join("cgroup.procs"))?
            .trim()
            .is_empty()
    {
        return Err(io::Error::other(
            "delegated payload group not empty before admission",
        ));
    }
    if let Some(bytes) = controls.memory_bytes {
        verify_ceiling(&group.join("memory.max"), memory_ceiling(bytes)?)?;
        if fs::read_to_string(group.join("memory.swap.max"))?.trim() != "0" {
            return Err(io::Error::other(
                "required memory swap ceiling not verified",
            ));
        }
    }
    if let Some(processes) = controls.processes {
        verify_ceiling(&group.join("pids.max"), processes)?;
    }
    if controls.cpu_budget_usec.is_some() {
        cpu_usage_usec(group)?;
    }
    if controls.block_io_budget_bytes.is_some() {
        super::block_io_sample(group)?;
    }
    verify_writable(&group.join("cgroup.procs"))?;
    verify_writable(&group.join("cgroup.kill"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_only_route_requires_no_unselected_resource_controller() {
        assert!(OptionalCgroupControls::default().validate().is_err());
        let controls = OptionalCgroupControls {
            managed_route: true,
            ..Default::default()
        };
        assert!(controls.validate().is_ok());
        assert!(controls.required_controllers().is_empty());
    }

    #[test]
    fn optional_service_keeper_has_no_implicit_runtime_or_resource_ceiling() {
        let mut command = Command::new("systemd-run");
        append_unit_args(&mut command, "rejentt-exec-test.service");
        let args = command
            .get_args()
            .map(|arg| arg.to_string_lossy())
            .collect::<Vec<_>>();
        for required in [
            "--pipe",
            "--wait",
            "--service-type=exec",
            "DelegateSubgroup=keeper",
            "KillMode=control-group",
            "RuntimeMaxSec=infinity",
            "/usr/bin/cat",
        ] {
            assert!(args.iter().any(|arg| arg == required));
        }
        for absent in ["MemoryMax=", "TasksMax=", "CPUQuota="] {
            assert!(!args.iter().any(|arg| arg.starts_with(absent)));
        }
    }

    #[test]
    fn private_writer_is_close_on_exec_and_eof_releases_inert_keeper() {
        // This exercises the actual pipe primitive only, not the systemd or cgroup
        // path. The latter still requires native delegated-host qualification.
        let mut command = host_command("/usr/bin/cat");
        let mut child = ManagedChild::new(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let child = child.child_mut().unwrap();
        let writer = child.stdin.take().unwrap();
        verify_owner_writer(&writer).unwrap();
        let owner = fs::metadata(format!("/proc/self/fd/{}", writer.as_raw_fd())).unwrap();
        let stdin = fs::metadata(format!("/proc/{}/fd/0", child.id())).unwrap();
        assert!(owner.file_type().is_fifo());
        assert_eq!((owner.dev(), owner.ino()), (stdin.dev(), stdin.ino()));
        assert!(child.try_wait().unwrap().is_none());
        drop(writer);
        assert!(reap(child));
        assert!(child.try_wait().unwrap().unwrap().success());
    }

    #[test]
    fn independent_controls_require_only_selected_native_evidence() {
        let root =
            std::env::temp_dir().join(format!("rejentt-optional-cgroup-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        for (name, value) in [
            ("cgroup.events", "populated 0\n"),
            ("cgroup.procs", ""),
            ("cgroup.kill", ""),
        ] {
            fs::write(root.join(name), value).unwrap();
        }
        let cpu = OptionalCgroupControls {
            cpu_budget_usec: Some(100),
            ..Default::default()
        };
        assert!(cpu.required_controllers().is_empty());
        assert!(verify_controls(&root, cpu).is_err());
        fs::write(root.join("cpu.stat"), "usage_usec 0\n").unwrap();
        assert!(verify_controls(&root, cpu).is_ok());
        let pids = OptionalCgroupControls {
            processes: Some(3),
            ..Default::default()
        };
        assert_eq!(pids.required_controllers(), ["pids"]);
        assert!(verify_controls(&root, pids).is_err());
        for (value, works) in [
            ("max", false),
            ("4", false),
            ("0", false),
            ("3", true),
            ("2", true),
        ] {
            fs::write(root.join("pids.max"), value).unwrap();
            assert_eq!(verify_controls(&root, pids).is_ok(), works);
        }
        let io = OptionalCgroupControls {
            block_io_budget_bytes: Some(4096),
            ..Default::default()
        };
        assert_eq!(io.required_controllers(), ["io"]);
        assert!(verify_controls(&root, io).is_err());
        fs::write(root.join("io.stat"), "").unwrap();
        assert!(verify_controls(&root, io).is_ok());
        fs::write(root.join("io.stat"), "8:0 rbytes=1").unwrap();
        assert!(verify_controls(&root, io).is_err());
        let page = memory_ceiling(65_536).unwrap();
        let mem = OptionalCgroupControls {
            memory_bytes: Some(page),
            ..Default::default()
        };
        assert_eq!(mem.required_controllers(), ["memory"]);
        fs::write(root.join("memory.max"), page.to_string()).unwrap();
        assert!(verify_controls(&root, mem).is_err());
        fs::write(root.join("memory.swap.max"), "0").unwrap();
        assert!(verify_controls(&root, mem).is_ok());
        fs::write(root.join("memory.swap.max"), "max").unwrap();
        assert!(verify_controls(&root, mem).is_err());
        fs::write(root.join("cgroup.events"), "populated 1\n").unwrap();
        assert!(verify_controls(&root, pids).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
