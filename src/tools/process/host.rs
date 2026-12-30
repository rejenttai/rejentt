//! Process request validation and operating-system execution adapters for TaskSession.
//!
//! TaskSession owns authorization and selects managed native sandbox, an explicitly selected
//! caller-owned external sandbox, or Full Access host execution. Native isolation is assembled by
//! the platform adapters and `rejentt-sandbox`; this module does not independently grant it.
//! Direct argv remains literal. Shell text is accepted only through the separate shell request
//! and reaches any selected executor only through TaskSession's task-bound authorization.

mod command_safety;
#[cfg(target_os = "linux")]
mod linux_network_route;
#[cfg(all(test, target_os = "linux"))]
mod linux_resource_tests;
#[cfg(target_os = "linux")]
mod linux_spawn_parent;
#[cfg(target_os = "linux")]
use linux_network_route::{reap_scoped_broker, settle_scoped_broker, LinuxRouteLaunch};
mod shell;
#[cfg(windows)]
mod windows;
#[cfg(target_os = "windows")]
pub(crate) use windows::{
    run_sandboxed_exec_command_observed, run_sandboxed_exec_command_with_session,
};

use crate::contracts::process_execution::{ProcessOutcome, ProcessResult};
use crate::tools::permission_policy::ProcessResourcePolicy;
#[cfg(target_os = "linux")]
use rejentt_sandbox::LinuxExecReadOnlyPath;
#[cfg(unix)]
use rejentt_sandbox::{ProcessOutputDelivery, ProcessOutputStream};
use rejentt_sandbox::{ProcessOutputObserver, SpawnAuthorizationGate};
#[cfg(unix)]
use rejentt_sandbox::{SpawnAction, SpawnGateError};
#[cfg(target_os = "linux")]
use std::ffi::OsStr;
use std::io;
#[cfg(unix)]
use std::io::Read;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::Command;
#[cfg(unix)]
use std::process::{Child, ExitStatus, Stdio};
use std::sync::atomic::AtomicBool;
#[cfg(unix)]
use std::sync::atomic::AtomicI32;
#[cfg(unix)]
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

const HOST_EXEC_OUTPUT_LIMIT: usize = 1024 * 1024;
const SESSION_CAPACITY_DIAGNOSTIC: &str =
    "process session admission unavailable while registry or cleanup state is unresolved";

/// Product-owned authorization and workspace revision state transferred to a
/// yielded process session at its final spawn boundary.
#[cfg(target_os = "linux")]
type NetworkAcknowledgement =
    Box<dyn FnMut(&mut dyn FnMut() -> io::Result<()>) -> Result<(), SpawnGateError>>;

pub(crate) struct ProcessSessionLaunch<'a, 'hook> {
    #[cfg(target_os = "linux")]
    pub network_acknowledgement: Option<NetworkAcknowledgement>,
    #[cfg(target_os = "linux")]
    pub network_dns_authorization: Option<NetworkAcknowledgement>,
    /// Optional host callback is borrowed only until this initial poll completes.
    pub owner_wait: Option<&'hook mut (dyn FnMut() -> std::ops::ControlFlow<()> + 'hook)>,
    pub registry: &'a super::ProcessSessionRegistry,
    pub owner: super::ProcessSessionOwner,
    pub yield_time: Duration,
    pub max_output_tokens: Option<usize>,
    pub cleanup_barrier: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    pub finalizer: Option<super::ProcessSessionFinalizer>,
    pub sandbox_evidence: Option<rejentt_sandbox::SandboxIsolationEvidence>,
    pub guard: Option<Box<dyn Send>>,
}

struct ProcessExecutionLaunch<'a, 'hook> {
    #[cfg(windows)]
    job_limits: windows::JobLimits,
    profile: crate::ProcessExecutionProfile,
    session: Option<ProcessSessionLaunch<'a, 'hook>>,
}

#[cfg(any(not(windows), test))]
fn command_resource_limits(
    request: &HostProcessRequest,
    resources: ProcessResourcePolicy,
    output_ceiling: usize,
) -> Result<(Option<Duration>, usize), &'static str> {
    let (wall, output, _) = resources.resolve(
        request.wall_limit(),
        output_ceiling,
        crate::tools::permission_policy::ProcessResourceSupport::default(),
    )?;
    Ok((wall, output))
}
#[cfg(unix)]
const MAX_PIPE_DRAIN_READS_PER_POLL: usize = 8;
#[cfg(unix)]
const POLL_INTERVAL: Duration = Duration::from_millis(10);
#[cfg(unix)]
const CLEANUP_WAIT: Duration = Duration::from_millis(500);

/// A direct-argv or shell-command request for the Full Access host supervisor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostProcessRequest {
    invocation: HostProcessInvocation,
    working_directory: Option<PathBuf>,
    timeout_ms: Option<u64>,
    yield_time_ms: u64,
    max_output_tokens: Option<usize>,
    tty: bool,
    contract: HostProcessContract,
}

/// A host-owned execution contract layered over the shared process request and authorization
/// path. Model-created requests always use the general contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostProcessContract {
    General,
    BoundedGitStatusV1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum HostProcessInvocation {
    DirectArgv {
        executable: String,
        arguments: Vec<String>,
    },
    ShellCommand {
        command: String,
        shell: Option<String>,
        login: Option<bool>,
    },
}

impl HostProcessRequest {
    /// Validates direct argv and the unconfined host working directory.
    pub fn new(
        executable: String,
        arguments: Vec<String>,
        working_directory: String,
    ) -> Result<Self, &'static str> {
        if executable.trim().is_empty() || executable.chars().any(char::is_control) {
            return Err("executable must be a nonempty string without control characters");
        }
        if arguments
            .iter()
            .any(|argument| argument.chars().any(char::is_control))
        {
            return Err("argv must not contain control characters");
        }
        if working_directory.trim().is_empty() || working_directory.chars().any(char::is_control) {
            return Err(
                "working_directory must be a nonempty host path without control characters",
            );
        }
        Ok(Self {
            invocation: HostProcessInvocation::DirectArgv {
                executable,
                arguments,
            },
            working_directory: Some(PathBuf::from(working_directory)),
            timeout_ms: None,
            yield_time_ms: 10_000,
            max_output_tokens: None,
            tty: false,
            contract: HostProcessContract::General,
        })
    }

    /// Validate a shell command using the pinned Codex shell-selection and argument convention.
    /// The shell path selects a supported shell type; it is not executed as a model-supplied path.
    pub fn new_shell(
        command: String,
        working_directory: Option<String>,
        shell: Option<String>,
        login: Option<bool>,
    ) -> Result<Self, &'static str> {
        if command.contains('\0') {
            return Err("cmd must not contain NUL bytes");
        }
        if shell.as_ref().is_some_and(|shell| shell.contains('\0')) {
            return Err("shell must not contain NUL bytes");
        }
        let working_directory =
            working_directory.filter(|working_directory| !working_directory.is_empty());
        if working_directory
            .as_ref()
            .is_some_and(|working_directory| working_directory.contains('\0'))
        {
            return Err("workdir must not contain NUL bytes");
        }
        Ok(Self {
            invocation: HostProcessInvocation::ShellCommand {
                command,
                shell,
                login,
            },
            working_directory: working_directory.map(PathBuf::from),
            timeout_ms: None,
            yield_time_ms: 10_000,
            max_output_tokens: None,
            tty: false,
            contract: HostProcessContract::General,
        })
    }

    /// Validate direct argv for the shared `exec_command` contract without shell parsing.
    pub fn new_direct_argv(
        executable: String,
        arguments: Vec<String>,
        working_directory: Option<String>,
    ) -> Result<Self, &'static str> {
        if executable.trim().is_empty() || executable.chars().any(char::is_control) {
            return Err("executable must be a nonempty string without control characters");
        }
        if executable.contains('\0') || arguments.iter().any(|argument| argument.contains('\0')) {
            return Err("argv and executable must not contain NUL bytes");
        }
        let working_directory =
            working_directory.filter(|working_directory| !working_directory.is_empty());
        if working_directory
            .as_ref()
            .is_some_and(|working_directory| working_directory.contains('\0'))
        {
            return Err("workdir must not contain NUL bytes");
        }
        Ok(Self {
            invocation: HostProcessInvocation::DirectArgv {
                executable,
                arguments,
            },
            working_directory: working_directory.map(PathBuf::from),
            timeout_ms: None,
            yield_time_ms: 10_000,
            max_output_tokens: None,
            tty: false,
            contract: HostProcessContract::General,
        })
    }

    /// Build the fixed, host-owned Git status request. This request is still authorized and
    /// supervised by TaskSession's shared process path; its native contract remains explicit
    /// while generic exec backends lack equivalent CPU, memory, and process-count enforcement.
    pub(crate) fn bounded_git_status() -> Self {
        Self {
            invocation: HostProcessInvocation::DirectArgv {
                executable: "/usr/bin/git".into(),
                arguments: rejentt_sandbox::runner_contract::GIT_STATUS_ARGUMENTS
                    .iter()
                    .map(|argument| (*argument).to_owned())
                    .collect(),
            },
            working_directory: Some(PathBuf::from(".")),
            timeout_ms: Some(5_000),
            yield_time_ms: 10_000,
            max_output_tokens: None,
            tty: false,
            contract: HostProcessContract::BoundedGitStatusV1,
        }
    }

    pub(crate) fn is_bounded_git_status(&self) -> bool {
        self.contract == HostProcessContract::BoundedGitStatusV1
    }

    /// Select a Codex-compatible per-command wall timeout. `None` leaves the caller's
    /// execution-lifetime default in force.
    pub(crate) fn with_timeout_ms(mut self, timeout_ms: Option<u64>) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub(crate) fn with_tty(mut self, tty: bool) -> Self {
        self.tty = tty;
        self
    }

    pub(crate) fn with_yield_time_ms(mut self, yield_time_ms: u64) -> Self {
        self.yield_time_ms = yield_time_ms;
        self
    }

    pub(crate) fn with_max_output_tokens(mut self, max_output_tokens: Option<usize>) -> Self {
        self.max_output_tokens = max_output_tokens;
        self
    }

    #[cfg(test)]
    pub(crate) const fn timeout_ms(&self) -> Option<u64> {
        self.timeout_ms
    }

    pub(crate) const fn yield_time_ms(&self) -> u64 {
        self.yield_time_ms
    }

    pub(crate) const fn max_output_tokens(&self) -> Option<usize> {
        self.max_output_tokens
    }

    fn wall_limit(&self) -> Option<Duration> {
        self.timeout_ms.map(Duration::from_millis)
    }

    /// Return the complete command intent for a local approval surface.
    /// Callers must not log or forward this value to a model or remote service.
    pub fn approval_summary(&self) -> String {
        let invocation = match &self.invocation {
            HostProcessInvocation::DirectArgv {
                executable,
                arguments,
            } => format!(
                "argv: {:?}",
                std::iter::once(executable)
                    .chain(arguments)
                    .collect::<Vec<_>>()
            ),
            HostProcessInvocation::ShellCommand {
                command,
                shell,
                login,
            } => format!(
                "shell: {}; login: {}; command: {:?}",
                shell.as_deref().unwrap_or("default"),
                login.unwrap_or(true),
                command
            ),
        };
        let terminal = if self.tty {
            "; terminal output: PTY"
        } else {
            ""
        };
        format!(
            "{invocation}; workdir: {:?}{terminal}",
            self.working_directory
                .as_deref()
                .unwrap_or_else(|| std::path::Path::new("workspace"))
        )
    }

    #[cfg(test)]
    pub(crate) fn executable(&self) -> &str {
        match &self.invocation {
            HostProcessInvocation::DirectArgv { executable, .. } => executable,
            HostProcessInvocation::ShellCommand { .. } => "",
        }
    }

    #[cfg(test)]
    pub(crate) fn arguments(&self) -> &[String] {
        match &self.invocation {
            HostProcessInvocation::DirectArgv { arguments, .. } => arguments,
            HostProcessInvocation::ShellCommand { .. } => &[],
        }
    }

    pub(crate) fn resolve_working_directory(&self, workspace_root: &std::path::Path) -> Self {
        let mut request = self.clone();
        request.working_directory = Some(match self.working_directory.as_deref() {
            Some(path) if path.is_absolute() => path.to_path_buf(),
            Some(path) => workspace_root.join(path),
            None => workspace_root.to_path_buf(),
        });
        request
    }

    fn command(&self) -> io::Result<Command> {
        match &self.invocation {
            HostProcessInvocation::DirectArgv {
                executable,
                arguments,
            } => {
                let mut command = Command::new(executable);
                command.args(arguments);
                Ok(command)
            }
            HostProcessInvocation::ShellCommand {
                command,
                shell,
                login,
            } => shell::command(shell.as_deref(), command, login.unwrap_or(true)),
        }
    }

    /// Return the exact argv shape used by the selected host command runner for Codex's
    /// command-safety classifier. If the platform command cannot be represented as UTF-8, the
    /// caller treats it as unclassified and requires approval.
    pub(crate) fn command_safety_argv(&self) -> Option<Vec<String>> {
        let command = self.command().ok()?;
        std::iter::once(command.get_program())
            .chain(command.get_args())
            .map(|part| part.to_str().map(str::to_owned))
            .collect()
    }

    pub(crate) fn command_approval_risk(&self) -> crate::tools::permission_policy::ExecCommandRisk {
        use crate::tools::permission_policy::ExecCommandRisk;
        let Some(argv) = self.command_safety_argv() else {
            return ExecCommandRisk::Unclassified;
        };
        command_safety::is_dangerous_command::command_approval_risk(
            &argv,
            command_safety::is_dangerous_command::DangerousCommandPlatform::host(),
        )
    }

    #[cfg(test)]
    pub(crate) fn has_dangerous_or_unclassified_command(&self) -> bool {
        self.command_approval_risk() != crate::tools::permission_policy::ExecCommandRisk::Ordinary
    }
}

#[cfg(unix)]
#[derive(Default)]
struct CapturedOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    retained: usize,
    limit_exceeded: bool,
    observer_stopped: bool,
    observer_panicked: bool,
}

#[cfg(unix)]
impl CapturedOutput {
    fn record_observer_panic(&mut self, output_delivery: &ProcessOutputDelivery<'_>) -> bool {
        if output_delivery.observer_panicked() {
            self.observer_stopped = true;
            self.observer_panicked = true;
        }
        self.observer_panicked
    }
}

/// Drains currently available bytes without blocking in bounded chunks.
#[cfg(unix)]
fn drain_pipe(
    pipe: &mut impl Read,
    stdout: bool,
    output: &mut CapturedOutput,
    output_limit: usize,
    stream: ProcessOutputStream,
    output_delivery: &mut ProcessOutputDelivery<'_>,
    retain_output: bool,
) -> io::Result<PipeDrainOutcome> {
    let mut buffer = [0_u8; rejentt_sandbox::MAX_PROCESS_OUTPUT_CHUNK_BYTES];
    let mut reads = 0;
    loop {
        if reads >= MAX_PIPE_DRAIN_READS_PER_POLL {
            return Ok(PipeDrainOutcome::Pending);
        }
        reads += 1;
        match pipe.read(&mut buffer) {
            Ok(0) => return Ok(PipeDrainOutcome::Eof),
            Ok(count) => {
                if retain_output {
                    let available = output_limit.saturating_sub(output.retained);
                    let retained = count.min(available);
                    if stdout {
                        output.stdout.extend_from_slice(&buffer[..retained]);
                    } else {
                        output.stderr.extend_from_slice(&buffer[..retained]);
                    }
                    output.retained += retained;
                    output.limit_exceeded |= retained < count;
                    if output_delivery
                        .deliver(stream, &buffer[..count])?
                        .is_break()
                    {
                        return Ok(PipeDrainOutcome::ObserverStopped);
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Ok(PipeDrainOutcome::Pending)
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(unix)]
enum PipeDrainOutcome {
    Eof,
    Pending,
    ObserverStopped,
}

#[cfg(unix)]
const WATCHDOG_CANCELLED: u8 = 1;
#[cfg(unix)]
const WATCHDOG_TIMED_OUT: u8 = 2;

#[cfg(unix)]
struct ProcessGroupWatchdog {
    stop: Arc<AtomicBool>,
    outcome: Arc<AtomicU8>,
    worker: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl ProcessGroupWatchdog {
    fn start(
        process_group: u32,
        cancelled: Arc<AtomicBool>,
        started: Instant,
        wall_limit: Option<Duration>,
        nested_process_group: Option<NestedProcessGroup>,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let outcome = Arc::new(AtomicU8::new(0));
        let worker_stop = Arc::clone(&stop);
        let worker_outcome = Arc::clone(&outcome);
        let worker = std::thread::Builder::new()
            .name("rejentt-host-process-watchdog".into())
            .spawn(move || loop {
                if worker_stop.load(Ordering::SeqCst) {
                    return;
                }
                let exit_code = if cancelled.load(Ordering::SeqCst) {
                    WATCHDOG_CANCELLED
                } else if wall_limit.is_some_and(|limit| started.elapsed() >= limit) {
                    WATCHDOG_TIMED_OUT
                } else {
                    0
                };
                if exit_code != 0 {
                    worker_outcome.store(exit_code, Ordering::SeqCst);
                    if let Some(nested_process_group) = &nested_process_group {
                        nested_process_group.terminate();
                    }
                    let group = process_group as libc::pid_t;
                    // SAFETY: this targets the process group created for this unreaped child.
                    unsafe {
                        libc::kill(-group, libc::SIGKILL);
                    }
                    return;
                }
                std::thread::sleep(POLL_INTERVAL);
            })?;
        Ok(Self {
            stop,
            outcome,
            worker: Some(worker),
        })
    }

    fn outcome(&self) -> Option<ProcessOutcome> {
        match self.outcome.load(Ordering::SeqCst) {
            WATCHDOG_CANCELLED => Some(ProcessOutcome::Cancelled),
            WATCHDOG_TIMED_OUT => Some(ProcessOutcome::TimedOut),
            _ => None,
        }
    }

    fn stop(&mut self) -> Option<ProcessOutcome> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.outcome()
    }
}

/// A process group created inside a native sandbox session. Bubblewrap's `--new-session`
/// deliberately detaches the payload from the host process group, so cancellation must target
/// the namespace child reported over Bubblewrap's private status pipe as well as the outer bwrap.
#[cfg(unix)]
#[derive(Clone, Debug)]
struct NestedProcessGroup {
    host_pid: Arc<AtomicI32>,
    #[cfg(target_os = "linux")]
    supervisor_pid: Arc<AtomicI32>,
    #[cfg(target_os = "linux")]
    pidfd: Arc<std::sync::Mutex<Option<OwnedFd>>>,
}

#[cfg(unix)]
impl NestedProcessGroup {
    const STATUS_PENDING: i32 = 0;
    const STATUS_NO_CHILD: i32 = -1;
    #[cfg(target_os = "linux")]
    const STATUS_UNKNOWN: i32 = -2;

    #[cfg(target_os = "linux")]
    fn new() -> Self {
        Self {
            host_pid: Arc::new(AtomicI32::new(Self::STATUS_PENDING)),
            supervisor_pid: Arc::new(AtomicI32::new(0)),
            pidfd: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    #[cfg(target_os = "linux")]
    fn set_supervisor_pid(&self, supervisor_pid: u32) {
        if let Ok(supervisor_pid) = i32::try_from(supervisor_pid) {
            self.supervisor_pid.store(supervisor_pid, Ordering::SeqCst);
        }
    }

    #[cfg(target_os = "linux")]
    fn publish_host_pid(&self, host_pid: i32) -> bool {
        if host_pid <= 0 {
            return false;
        }
        let published = match self.host_pid.compare_exchange(
            Self::STATUS_PENDING,
            host_pid,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => true,
            Err(existing) => existing == host_pid,
        };
        if published {
            if let Ok(pidfd) = linux_pidfd_open(host_pid) {
                if let Ok(mut slot) = self.pidfd.lock() {
                    *slot = Some(pidfd);
                }
            }
        }
        published
    }

    #[cfg(target_os = "linux")]
    fn finish_status(&self, complete: bool, exit_reported: bool) {
        if exit_reported {
            self.host_pid.store(Self::STATUS_NO_CHILD, Ordering::SeqCst);
        } else {
            let terminal = if complete {
                Self::STATUS_NO_CHILD
            } else {
                Self::STATUS_UNKNOWN
            };
            let _ = self.host_pid.compare_exchange(
                Self::STATUS_PENDING,
                terminal,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
    }

    fn terminate(&self) {
        let host_pid = self.host_pid.load(Ordering::SeqCst);
        #[cfg(target_os = "linux")]
        {
            let supervisor_pid = self.supervisor_pid.load(Ordering::SeqCst);
            if host_pid <= 0 || supervisor_pid <= 0 {
                return;
            }
            let Ok(pidfd) = self.pidfd.lock() else {
                return;
            };
            let Some(pidfd) = pidfd.as_ref() else {
                return;
            };
            if !linux_pidfd_is_bubblewrap_child(pidfd.as_raw_fd(), host_pid, supervisor_pid) {
                return;
            }
            let _ = linux_pidfd_send_signal(pidfd.as_raw_fd(), libc::SIGKILL);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = host_pid;
    }

    fn cleaned(&self) -> bool {
        match self.host_pid.load(Ordering::SeqCst) {
            Self::STATUS_NO_CHILD => true,
            #[cfg(target_os = "linux")]
            host_pid if host_pid > 0 => {
                let Ok(pidfd) = self.pidfd.lock() else {
                    return false;
                };
                pidfd
                    .as_ref()
                    .is_some_and(|pidfd| linux_pidfd_has_exited(pidfd.as_raw_fd()))
            }
            #[cfg(not(target_os = "linux"))]
            host_pid if host_pid > 0 => {
                signal_process_group(host_pid as u32, 0).is_ok_and(|exists| !exists)
            }
            _ => false,
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_pidfd_open(pid: i32) -> io::Result<OwnedFd> {
    use std::os::fd::RawFd;

    // SAFETY: pidfd_open takes a PID and flags, and returns a new descriptor on success.
    let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    let descriptor = RawFd::try_from(descriptor).map_err(|_| io::Error::last_os_error())?;
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pidfd_open returned a new descriptor owned by this caller.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
}

#[cfg(target_os = "linux")]
fn linux_pidfd_send_signal(pidfd: i32, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: pidfd_send_signal receives a live descriptor and null optional siginfo/flags.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd,
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0_u32,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn linux_pidfd_is_bubblewrap_child(pidfd: i32, pid: i32, supervisor_pid: i32) -> bool {
    // A pidfd pins identity across PID reuse. Also confirm the process is still the expected
    // namespace PID 1 directly owned by this Bubblewrap monitor before signaling its descriptor.
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    let mut parent_matches = false;
    let mut namespace_init = false;
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("PPid:") {
            parent_matches = value.trim().parse::<i32>().ok() == Some(supervisor_pid);
        } else if let Some(value) = line.strip_prefix("NSpid:") {
            namespace_init = value.split_whitespace().last() == Some("1");
        }
    }
    parent_matches && namespace_init && !linux_pidfd_has_exited(pidfd)
}

#[cfg(target_os = "linux")]
fn linux_pidfd_has_exited(pidfd: i32) -> bool {
    let mut descriptor = libc::pollfd {
        fd: pidfd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll writes one pollfd result and has no pointer to caller-owned payload memory.
    let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
    result > 0 && descriptor.revents & libc::POLLIN != 0
}

#[cfg(unix)]
impl Drop for ProcessGroupWatchdog {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

pub(crate) fn run(
    request: &HostProcessRequest,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
) -> ProcessResult {
    run_observed(
        request,
        ProcessResourcePolicy::ReferenceDefaults,
        cancelled,
        spawn_gate,
        &mut super::discard_process_output,
    )
}

pub(crate) fn run_observed(
    request: &HostProcessRequest,
    resources: ProcessResourcePolicy,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    observer: &mut dyn ProcessOutputObserver,
) -> ProcessResult {
    run_observed_with_session(request, resources, cancelled, spawn_gate, observer, None)
}

pub(crate) fn run_observed_with_session(
    request: &HostProcessRequest,
    resources: ProcessResourcePolicy,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    observer: &mut dyn ProcessOutputObserver,
    session: Option<ProcessSessionLaunch<'_, '_>>,
) -> ProcessResult {
    #[cfg(windows)]
    let (wall_limit, output_limit, job_limits) =
        match windows::host_command_limits(request, resources, HOST_EXEC_OUTPUT_LIMIT) {
            Ok(limits) => limits,
            Err(error) => {
                return host_result(
                    HostResultDetails::empty(
                        ProcessOutcome::HostExecutionUnavailable,
                        HOST_EXEC_OUTPUT_LIMIT,
                        0,
                    )
                    .with_diagnostic(error),
                );
            }
        };
    #[cfg(not(windows))]
    let (wall_limit, output_limit) =
        match command_resource_limits(request, resources, HOST_EXEC_OUTPUT_LIMIT) {
            Ok(limits) => limits,
            Err(error) => {
                return host_result(
                    HostResultDetails::empty(
                        ProcessOutcome::HostExecutionUnavailable,
                        HOST_EXEC_OUTPUT_LIMIT,
                        0,
                    )
                    .with_diagnostic(error),
                );
            }
        };
    #[cfg(unix)]
    {
        run_with_profile_and_observer(
            request,
            cancelled,
            spawn_gate,
            wall_limit,
            output_limit,
            observer,
            ProcessExecutionLaunch {
                profile: crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1,
                session,
            },
        )
    }
    #[cfg(windows)]
    {
        run_with_profile_and_observer(
            request,
            cancelled,
            spawn_gate,
            wall_limit,
            output_limit,
            observer,
            ProcessExecutionLaunch {
                job_limits,
                profile: crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1,
                session,
            },
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = session;
        run_with_limits_and_observer(
            request,
            cancelled,
            spawn_gate,
            wall_limit,
            output_limit,
            observer,
        )
    }
}

/// Execute under an explicitly selected caller-owned outer sandbox. This mode does not start a
/// Rejentt filesystem or network sandbox and is never selected as a native-backend fallback.
#[cfg(test)]
pub(crate) fn run_external_sandbox_exec_command_observed(
    request: &HostProcessRequest,
    resources: ProcessResourcePolicy,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    observer: &mut dyn ProcessOutputObserver,
) -> ProcessResult {
    run_external_sandbox_exec_command_with_session(
        request, resources, cancelled, spawn_gate, observer, None,
    )
}

pub(crate) fn run_external_sandbox_exec_command_with_session(
    request: &HostProcessRequest,
    resources: ProcessResourcePolicy,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    observer: &mut dyn ProcessOutputObserver,
    session: Option<ProcessSessionLaunch<'_, '_>>,
) -> ProcessResult {
    use crate::ProcessExecutionProfile::ExternalSandboxExecCommandV1;

    let result_with_diagnostic = |outcome, diagnostic: Option<String>| {
        let mut result = ProcessResult::empty_for_profile(outcome, ExternalSandboxExecCommandV1);
        result.diagnostic = diagnostic;
        result
    };
    if cancelled.load(Ordering::SeqCst) {
        return result_with_diagnostic(ProcessOutcome::Cancelled, None);
    }
    #[cfg(windows)]
    let (wall_limit, output_limit, job_limits) =
        match windows::host_command_limits(request, resources, HOST_EXEC_OUTPUT_LIMIT) {
            Ok(limits) => limits,
            Err(error) => {
                return result_with_diagnostic(
                    ProcessOutcome::HostExecutionUnavailable,
                    Some(error.into()),
                );
            }
        };
    #[cfg(not(windows))]
    let (wall_limit, output_limit) =
        match command_resource_limits(request, resources, HOST_EXEC_OUTPUT_LIMIT) {
            Ok(limits) => limits,
            Err(error) => {
                return result_with_diagnostic(
                    ProcessOutcome::HostExecutionUnavailable,
                    Some(error.into()),
                );
            }
        };
    run_with_profile_and_observer(
        request,
        cancelled,
        spawn_gate,
        wall_limit,
        output_limit,
        observer,
        ProcessExecutionLaunch {
            #[cfg(windows)]
            job_limits,
            profile: ExternalSandboxExecCommandV1,
            session,
        },
    )
}

/// Execute through the task's selected native sandbox profile. This path never routes to the
/// Full Access host executor when setup fails.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn run_sandboxed_exec_command_observed(
    request: &HostProcessRequest,
    workspace: &crate::tools::WorkspaceRoot,
    policy: crate::tools::permission_policy::TaskExecutionPolicy,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    observer: &mut dyn ProcessOutputObserver,
) -> ProcessResult {
    run_sandboxed_exec_command_with_session(
        request, workspace, policy, cancelled, spawn_gate, observer, None,
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn run_sandboxed_exec_command_with_session(
    request: &HostProcessRequest,
    workspace: &crate::tools::WorkspaceRoot,
    policy: crate::tools::permission_policy::TaskExecutionPolicy,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    observer: &mut dyn ProcessOutputObserver,
    session: Option<ProcessSessionLaunch<'_, '_>>,
) -> ProcessResult {
    run_linux_sandboxed_exec_command(
        request,
        workspace,
        policy,
        cancelled,
        spawn_gate,
        observer,
        LinuxSandboxLaunch { session },
    )
}

/// Host-owned process session launch context.
#[cfg(target_os = "linux")]
struct LinuxSandboxLaunch<'a, 'hook> {
    session: Option<ProcessSessionLaunch<'a, 'hook>>,
}

#[cfg(target_os = "linux")]
fn run_linux_sandboxed_exec_command(
    request: &HostProcessRequest,
    workspace: &crate::tools::WorkspaceRoot,
    policy: crate::tools::permission_policy::TaskExecutionPolicy,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    observer: &mut dyn ProcessOutputObserver,
    launch: LinuxSandboxLaunch<'_, '_>,
) -> ProcessResult {
    use rejentt_sandbox::{LinuxExecFilesystemAccess, LinuxExecNetworkAccess};
    use std::os::fd::AsRawFd;
    let LinuxSandboxLaunch { session } = launch;

    let empty_sandbox_result = |outcome| {
        ProcessResult::empty_for_profile(
            outcome,
            crate::ProcessExecutionProfile::SandboxedExecCommandV1,
        )
    };
    let setup_failed = |message: String| {
        let mut result = empty_sandbox_result(ProcessOutcome::SandboxSetupFailed);
        result.diagnostic = Some(message);
        result
    };
    if cancelled.load(Ordering::SeqCst) {
        return empty_sandbox_result(ProcessOutcome::Cancelled);
    }
    let (wall_limit, output_limit, hard) = match policy.resources.resolve(
        request.wall_limit(),
        HOST_EXEC_OUTPUT_LIMIT,
        crate::tools::permission_policy::ProcessResourceSupport {
            cpu: true,
            memory: true,
            processes: true,
        },
    ) {
        Ok(limits) => limits,
        Err(error) => return setup_failed(error.into()),
    };
    let hard_resources = (!hard.is_empty()).then_some(rejentt_sandbox::LinuxExecResourceLimits {
        cpu_ms: hard.cpu_ms,
        memory_bytes: hard.memory_bytes,
        process_count: hard.process_count,
    });
    let filesystem = match policy.sandbox {
        crate::tools::permission_policy::SandboxMode::ReadOnly => {
            LinuxExecFilesystemAccess::ReadOnly
        }
        crate::tools::permission_policy::SandboxMode::WorkspaceWrite => {
            LinuxExecFilesystemAccess::WorkspaceWrite
        }
        crate::tools::permission_policy::SandboxMode::DangerFullAccess => {
            return empty_sandbox_result(ProcessOutcome::Denied);
        }
        crate::tools::permission_policy::SandboxMode::ExternalSandbox => {
            return setup_failed(
                "external-sandbox was sent to the Linux managed backend instead of the trusted caller-boundary path".into(),
            );
        }
    };
    use crate::tools::permission_policy::NetworkPolicy;
    let route_required = policy.network.requires_native_scope();
    let scoped = matches!(policy.network, NetworkPolicy::Scoped(_));
    if route_required
        && session.as_ref().is_none_or(|launch| {
            launch.network_acknowledgement.is_none()
                || (scoped && launch.network_dns_authorization.is_none())
        })
    {
        return setup_failed("native scoped networking requires the original task owner".into());
    }
    let network = if policy.network == NetworkPolicy::Enabled {
        LinuxExecNetworkAccess::Enabled
    } else {
        LinuxExecNetworkAccess::Restricted
    };
    let mut route = if route_required {
        let scope = match &policy.network {
            NetworkPolicy::Scoped(scope) => Some(Arc::clone(scope)),
            _ => None,
        };
        match rejentt_sandbox::LinuxNetworkRoute::prepare(scope) {
            Ok(route) => Some(route),
            Err(error) => return setup_failed(error.to_string()),
        }
    } else {
        None
    };
    let Some(working_directory) = request.working_directory.as_deref() else {
        return setup_failed("task workspace is unavailable for sandboxed execution".into());
    };
    let requested_cwd = if working_directory.is_absolute() {
        working_directory.to_path_buf()
    } else {
        workspace.path().join(working_directory)
    };
    let relative_cwd = match requested_cwd.strip_prefix(workspace.path()) {
        Ok(relative) if relative.as_os_str().is_empty() => ".".to_owned(),
        Ok(relative) => match relative.to_str() {
            Some(relative) => relative.to_owned(),
            None => return setup_failed("workspace cwd is not valid UTF-8".into()),
        },
        Err(_) => {
            let mut result = empty_sandbox_result(ProcessOutcome::Denied);
            result.diagnostic = Some("sandboxed cwd is outside the task workspace".into());
            return result;
        }
    };
    let workspace_descriptor = match workspace.process_descriptor() {
        Ok(descriptor) => descriptor,
        Err(error) => return setup_failed(error.to_string()),
    };
    let cwd_descriptor = if relative_cwd == "." {
        None
    } else {
        match workspace.process_subdirectory_descriptor(&relative_cwd) {
            Ok(descriptor) => Some(descriptor),
            Err(error) => {
                let mut result = empty_sandbox_result(ProcessOutcome::Denied);
                result.diagnostic = Some(error.to_string());
                return result;
            }
        }
    };
    let metadata_guard = if filesystem == LinuxExecFilesystemAccess::WorkspaceWrite {
        match rejentt_sandbox::LinuxMetadataGuard::prepare(&workspace_descriptor, &cancelled) {
            Ok(guard) => Some(Arc::new(guard)),
            Err(error)
                if error.kind() == io::ErrorKind::Interrupted
                    && cancelled.load(Ordering::SeqCst) =>
            {
                return empty_sandbox_result(ProcessOutcome::Cancelled);
            }
            Err(error) => {
                let mut result = setup_failed(error.to_string());
                if rejentt_sandbox::LinuxMetadataGuard::requires_recovery(&error) {
                    result.cleanup_confirmed = false;
                    result.recovery_hold = true;
                }
                return result;
            }
        }
    } else {
        None
    };
    let finish_metadata = |mut result: ProcessResult, process_cleaned: bool| {
        if !process_cleaned {
            return result;
        }
        if let Some(error) = metadata_guard
            .as_ref()
            .and_then(|guard| guard.confirm_cleanup().err())
        {
            result.cleanup_confirmed = false;
            result.recovery_hold = true;
            result.outcome = ProcessOutcome::OutcomeUnknown;
            result.diagnostic = Some(format!("native metadata cleanup unconfirmed: {error}"));
        }
        result
    };
    let (read_only_paths, protects_workspace_metadata) =
        if filesystem == LinuxExecFilesystemAccess::WorkspaceWrite {
            match workspace_read_only_paths(workspace_descriptor.as_raw_fd(), &cancelled) {
                Ok(paths) => paths,
                Err(error)
                    if error.kind() == io::ErrorKind::Interrupted
                        && cancelled.load(std::sync::atomic::Ordering::SeqCst) =>
                {
                    return finish_metadata(empty_sandbox_result(ProcessOutcome::Cancelled), true);
                }
                Err(error) => return finish_metadata(setup_failed(error.to_string()), true),
            }
        } else {
            (Vec::new(), false)
        };
    if let Some(guard) = &metadata_guard {
        if let Err(error) = guard.validate_pins(&read_only_paths) {
            return finish_metadata(setup_failed(error.to_string()), true);
        }
    }
    let inner_command = match request.command() {
        Ok(command) => command,
        Err(error) => return finish_metadata(setup_failed(error.to_string()), true),
    };
    let (status_reader, status_writer) = match linux_exec_status_pipe() {
        Ok(pipe) => pipe,
        Err(error) => return finish_metadata(setup_failed(error.to_string()), true),
    };
    let arguments = inner_command
        .get_args()
        .map(OsStr::to_os_string)
        .collect::<Vec<_>>();
    let resource_workspace = if hard_resources.is_some() || scoped {
        // A recursively bound workspace or cwd can expose a host control mount
        // through a nested bind even when its presentation path is disjoint.
        let runtime = PathBuf::from(format!("/run/user/{}", super::effective_uid()));
        for directory in std::iter::once(&workspace_descriptor).chain(cwd_descriptor.as_ref()) {
            let captured =
                match std::fs::canonicalize(format!("/proc/self/fd/{}", directory.as_raw_fd())) {
                    Ok(path) => path,
                    Err(error) => return finish_metadata(setup_failed(error.to_string()), true),
                };
            for control_root in [runtime.as_path(), std::path::Path::new("/sys/fs/cgroup")] {
                match super::paths_overlap_with_mounts(&captured, control_root) {
                    Ok(false) => {}
                    Ok(true) => {
                        return finish_metadata(
                            setup_failed("workspace overlaps a host resource-control mount".into()),
                            true,
                        )
                    }
                    Err(reason) => return finish_metadata(setup_failed(reason.into()), true),
                }
            }
        }
        match workspace_descriptor.try_clone() {
            Ok(file) => Some(file),
            Err(error) => return finish_metadata(setup_failed(error.to_string()), true),
        }
    } else {
        None
    };
    let spec = rejentt_sandbox::LinuxExecCommandSpec {
        executable: inner_command.get_program().to_os_string(),
        arguments,
        workspace_fd: workspace_descriptor,
        working_directory_fd: cwd_descriptor,
        status_fd: status_writer,
        working_directory: relative_cwd,
        read_only_paths,
        filesystem,
        network,
    };
    let run_id = uuid::Uuid::new_v4();
    let built = match &route {
        Some(route) => route.bootstrap().and_then(|bootstrap| {
            rejentt_sandbox::build_linux_exec_command_with_route(spec, bootstrap)
        }),
        None => rejentt_sandbox::build_linux_exec_command(spec),
    };
    let command = match built {
        Ok(command) => command,
        Err(error) => {
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::Unsupported
            ) {
                let mut result = empty_sandbox_result(ProcessOutcome::SandboxUnavailable);
                result.diagnostic = Some(error.to_string());
                return finish_metadata(result, true);
            }
            return finish_metadata(setup_failed(error.to_string()), true);
        }
    };
    let status_monitor = match BubblewrapStatusMonitor::start(status_reader) {
        Ok(monitor) => monitor,
        Err(error) => {
            drop(command);
            let result = setup_failed(error.to_string());
            return finish_metadata(result, true);
        }
    };
    let nested_process_group = status_monitor.nested_process_group();
    let status_handle = status_monitor.status_handle();
    let started = Instant::now();
    let mut command = command;
    command
        .current_dir("/")
        .stdin(if session.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let terminal = match prepare_native_output(&mut command, request.tty, session.is_some()) {
        Ok(terminal) => terminal,
        Err(error) => {
            drop(command);
            let result = setup_failed(error.to_string());
            return finish_metadata(result, true);
        }
    };
    // Optional controllers are provisioned only for explicit host limits. The
    // ordinary Bubblewrap path must not acquire a systemd/cgroup dependency.
    let resource_guard = match resource_workspace.as_ref() {
        Some(pinned_workspace) => {
            let limits = hard_resources.unwrap_or_default();
            let prepared = if scoped {
                rejentt_sandbox::LinuxExecResourceGuard::prepare_managed_route(
                    run_id,
                    limits,
                    pinned_workspace,
                    &mut command,
                )
            } else {
                rejentt_sandbox::LinuxExecResourceGuard::prepare(
                    run_id,
                    limits,
                    pinned_workspace,
                    &mut command,
                )
            };
            match prepared {
                Ok(guard) => Some(Arc::new(guard)),
                Err(error) => {
                    drop(command);
                    let mut result = setup_failed(error.error.to_string());
                    result.cleanup_confirmed = !error.recovery_hold;
                    result.recovery_hold = error.recovery_hold;
                    result.run_id = run_id;
                    return finish_metadata(result, true);
                }
            }
        }
        None => None,
    };
    let broker_slot = Arc::new(std::sync::Mutex::new(None));
    let route_ready = Arc::new(AtomicBool::new(false));
    let network_launch = if let Some(mut route) = route.take() {
        let broker_command = if scoped {
            match resource_guard
                .as_ref()
                .expect("scoped route requires lease")
                .prepare_route_broker(&mut route)
            {
                Ok(command) => Some(command),
                Err(error) => {
                    drop(command);
                    let mut result = setup_failed(error.to_string());
                    result.run_id = run_id;
                    result.cleanup_confirmed =
                        resource_guard.as_ref().is_some_and(|guard| guard.finish());
                    result.recovery_hold = !result.cleanup_confirmed;
                    if result.recovery_hold {
                        result.outcome = ProcessOutcome::OutcomeUnknown;
                    }
                    let cleaned = result.cleanup_confirmed;
                    return finish_metadata(result, cleaned);
                }
            }
        } else {
            None
        };
        Some(LinuxRouteLaunch {
            route,
            broker_command,
            broker_slot: Arc::clone(&broker_slot),
            ready: Arc::clone(&route_ready),
            resource_guard: resource_guard.clone(),
        })
    } else {
        None
    };
    let make_evidence = |protects_workspace_metadata| {
        let mut evidence = rejentt_sandbox::SandboxIsolationEvidence::requested_linux_exec(
            filesystem == LinuxExecFilesystemAccess::WorkspaceWrite,
            network == LinuxExecNetworkAccess::Restricted,
            protects_workspace_metadata,
        );
        if route_required {
            evidence.request_general_network_scope(scoped);
        }
        evidence
    };
    let mut regular_status_monitor = Some(status_monitor);
    let session = match session {
        Some(mut launch) => {
            let status_monitor = regular_status_monitor
                .take()
                .expect("Bubblewrap status monitor is available before process launch");
            launch.sandbox_evidence = Some(make_evidence(protects_workspace_metadata));
            if let (Some(guard), Some(evidence)) =
                (&resource_guard, launch.sandbox_evidence.as_mut())
            {
                guard.record_evidence(evidence);
            }
            let resource_for_barrier = resource_guard.clone();
            let broker_for_barrier = Arc::clone(&broker_slot);
            let status_for_barrier = Arc::clone(&status_handle);
            let existing_barrier = launch.cleanup_barrier.take();
            launch.cleanup_barrier = Some(Arc::new(move || {
                let native_ready = existing_barrier.as_ref().is_none_or(|barrier| barrier())
                    && status_for_barrier
                        .lock()
                        .is_ok_and(|status| status.is_some());
                native_ready
                    && resource_for_barrier
                        .as_ref()
                        .is_none_or(|guard| guard.finish())
                    && reap_scoped_broker(&broker_for_barrier)
            }));
            let resource_for_finalizer = resource_guard.clone();
            let ready_for_finalizer = Arc::clone(&route_ready);
            let status_for_finalizer = Arc::clone(&status_handle);
            let existing_finalizer = launch.finalizer.take();
            launch.finalizer = Some(Arc::new(move |result| {
                if let Some(finalizer) = &existing_finalizer {
                    finalizer(result);
                }
                if let Some(status) = status_for_finalizer.lock().ok().and_then(|status| *status) {
                    apply_bubblewrap_startup_diagnostic(result, status);
                }
                if let Some(guard) = &resource_for_finalizer {
                    apply_linux_exec_resource_outcome(result, guard);
                }
                if ready_for_finalizer.load(Ordering::Acquire) {
                    if let Some(evidence) = &mut result.sandbox_evidence {
                        evidence.general_network_scope_ready(scoped);
                    }
                }
            }));
            launch.guard = Some(Box::new((launch.guard.take(), status_monitor)));
            Some(launch)
        }
        None => None,
    };
    if let Some(guard) = &metadata_guard {
        guard.arm();
    }
    let mut result = run_prepared_command(PreparedHostProcess {
        command,
        terminal,
        cancelled,
        spawn_gate,
        wall_limit,
        output_limit,
        observer,
        started,
        run_id,
        profile: crate::ProcessExecutionProfile::SandboxedExecCommandV1,
        nested_process_group: Some(nested_process_group),
        metadata_guard: metadata_guard.clone(),
        network_launch,
        result_observer: (route_required || resource_guard.is_some()).then(|| {
            let guard = resource_guard.clone();
            let ready = Arc::clone(&route_ready);
            let observe: super::ProcessSessionFinalizer = Arc::new(move |result| {
                if let Some(evidence) = &mut result.sandbox_evidence {
                    if result.outcome == ProcessOutcome::Running {
                        if let Some(guard) = &guard {
                            guard.record_live_evidence(evidence);
                        }
                    }
                    if ready.load(Ordering::Acquire) {
                        evidence.general_network_scope_ready(scoped);
                    }
                }
            });
            observe
        }),
        session,
    });
    let bubblewrap_status = regular_status_monitor.map(BubblewrapStatusMonitor::finish);
    if route_required {
        result.run_id = run_id;
    }
    result.sandbox_evidence = Some(make_evidence(protects_workspace_metadata));
    if let Some(status) = bubblewrap_status {
        apply_bubblewrap_startup_diagnostic(&mut result, status);
    }
    if let Some(guard) = &resource_guard {
        if result.outcome != ProcessOutcome::Running && !guard.finish() {
            result.cleanup_confirmed = false;
            result.recovery_hold = true;
            result.outcome = ProcessOutcome::OutcomeUnknown;
            result.diagnostic = Some("native resource cleanup could not be confirmed".into());
        }
        apply_linux_exec_resource_outcome(&mut result, guard);
    }
    if result.outcome != ProcessOutcome::Running && !settle_scoped_broker(&broker_slot) {
        result.cleanup_confirmed = false;
        result.recovery_hold = true;
        result.outcome = ProcessOutcome::OutcomeUnknown;
        result.diagnostic = Some("native scoped broker cleanup could not be confirmed".into());
    }
    if route_ready.load(Ordering::Acquire) {
        if let Some(evidence) = &mut result.sandbox_evidence {
            evidence.general_network_scope_ready(scoped);
        }
    }
    let process_cleaned = result.outcome != ProcessOutcome::Running && result.cleanup_confirmed;
    finish_metadata(result, process_cleaned)
}

#[cfg(target_os = "linux")]
fn apply_linux_exec_resource_outcome(
    result: &mut ProcessResult,
    guard: &rejentt_sandbox::LinuxExecResourceGuard,
) {
    if result.outcome == ProcessOutcome::Running {
        if let Some(evidence) = &mut result.sandbox_evidence {
            guard.record_live_evidence(evidence);
        }
        return;
    }
    if let Some(evidence) = &mut result.sandbox_evidence {
        guard.record_evidence(evidence);
    }
    let Some(state) = guard.outcome() else {
        return;
    };
    result.memory_event_evidence = state.memory;
    if state.process_limit_observed
        && !result
            .resource_events
            .contains(&crate::ProcessResource::Processes)
    {
        result
            .resource_events
            .push(crate::ProcessResource::Processes);
    }
    if state.cpu_exceeded
        && !result
            .resource_events
            .contains(&crate::ProcessResource::Cpu)
    {
        result.resource_events.push(crate::ProcessResource::Cpu);
    }
    // Keep explicit owner cancellation and wall timeout, and never convert an
    // unconfirmed cleanup or missing accounting evidence into success.
    if !result.cleanup_confirmed {
        return;
    }
    if state.accounting_failed {
        result.outcome = ProcessOutcome::OutcomeUnknown;
        result.diagnostic = Some("aggregate CPU accounting could not be confirmed".into());
    } else if state.cpu_exceeded
        && matches!(
            result.outcome,
            ProcessOutcome::Exited(_) | ProcessOutcome::Signaled(_)
        )
    {
        result.outcome = ProcessOutcome::ResourceLimitExceeded {
            resource: crate::ProcessResource::Cpu,
        };
    }
}

#[cfg(target_os = "linux")]
fn linux_exec_status_pipe() -> io::Result<(std::fs::File, std::fs::File)> {
    use std::os::fd::FromRawFd;

    let mut descriptors = [-1; 2];
    // SAFETY: `descriptors` points to two writable raw fds and pipe2 initializes both on success.
    if unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful pipe2 returned two distinct owned descriptors.
    let reader = unsafe { std::fs::File::from_raw_fd(descriptors[0]) };
    // SAFETY: successful pipe2 returned two distinct owned descriptors.
    let writer = unsafe { std::fs::File::from_raw_fd(descriptors[1]) };
    Ok((reader, writer))
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Default)]
struct BubblewrapStatus {
    child_started: bool,
    exit_reported: bool,
    complete: bool,
}

#[cfg(target_os = "linux")]
struct BubblewrapStatusMonitor {
    nested_process_group: NestedProcessGroup,
    status: Arc<std::sync::Mutex<Option<BubblewrapStatus>>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl BubblewrapStatusMonitor {
    fn start(reader: std::fs::File) -> io::Result<Self> {
        let nested_process_group = NestedProcessGroup::new();
        let process_group_for_reader = nested_process_group.clone();
        let status = Arc::new(std::sync::Mutex::new(None));
        let status_for_reader = Arc::clone(&status);
        let worker = std::thread::Builder::new()
            .name("rejentt-bubblewrap-status".into())
            .spawn(move || {
                let result = read_bubblewrap_status(reader, &process_group_for_reader);
                if let Ok(mut slot) = status_for_reader.lock() {
                    *slot = Some(result);
                }
            })?;
        Ok(Self {
            nested_process_group,
            status,
            worker: Some(worker),
        })
    }

    fn nested_process_group(&self) -> NestedProcessGroup {
        self.nested_process_group.clone()
    }

    fn status_handle(&self) -> Arc<std::sync::Mutex<Option<BubblewrapStatus>>> {
        Arc::clone(&self.status)
    }

    fn finish(mut self) -> BubblewrapStatus {
        let _ = self.worker.take().map(|worker| worker.join());
        self.status
            .lock()
            .ok()
            .and_then(|status| *status)
            .unwrap_or_default()
    }
}

#[cfg(target_os = "linux")]
fn read_bubblewrap_status(
    reader: std::fs::File,
    nested_process_group: &NestedProcessGroup,
) -> BubblewrapStatus {
    use std::io::BufRead;

    const STATUS_LIMIT: u64 = 16 * 1024;
    let mut reader = std::io::BufReader::new(reader.take(STATUS_LIMIT));
    let mut status = BubblewrapStatus {
        ..BubblewrapStatus::default()
    };
    let mut bytes_read = 0_u64;
    let mut line = Vec::new();
    let mut complete = true;
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(count) => {
                bytes_read = bytes_read.saturating_add(count as u64);
                if bytes_read >= STATUS_LIMIT {
                    complete = false;
                }
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let Ok(value) = serde_json::from_slice::<serde_json::Value>(&line) else {
                    complete = false;
                    continue;
                };
                let Some(object) = value.as_object() else {
                    complete = false;
                    continue;
                };
                if let Some(pid) = object.get("child-pid") {
                    match pid
                        .as_i64()
                        .and_then(|pid| i32::try_from(pid).ok())
                        .filter(|pid| *pid > 0)
                    {
                        Some(pid) => {
                            status.child_started = true;
                            if !nested_process_group.publish_host_pid(pid) {
                                complete = false;
                            }
                        }
                        None => complete = false,
                    }
                }
                status.exit_reported |= object
                    .get("exit-code")
                    .and_then(serde_json::Value::as_i64)
                    .is_some();
            }
            Err(_) => {
                complete = false;
                break;
            }
        }
    }
    status.complete = complete;
    nested_process_group.finish_status(complete, status.exit_reported);
    status
}

#[cfg(target_os = "linux")]
fn apply_bubblewrap_startup_diagnostic(result: &mut ProcessResult, status: BubblewrapStatus) {
    if !status.complete
        || !matches!(result.outcome, ProcessOutcome::Exited(code) if code != 0)
        || !result.stdout.is_empty()
        || !is_bubblewrap_namespace_unavailable(&result.stderr)
    {
        return;
    }
    if status.exit_reported {
        // Bubblewrap emitted a trusted exit record, so matching stderr belongs to the command or
        // an unrelated later message and cannot be treated as a sandbox startup failure.
        return;
    }
    // Bubblewrap can report child-pid before its namespace child finishes setup, so that record
    // alone does not mean the payload ran. Its exit-code record is emitted only after the setup
    // pipe confirms that exec was reached. A complete status stream with the exact startup error
    // and no exit record therefore identifies a pre-payload namespace failure in either launch
    // path, including unprivileged uid-map setup inside the namespace child.
    result.outcome = ProcessOutcome::SandboxUnavailable;
    result.diagnostic = Some(
        "the host denied a required Bubblewrap namespace operation; sandboxed execution was not started".into(),
    );
    if let Some(evidence) = &mut result.sandbox_evidence {
        evidence.mark_linux_exec_unavailable();
    }
}

#[cfg(target_os = "linux")]
fn is_bubblewrap_namespace_unavailable(stderr: &str) -> bool {
    [
        "bwrap: setting up uid map: Permission denied",
        "bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted",
        "bwrap: loopback: Failed RTM_NEWLINK: Operation not permitted",
        // Bubblewrap's loopback setup can fail at the NETLINK_ROUTE socket
        // itself, before either RTM_NEW* request and before payload exec.
        "bwrap: loopback: Failed to create NETLINK_ROUTE socket: Operation not permitted",
        "bwrap: No permissions to create a new namespace",
    ]
    .iter()
    .any(|message| stderr.starts_with(message))
}

#[cfg(target_os = "linux")]
fn workspace_read_only_paths(
    root_fd: std::os::fd::RawFd,
    cancelled: &AtomicBool,
) -> io::Result<(Vec<LinuxExecReadOnlyPath>, bool)> {
    use std::os::fd::FromRawFd;

    // SAFETY: fcntl duplicates the caller-owned captured directory descriptor.
    let duplicate = unsafe { libc::fcntl(root_fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: F_DUPFD_CLOEXEC returned an owned descriptor for the workspace root.
    let root = unsafe { std::fs::File::from_raw_fd(duplicate) };
    rejentt_sandbox::capture_workspace_protections(&root, cancelled)
}

/// Execute a general command under the pinned Codex-derived macOS Seatbelt profile.
///
/// The workspace capability and final spawn authorization stay owned by Rejentt. A private
/// status pipe proves that the shell trampoline started under Seatbelt before the payload was
/// allowed to replace it; a missing marker never falls through to host execution.
#[cfg(all(test, target_os = "macos"))]
pub(crate) fn run_sandboxed_exec_command_observed(
    request: &HostProcessRequest,
    workspace: &crate::tools::WorkspaceRoot,
    policy: crate::tools::permission_policy::TaskExecutionPolicy,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    observer: &mut dyn ProcessOutputObserver,
) -> ProcessResult {
    run_sandboxed_exec_command_with_session(
        request, workspace, policy, cancelled, spawn_gate, observer, None,
    )
}

#[cfg(target_os = "macos")]
pub(crate) fn run_sandboxed_exec_command_with_session(
    request: &HostProcessRequest,
    workspace: &crate::tools::WorkspaceRoot,
    policy: crate::tools::permission_policy::TaskExecutionPolicy,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    observer: &mut dyn ProcessOutputObserver,
    session: Option<ProcessSessionLaunch<'_, '_>>,
) -> ProcessResult {
    run_sandboxed_exec_command_with_session_hook(
        request,
        workspace,
        policy,
        cancelled,
        spawn_gate,
        observer,
        session,
        || {},
    )
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)] // The final-spawn hook is a deterministic native race fixture seam.
fn run_sandboxed_exec_command_with_session_hook(
    request: &HostProcessRequest,
    workspace: &crate::tools::WorkspaceRoot,
    policy: crate::tools::permission_policy::TaskExecutionPolicy,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    observer: &mut dyn ProcessOutputObserver,
    session: Option<ProcessSessionLaunch<'_, '_>>,
    before_spawn: impl FnOnce(),
) -> ProcessResult {
    use rejentt_sandbox::{ExecFilesystemAccess, ExecNetworkAccess};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;

    let empty_sandbox_result = |outcome| {
        ProcessResult::empty_for_profile(
            outcome,
            crate::ProcessExecutionProfile::SandboxedExecCommandV1,
        )
    };
    let setup_failed = |message: String| {
        let mut result = empty_sandbox_result(ProcessOutcome::SandboxSetupFailed);
        result.diagnostic = Some(message);
        result
    };
    if cancelled.load(Ordering::SeqCst) {
        return empty_sandbox_result(ProcessOutcome::Cancelled);
    }
    let (wall_limit, output_limit) =
        match command_resource_limits(request, policy.resources, HOST_EXEC_OUTPUT_LIMIT) {
            Ok(limits) => limits,
            Err(error) => return setup_failed(error.into()),
        };
    if !std::path::Path::new(rejentt_sandbox::MACOS_SEATBELT_EXECUTABLE).is_file() {
        let mut result = empty_sandbox_result(ProcessOutcome::SandboxUnavailable);
        result.diagnostic = Some(format!(
            "{} is not available on this macOS host",
            rejentt_sandbox::MACOS_SEATBELT_EXECUTABLE
        ));
        return result;
    }
    let filesystem = match policy.sandbox {
        crate::tools::permission_policy::SandboxMode::ReadOnly => ExecFilesystemAccess::ReadOnly,
        crate::tools::permission_policy::SandboxMode::WorkspaceWrite => {
            ExecFilesystemAccess::WorkspaceWrite
        }
        crate::tools::permission_policy::SandboxMode::DangerFullAccess => {
            return empty_sandbox_result(ProcessOutcome::Denied);
        }
        crate::tools::permission_policy::SandboxMode::ExternalSandbox => {
            return setup_failed(
                "external-sandbox was sent to the macOS managed backend instead of the trusted caller-boundary path".into(),
            );
        }
    };
    let network = match policy.network {
        crate::tools::permission_policy::NetworkPolicy::Restricted => ExecNetworkAccess::Restricted,
        crate::tools::permission_policy::NetworkPolicy::Enabled => ExecNetworkAccess::Enabled,
        crate::tools::permission_policy::NetworkPolicy::IsolatedLoopback
        | crate::tools::permission_policy::NetworkPolicy::Scoped(_) => {
            return setup_failed("native scoped networking is unavailable on macOS".into());
        }
    };
    let workspace_path = match std::fs::canonicalize(workspace.path()) {
        Ok(path) => path,
        Err(error) => return setup_failed(error.to_string()),
    };
    let workspace_metadata = match std::fs::metadata(&workspace_path) {
        Ok(metadata) => metadata,
        Err(error) => return setup_failed(error.to_string()),
    };
    let workspace_identity = match workspace.identity() {
        Ok(identity) => identity,
        Err(error) => return setup_failed(error.to_string()),
    };
    if workspace_metadata.dev() != workspace_identity.volume
        || workspace_metadata.ino() != workspace_identity.file
        || !workspace_metadata.is_dir()
    {
        return setup_failed(
            "the task workspace path no longer names its captured directory".into(),
        );
    }
    let workspace_directory =
        match workspace.process_directory_descriptor(std::ffi::OsStr::new(".")) {
            Ok(directory) => directory,
            Err(error) => return setup_failed(error.to_string()),
        };
    let protected_paths = if filesystem == ExecFilesystemAccess::WorkspaceWrite {
        match capture_macos_workspace_protections(&workspace_path, &cancelled) {
            Ok(paths) => paths,
            Err(error)
                if error.kind() == io::ErrorKind::Interrupted
                    && cancelled.load(Ordering::SeqCst) =>
            {
                return empty_sandbox_result(ProcessOutcome::Cancelled);
            }
            Err(error) => return setup_failed(error.to_string()),
        }
    } else {
        Vec::new()
    };
    let Some(working_directory) = request.working_directory.as_deref() else {
        return setup_failed("task workspace is unavailable for sandboxed execution".into());
    };
    let requested_cwd = if working_directory.is_absolute() {
        working_directory.to_path_buf()
    } else {
        workspace_path.join(working_directory)
    };
    let cwd = match std::fs::canonicalize(&requested_cwd) {
        Ok(path) => path,
        Err(error) => {
            let mut result = empty_sandbox_result(ProcessOutcome::Denied);
            result.diagnostic = Some(error.to_string());
            return result;
        }
    };
    if !cwd.starts_with(&workspace_path)
        || !std::fs::metadata(&cwd).is_ok_and(|metadata| metadata.is_dir())
    {
        let mut result = empty_sandbox_result(ProcessOutcome::Denied);
        result.diagnostic = Some("sandboxed cwd is outside the task workspace".into());
        return result;
    }
    let relative_cwd = match cwd.strip_prefix(&workspace_path) {
        Ok(path) => path,
        Err(_) => {
            let mut result = empty_sandbox_result(ProcessOutcome::Denied);
            result.diagnostic = Some("sandboxed cwd is outside the task workspace".into());
            return result;
        }
    };
    let cwd_directory = match workspace.process_directory_descriptor(relative_cwd.as_os_str()) {
        Ok(directory) => directory,
        Err(error) => {
            let mut result = empty_sandbox_result(ProcessOutcome::Denied);
            result.diagnostic = Some(error.to_string());
            return result;
        }
    };
    let temp_directory = match tempfile::Builder::new()
        .prefix("rejentt-sandbox-")
        .tempdir()
    {
        Ok(directory) => directory,
        Err(error) => return setup_failed(error.to_string()),
    };
    let temp_directory_path = match std::fs::canonicalize(temp_directory.path()) {
        Ok(path) => path,
        Err(error) => return setup_failed(error.to_string()),
    };
    if temp_directory_path.starts_with(&workspace_path)
        || workspace_path.starts_with(&temp_directory_path)
    {
        return setup_failed("private sandbox temporary directory overlaps the workspace".into());
    }
    let ambient_root = match crate::tools::capture_workspace_root_at(&temp_directory_path) {
        Ok(root) => root,
        Err(_) => return setup_failed("private sandbox temporary directory is unavailable".into()),
    };
    if let Err(message) =
        crate::tools::owner_settings::authority::verify_ambient_writable_authority(&ambient_root)
    {
        return setup_failed(message.into());
    }
    let home_directory = temp_directory_path.join("home");
    if let Err(error) = std::fs::create_dir(&home_directory) {
        return setup_failed(error.to_string());
    }
    let inner_command = match request.command() {
        Ok(command) => command,
        Err(error) => return setup_failed(error.to_string()),
    };
    let (status_reader, status_writer) = match macos_exec_status_pipe() {
        Ok(pipe) => pipe,
        Err(error) => return setup_failed(error.to_string()),
    };
    let status_fd = status_writer.as_raw_fd();
    let payload = std::iter::once(inner_command.get_program().to_os_string())
        .chain(inner_command.get_args().map(std::ffi::OsStr::to_os_string));
    let arguments = match rejentt_sandbox::build_macos_exec_arguments_with_protected_paths(
        payload,
        &workspace_path,
        &temp_directory_path,
        filesystem,
        network,
        status_fd,
        &protected_paths,
    ) {
        Ok(arguments) => arguments,
        Err(error) => return setup_failed(error.to_string()),
    };
    let mut command = Command::new(rejentt_sandbox::MACOS_SEATBELT_EXECUTABLE);
    command
        .args(arguments)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C")
        .env("HOME", &home_directory)
        .env("TMPDIR", &temp_directory_path)
        .stdin(if session.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let terminal = match prepare_native_output(&mut command, request.tty, session.is_some()) {
        Ok(terminal) => terminal,
        Err(error) => return setup_failed(error.to_string()),
    };
    // Keep the marker pipe private to sandbox-exec and its short-lived shell trampoline. The
    // shell closes it before `exec`, so payload descendants cannot hold the host reader open.
    // Pin cwd to the captured workspace tree and check its pathname against the captured root in
    // the child immediately before exec; a replaced root never redirects the working directory.
    let workspace_path_c = match std::ffi::CString::new(workspace_path.as_os_str().as_bytes()) {
        Ok(path) => path,
        Err(_) => return setup_failed("sandbox workspace path contains a NUL byte".into()),
    };
    let workspace_directory_fd = workspace_directory.as_raw_fd();
    let cwd_directory_fd = cwd_directory.as_raw_fd();
    // SAFETY: the post-fork callback uses only async-signal-safe descriptor operations, writes no
    // shared Rust state, and returns OS errors before exec if the captured path is replaced.
    unsafe {
        command.pre_exec(move || {
            if libc::fchdir(cwd_directory_fd) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut captured = std::mem::zeroed::<libc::stat>();
            let mut current = std::mem::zeroed::<libc::stat>();
            if libc::fstat(workspace_directory_fd, &mut captured) != 0
                || libc::fstatat(
                    libc::AT_FDCWD,
                    workspace_path_c.as_ptr(),
                    &mut current,
                    libc::AT_SYMLINK_NOFOLLOW,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if captured.st_dev != current.st_dev
                || captured.st_ino != current.st_ino
                || current.st_mode & libc::S_IFMT != libc::S_IFDIR
            {
                return Err(io::Error::from_raw_os_error(libc::ESTALE));
            }
            let flags = libc::fcntl(status_fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(status_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let session_registry_owner = session
        .as_ref()
        .map(|launch| (launch.registry, launch.owner));
    let mut session = session;
    if let Some(launch) = session.as_mut() {
        launch.sandbox_evidence = Some(
            rejentt_sandbox::SandboxIsolationEvidence::requested_macos_exec(
                filesystem == ExecFilesystemAccess::WorkspaceWrite,
                network == ExecNetworkAccess::Restricted,
            ),
        );
    }
    let captured_metadata = match workspace_directory.metadata() {
        Ok(metadata) => metadata,
        Err(error) => return setup_failed(error.to_string()),
    };
    let current_metadata = match std::fs::symlink_metadata(&workspace_path) {
        Ok(metadata) => metadata,
        Err(error) => return setup_failed(error.to_string()),
    };
    if !captured_metadata.is_dir()
        || !current_metadata.is_dir()
        || captured_metadata.dev() != current_metadata.dev()
        || captured_metadata.ino() != current_metadata.ino()
    {
        return setup_failed("the task workspace path changed during sandbox setup".into());
    }
    // Test seams run after the parent-side check so native fixtures can exercise the child's
    // descriptor-pinned pre-exec identity check in the last pathname race window.
    before_spawn();
    let private_directory = Arc::new(MacosPrivateDirectory::new(temp_directory, ambient_root));
    if let Some(launch) = session.as_mut() {
        let existing_barrier = launch.cleanup_barrier.take();
        let directory = Arc::clone(&private_directory);
        launch.cleanup_barrier = Some(Arc::new(move || {
            existing_barrier.as_ref().is_none_or(|barrier| barrier())
                && directory.remove_after_process_cleanup().is_ok()
        }));
    }
    let started = Instant::now();
    let run_id = uuid::Uuid::new_v4();
    let mut result = run_prepared_command(PreparedHostProcess {
        command,
        terminal,
        cancelled,
        spawn_gate,
        wall_limit,
        output_limit,
        observer,
        started,
        run_id,
        profile: crate::ProcessExecutionProfile::SandboxedExecCommandV1,
        nested_process_group: None,
        session,
    });
    drop(status_writer);
    let payload_started = apply_macos_startup_status(
        &mut result,
        read_macos_exec_status(status_reader),
        |process_id| {
            session_registry_owner
                .is_some_and(|(registry, owner)| registry.settle_failed_startup(process_id, owner))
        },
    );
    let mut evidence = rejentt_sandbox::SandboxIsolationEvidence::requested_macos_exec(
        filesystem == ExecFilesystemAccess::WorkspaceWrite,
        network == ExecNetworkAccess::Restricted,
    );
    if payload_started {
        evidence.mark_macos_exec_applied();
        if let (Some(process_id), Some((registry, owner))) =
            (result.session_id, session_registry_owner)
        {
            let _ = registry.set_sandbox_evidence(process_id, owner, evidence.clone());
        }
    }
    result.sandbox_evidence = Some(evidence);
    if result.cleanup_confirmed {
        // Also covers non-session execution and authorization failures before registration.
        if let Err(error) = private_directory.remove_after_process_cleanup() {
            result.outcome = ProcessOutcome::OutcomeUnknown;
            result.cleanup_confirmed = false;
            result.recovery_hold = true;
            let note = format!("private sandbox temporary directory cleanup failed: {error}");
            result.diagnostic = Some(match result.diagnostic.take() {
                Some(existing) => format!("{existing}; {note}"),
                None => note,
            });
        }
    }
    if !result.cleanup_confirmed && result.outcome != ProcessOutcome::Running {
        let note = format!(
            "private sandbox temporary directory cleanup unconfirmed: {}",
            temp_directory_path.display()
        );
        result.diagnostic = Some(match result.diagnostic.take() {
            Some(existing) => format!("{existing}; {note}"),
            None => note,
        });
    }
    result
}

/// After the spawn boundary, dropping a handle is not evidence that the child is gone.
/// The session cleanup probe owns removal, retries failures, and holds the workspace lease
/// until both the native process and its private files are confirmed gone.
#[cfg(target_os = "macos")]
struct MacosPrivateDirectory(std::sync::Mutex<Option<crate::tools::WorkspaceRoot>>);

#[cfg(target_os = "macos")]
impl MacosPrivateDirectory {
    fn new(temp: tempfile::TempDir, captured: crate::tools::WorkspaceRoot) -> Self {
        // Preserve the directory on unconfirmed shutdown, even if session registration fails.
        let _ = temp.keep();
        Self(std::sync::Mutex::new(Some(captured)))
    }

    fn remove_after_process_cleanup(&self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let mut owned = self
            .0
            .lock()
            .map_err(|_| io::Error::other("sandbox cleanup state unavailable"))?;
        let Some(root) = owned.as_ref() else {
            return Ok(());
        };
        let captured = root.identity()?;
        let current = std::fs::symlink_metadata(root.path())?;
        if !current.is_dir() || current.dev() != captured.volume || current.ino() != captured.file {
            return Err(io::Error::other(
                "private sandbox temporary directory identity changed",
            ));
        }
        std::fs::remove_dir_all(root.path())?;
        match std::fs::symlink_metadata(root.path()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                *owned = None;
                Ok(())
            }
            Err(error) => Err(error),
            Ok(_) => Err(io::Error::other(
                "private sandbox temporary directory still present",
            )),
        }
    }
}

// The classification logic is independent of Seatbelt, so non-macOS unit tests can also
// verify that missing or unreadable startup evidence never claims an unproved outcome.
#[cfg(any(target_os = "macos", test))]
fn apply_macos_startup_status(
    result: &mut ProcessResult,
    marker: io::Result<bool>,
    settle: impl FnOnce(i32) -> bool,
) -> bool {
    let error = match marker {
        Ok(true) => return true,
        Ok(false) => None,
        Err(error) => Some(error.to_string()),
    };
    // The trampoline exits before exec if writing the marker fails. A confirmed empty
    // pipe therefore differs from a read error: the latter cannot rule out payload effects.
    match result.outcome {
        ProcessOutcome::Running => {
            let settled = result.session_id.take().is_some_and(settle);
            result.cleanup_confirmed = settled;
            result.recovery_hold = !settled;
        }
        ProcessOutcome::Denied
        | ProcessOutcome::Cancelled
        | ProcessOutcome::SpawnFailed
        | ProcessOutcome::HostExecutionUnavailable
        | ProcessOutcome::SandboxUnavailable
        | ProcessOutcome::OutcomeUnknown => return false,
        _ => {}
    }
    result.outcome = if error.is_none() && result.cleanup_confirmed {
        ProcessOutcome::SandboxSetupFailed
    } else {
        // Unknown execution with confirmed cleanup still needs workspace revision accounting.
        // Only unconfirmed cleanup requires a recovery hold.
        result.recovery_hold |= !result.cleanup_confirmed;
        ProcessOutcome::OutcomeUnknown
    };
    if let Some(error) = error {
        result.diagnostic = Some(format!(
            "Seatbelt startup acknowledgement could not be verified: {error}"
        ));
    } else if result.diagnostic.is_none() {
        result.diagnostic = Some(format!(
            "Seatbelt did not start the payload under the requested profile{}",
            if result.stderr.is_empty() {
                String::new()
            } else {
                format!(": {}", result.stderr.trim())
            }
        ));
    }
    false
}

#[cfg(target_os = "macos")]
fn macos_exec_status_pipe() -> io::Result<(std::fs::File, std::fs::File)> {
    use std::os::fd::{AsRawFd, FromRawFd};

    let mut descriptors = [-1; 2];
    // SAFETY: `descriptors` points to two writable raw fds and pipe initializes both on success.
    if unsafe { libc::pipe(descriptors.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful pipe returned two distinct owned descriptors.
    let reader = unsafe { std::fs::File::from_raw_fd(descriptors[0]) };
    // SAFETY: successful pipe returned two distinct owned descriptors.
    let writer = unsafe { std::fs::File::from_raw_fd(descriptors[1]) };
    for descriptor in [reader.as_raw_fd(), writer.as_raw_fd()] {
        // SAFETY: fcntl only reads or updates descriptor flags for an owned live pipe endpoint.
        let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
        if flags < 0
            // SAFETY: F_SETFD updates only the descriptor flags for this owned endpoint.
            || unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((reader, writer))
}

#[cfg(any(target_os = "macos", all(unix, test)))]
fn read_macos_exec_status(reader: std::fs::File) -> io::Result<bool> {
    let mut bytes = Vec::new();
    reader.take(8).read_to_end(&mut bytes)?;
    match bytes.as_slice() {
        [1] => Ok(true),
        [] => Ok(false),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Seatbelt startup acknowledgement",
        )),
    }
}

#[cfg(target_os = "macos")]
fn capture_macos_workspace_protections(
    workspace: &std::path::Path,
    cancelled: &AtomicBool,
) -> io::Result<Vec<PathBuf>> {
    use std::collections::HashMap;
    use std::os::unix::fs::MetadataExt;

    const PROTECTED_NAMES: [&str; 5] = [".git", ".agents", ".codex", ".rejentt", ".aws"];

    #[derive(Clone, Copy, Eq, PartialEq)]
    struct Snapshot {
        dev: u64,
        ino: u64,
        mode: u32,
        nlink: u64,
        size: u64,
        mtime: i64,
        mtime_nsec: i64,
        ctime: i64,
        ctime_nsec: i64,
    }
    impl Snapshot {
        fn from(metadata: &std::fs::Metadata) -> Self {
            Self {
                dev: metadata.dev(),
                ino: metadata.ino(),
                mode: metadata.mode(),
                nlink: metadata.nlink(),
                size: metadata.size(),
                mtime: metadata.mtime(),
                mtime_nsec: metadata.mtime_nsec(),
                ctime: metadata.ctime(),
                ctime_nsec: metadata.ctime_nsec(),
            }
        }
    }

    let root_metadata = std::fs::symlink_metadata(workspace)?;
    if !root_metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace root changed into a non-directory",
        ));
    }
    let root_snapshot = Snapshot::from(&root_metadata);
    let mut pending = vec![workspace.to_path_buf()];
    let mut scanned_directories = Vec::<(PathBuf, Snapshot)>::new();
    let mut hardlinks = HashMap::<(u64, u64), (u64, Vec<(PathBuf, Snapshot)>)>::new();
    let mut protected = Vec::<(PathBuf, Snapshot)>::new();

    while let Some(directory) = pending.pop() {
        if cancelled.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "workspace protection scan was cancelled",
            ));
        }
        let directory_snapshot = Snapshot::from(&std::fs::symlink_metadata(&directory)?);
        scanned_directories.push((directory.clone(), directory_snapshot));
        for entry in std::fs::read_dir(&directory)? {
            if cancelled.load(Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "workspace protection scan was cancelled",
                ));
            }
            let entry = entry?;
            let path = entry.path();
            let metadata = std::fs::symlink_metadata(&path)?;
            let snapshot = Snapshot::from(&metadata);
            if snapshot.dev != root_snapshot.dev {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "workspace protection scan crossed a filesystem boundary",
                ));
            }
            if PROTECTED_NAMES.contains(&entry.file_name().to_str().unwrap_or_default()) {
                if metadata.file_type().is_symlink() || !(metadata.is_dir() || metadata.is_file()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "workspace metadata path {} is not a regular file or directory",
                            path.display()
                        ),
                    ));
                }
                protected.push((path, snapshot));
                continue;
            }
            if metadata.is_file() && snapshot.nlink > 1 {
                let group = hardlinks
                    .entry((snapshot.dev, snapshot.ino))
                    .or_insert_with(|| (snapshot.nlink, Vec::new()));
                if group.0 != snapshot.nlink {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "workspace hardlink count changed during protection scan",
                    ));
                }
                group.1.push((path, snapshot));
            } else if metadata.is_dir() {
                pending.push(path);
            }
        }
        if Snapshot::from(&std::fs::symlink_metadata(&directory)?) != directory_snapshot {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "workspace directory changed during protection scan",
            ));
        }
    }

    for (directory, snapshot) in scanned_directories {
        if Snapshot::from(&std::fs::symlink_metadata(&directory)?) != snapshot {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "workspace directory changed during protection scan",
            ));
        }
    }
    for (path, snapshot) in &protected {
        if Snapshot::from(&std::fs::symlink_metadata(path)?) != *snapshot {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "workspace metadata path changed during protection scan",
            ));
        }
    }
    for ((device, inode), (link_count, aliases)) in hardlinks {
        for (path, snapshot) in &aliases {
            let current = Snapshot::from(&std::fs::symlink_metadata(path)?);
            if current.dev != device
                || current.ino != inode
                || current.nlink != link_count
                || current != *snapshot
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "workspace hardlink group changed during protection scan",
                ));
            }
        }
        if u128::from(link_count) > aliases.len() as u128 {
            protected.extend(aliases);
        }
    }
    protected.sort_by(|left, right| left.0.cmp(&right.0));
    protected.dedup_by(|left, right| left.0 == right.0);
    Ok(protected.into_iter().map(|(path, _)| path).collect())
}

/// Unsupported platforms return a typed unavailable result and never invoke the host runner.
#[cfg(all(
    test,
    not(any(target_os = "linux", target_os = "macos", target_os = "windows"))
))]
pub(crate) fn run_sandboxed_exec_command_observed(
    _request: &HostProcessRequest,
    _workspace: &crate::tools::WorkspaceRoot,
    _policy: crate::tools::permission_policy::TaskExecutionPolicy,
    _cancelled: Arc<AtomicBool>,
    _spawn_gate: SpawnAuthorizationGate,
    _observer: &mut dyn ProcessOutputObserver,
) -> ProcessResult {
    run_sandboxed_exec_command_with_session(
        _request,
        _workspace,
        _policy,
        _cancelled,
        _spawn_gate,
        _observer,
        None,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn run_sandboxed_exec_command_with_session(
    _request: &HostProcessRequest,
    _workspace: &crate::tools::WorkspaceRoot,
    _policy: crate::tools::permission_policy::TaskExecutionPolicy,
    _cancelled: Arc<AtomicBool>,
    _spawn_gate: SpawnAuthorizationGate,
    _observer: &mut dyn ProcessOutputObserver,
    _session: Option<ProcessSessionLaunch<'_, '_>>,
) -> ProcessResult {
    ProcessResult::sandbox_exec_unavailable(
        "no native sandbox backend is available for general exec_command on this host",
    )
}

#[cfg(all(test, any(unix, windows)))]
fn run_with_limits(
    request: &HostProcessRequest,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    wall_limit: impl Into<Option<Duration>>,
    output_limit: usize,
) -> ProcessResult {
    run_with_limits_and_observer(
        request,
        cancelled,
        spawn_gate,
        wall_limit.into(),
        output_limit,
        &mut super::discard_process_output,
    )
}

#[cfg(all(test, unix))]
fn run_with_limits_and_observer(
    request: &HostProcessRequest,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    wall_limit: impl Into<Option<Duration>>,
    output_limit: usize,
    observer: &mut dyn ProcessOutputObserver,
) -> ProcessResult {
    run_with_profile_and_observer(
        request,
        cancelled,
        spawn_gate,
        wall_limit,
        output_limit,
        observer,
        ProcessExecutionLaunch {
            profile: crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1,
            session: None,
        },
    )
}

#[cfg(unix)]
fn run_with_profile_and_observer(
    request: &HostProcessRequest,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    wall_limit: impl Into<Option<Duration>>,
    output_limit: usize,
    observer: &mut dyn ProcessOutputObserver,
    launch: ProcessExecutionLaunch<'_, '_>,
) -> ProcessResult {
    let ProcessExecutionLaunch { profile, session } = launch;
    let host_result = |details| host_result_for_profile(details, profile);
    let started = Instant::now();
    let run_id = uuid::Uuid::new_v4();
    if cancelled.load(Ordering::SeqCst) {
        return host_result(HostResultDetails::empty(
            ProcessOutcome::Cancelled,
            output_limit,
            0,
        ));
    }

    let mut command = match request.command() {
        Ok(command) => command,
        Err(error) => {
            return host_result(
                HostResultDetails::empty(
                    ProcessOutcome::SpawnFailed,
                    output_limit,
                    started.elapsed().as_millis() as u64,
                )
                .with_diagnostic(error.to_string()),
            )
        }
    };
    let Some(working_directory) = request.working_directory.as_deref() else {
        return host_result(
            HostResultDetails::empty(
                ProcessOutcome::SpawnFailed,
                output_limit,
                started.elapsed().as_millis() as u64,
            )
            .with_diagnostic("task workspace is unavailable for shell execution"),
        );
    };
    command
        .current_dir(working_directory)
        .stdin(if session.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // A private process group enables cleanup of ordinary descendants. Full Access still permits
    // a child to deliberately escape the group; incomplete cleanup must never report success.
    let terminal = match prepare_native_output(&mut command, request.tty, session.is_some()) {
        Ok(terminal) => terminal,
        Err(error) => {
            return host_result(
                HostResultDetails::empty(ProcessOutcome::HostExecutionUnavailable, output_limit, 0)
                    .with_diagnostic(error.to_string()),
            );
        }
    };
    run_prepared_command(PreparedHostProcess {
        command,
        terminal,
        cancelled,
        spawn_gate,
        wall_limit: wall_limit.into(),
        output_limit,
        observer,
        started,
        run_id,
        profile,
        nested_process_group: None,
        #[cfg(target_os = "linux")]
        metadata_guard: None,
        #[cfg(target_os = "linux")]
        network_launch: None,
        #[cfg(target_os = "linux")]
        result_observer: None,
        session,
    })
}

#[cfg(unix)]
struct PreparedHostProcess<'a, 'hook> {
    command: Command,
    terminal: Option<TerminalOutput>,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    wall_limit: Option<Duration>,
    output_limit: usize,
    observer: &'a mut dyn ProcessOutputObserver,
    started: Instant,
    run_id: uuid::Uuid,
    profile: crate::ProcessExecutionProfile,
    nested_process_group: Option<NestedProcessGroup>,
    #[cfg(target_os = "linux")]
    metadata_guard: Option<Arc<rejentt_sandbox::LinuxMetadataGuard>>,
    #[cfg(target_os = "linux")]
    network_launch: Option<LinuxRouteLaunch>,
    #[cfg(target_os = "linux")]
    result_observer: Option<super::ProcessSessionFinalizer>,
    session: Option<ProcessSessionLaunch<'a, 'hook>>,
}

#[cfg(unix)]
struct TerminalOutput(std::fs::File);

#[cfg(unix)]
impl Read for TerminalOutput {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buffer) {
            // Linux reports hangup as EIO once the last slave descriptor closes.
            Err(error) if cfg!(target_os = "linux") && error.raw_os_error() == Some(libc::EIO) => {
                Ok(0)
            }
            result => result,
        }
    }
}

#[cfg(unix)]
fn prepare_native_output(
    command: &mut Command,
    tty: bool,
    interactive_session: bool,
) -> io::Result<Option<TerminalOutput>> {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;

    if !tty {
        command.process_group(0);
        return Ok(None);
    }
    let terminal = if interactive_session {
        rejentt_pty::pty::attach_interactive_terminal(command, Default::default())
            .map_err(io::Error::other)?
    } else {
        rejentt_pty::pty::attach_output_terminal(command, Default::default())
            .map_err(io::Error::other)?
    };
    if !interactive_session {
        set_nonblocking(terminal.as_raw_fd())?;
    }
    Ok(Some(TerminalOutput(terminal)))
}

#[cfg(unix)]
fn take_native_output(
    child: &mut Child,
    terminal: Option<TerminalOutput>,
) -> io::Result<(Box<dyn Read>, Box<dyn Read>)> {
    use std::os::fd::AsRawFd;

    if let Some(terminal) = terminal {
        return Ok((Box::new(terminal), Box::new(io::empty())));
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout pipe"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing stderr pipe"))?;
    set_nonblocking(stdout.as_raw_fd())?;
    set_nonblocking(stderr.as_raw_fd())?;
    Ok((Box::new(stdout), Box::new(stderr)))
}

#[cfg(unix)]
fn run_prepared_command(prepared: PreparedHostProcess<'_, '_>) -> ProcessResult {
    let PreparedHostProcess {
        command,
        terminal,
        cancelled,
        spawn_gate,
        wall_limit,
        output_limit,
        observer,
        started,
        run_id,
        profile,
        nested_process_group,
        #[cfg(target_os = "linux")]
        metadata_guard,
        #[cfg(target_os = "linux")]
        mut network_launch,
        #[cfg(target_os = "linux")]
        result_observer,
        session,
    } = prepared;

    let reservation = match session.as_ref() {
        Some(launch) => match launch.registry.try_reserve(launch.owner) {
            Some(slot) => {
                #[cfg(target_os = "linux")]
                let slot = match result_observer {
                    Some(observer) => slot.observe_results(observer),
                    None => slot,
                };
                #[cfg(target_os = "linux")]
                let slot = if network_launch.is_some() {
                    slot.defer_startup()
                } else {
                    slot
                };
                Some(slot)
            }
            None => {
                return host_result_for_profile(
                    HostResultDetails::empty(
                        if cancelled.load(Ordering::SeqCst) {
                            ProcessOutcome::Cancelled
                        } else {
                            ProcessOutcome::HostExecutionUnavailable
                        },
                        output_limit,
                        started.elapsed().as_millis() as u64,
                    )
                    .with_diagnostic(SESSION_CAPACITY_DIAGNOSTIC),
                    profile,
                )
            }
        },
        None => None,
    };

    #[cfg(target_os = "linux")]
    let resumable_native =
        session.is_some() && profile == crate::ProcessExecutionProfile::SandboxedExecCommandV1;
    #[cfg(target_os = "linux")]
    let (spawn, spawn_parent): (SpawnAction, _) = {
        let (parent, receive_parent) = std::sync::mpsc::sync_channel(1);
        let broker = network_launch.as_mut().and_then(|launch| {
            launch
                .broker_command
                .take()
                .map(|command| (command, Arc::clone(&launch.broker_slot)))
        });
        (
            Box::new(move |mut command| {
                if !resumable_native {
                    return command.spawn();
                }
                // The original gate stays locked until this actual native spawn
                // reports its result; the worker captures no permission grant.
                let (mut child, owner) =
                    linux_spawn_parent::LinuxSpawnParent::spawn_with_broker(command, broker)?;
                if parent.send(owner).is_err() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(io::Error::other("native spawn ownership handoff failed"));
                }
                Ok(child)
            }),
            receive_parent,
        )
    };
    #[cfg(not(target_os = "linux"))]
    let spawn: SpawnAction = Box::new(|mut command| command.spawn());
    let mut child = match spawn_gate(command, spawn) {
        Ok(child) => child,
        Err(SpawnGateError::Denied) => {
            let outcome = if cancelled.load(Ordering::SeqCst) {
                ProcessOutcome::Cancelled
            } else {
                ProcessOutcome::Denied
            };
            return host_result_for_profile(
                HostResultDetails::empty(
                    outcome,
                    output_limit,
                    started.elapsed().as_millis() as u64,
                ),
                profile,
            );
        }
        Err(SpawnGateError::Spawn(error)) => {
            return host_result_for_profile(
                HostResultDetails::empty(
                    ProcessOutcome::SpawnFailed,
                    output_limit,
                    started.elapsed().as_millis() as u64,
                )
                .with_diagnostic(error.to_string()),
                profile,
            )
        }
    };
    #[cfg(target_os = "linux")]
    let spawn_parent = {
        let parent = spawn_parent.try_recv().ok();
        if resumable_native && parent.is_none() {
            // A gate must never return a child without the authorized native
            // lifetime handoff. Terminate our own child and retain uncertainty.
            let _ = signal_process_group(child.id(), libc::SIGKILL);
            let _ = child.kill();
            let _ = child.wait();
            // Without the native owner we cannot prove tree-wide cleanup.
            std::mem::forget(session.and_then(|session| session.guard));
            return host_result_for_profile(
                HostResultDetails {
                    outcome: ProcessOutcome::OutcomeUnknown,
                    diagnostic: Some(
                        "native spawn ownership unavailable; termination requested".into(),
                    ),
                    stdout: String::new(),
                    stderr: String::new(),
                    cleanup_confirmed: false,
                    recovery_hold: true,
                    output_limit,
                    output_bytes: 0,
                    truncated: false,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                },
                profile,
            );
        }
        std::sync::Mutex::new(parent)
    };
    let process_group = child.id();
    #[cfg(target_os = "linux")]
    if let Some(nested_process_group) = &nested_process_group {
        nested_process_group.set_supervisor_pid(process_group);
    }
    if let Some(session) = session {
        #[cfg(target_os = "linux")]
        let mut session = session;
        let nested_for_termination = nested_process_group.clone();
        #[cfg(target_os = "linux")]
        let route_guard = network_launch
            .as_ref()
            .filter(|launch| launch.route.is_scoped())
            .and_then(|launch| launch.resource_guard.clone());
        #[cfg(target_os = "linux")]
        let scoped_cleanup_guard = route_guard.clone();
        let terminator = Box::new(move || {
            #[cfg(target_os = "linux")]
            if let Some(guard) = &route_guard {
                guard.terminate_managed_route();
            }
            if let Some(nested_process_group) = &nested_for_termination {
                nested_process_group.terminate();
            }
            let _ = signal_process_group(process_group, libc::SIGKILL);
        });
        let nested_for_probe = nested_process_group.clone();
        let cleanup_barrier = session.cleanup_barrier.clone();
        let cleanup_probe: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
            let deadline = Instant::now() + CLEANUP_WAIT;
            loop {
                let host_group_cleaned =
                    matches!(signal_process_group(process_group, 0), Ok(false));
                let nested_cleaned = nested_for_probe
                    .as_ref()
                    .is_none_or(NestedProcessGroup::cleaned);
                // Revocation may kill Bubblewrap in the middle of its status
                // record. In a scoped route, the exact cgroup is an independent
                // cleanup proof: both the supervisor and broker enter it
                // before exec and their descendants inherit it.
                #[cfg(target_os = "linux")]
                let nested_cleaned = nested_cleaned
                    || (host_group_cleaned
                        && scoped_cleanup_guard
                            .as_ref()
                            .is_some_and(|guard| guard.finish()));
                // Still require every remaining proof, including broker reap
                // and status-pipe closure, before releasing the process owner.
                if host_group_cleaned
                    && nested_cleaned
                    && cleanup_barrier.as_ref().is_none_or(|barrier| barrier())
                {
                    #[cfg(target_os = "linux")]
                    if metadata_guard
                        .as_ref()
                        .is_some_and(|guard| guard.confirm_cleanup().is_err())
                    {
                        return false;
                    }
                    #[cfg(target_os = "linux")]
                    {
                        // Release the creating Linux thread only after actual
                        // cleanup, not the short-lived frontend turn. Keep it
                        // separate from any intentionally held workspace lease.
                        let Ok(mut parent) = spawn_parent.lock() else {
                            return false;
                        };
                        drop(parent.take());
                    }
                    return true;
                }
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(POLL_INTERVAL);
            }
        });
        let spawn_result = if let Some(TerminalOutput(master)) = terminal {
            rejentt_pty::spawn_from_std_child_with_pty_blocking(child, master, terminator)
        } else {
            rejentt_pty::spawn_from_std_child_blocking(child, terminator, false)
        };
        let spawned = match spawn_result {
            Ok(spawned) => spawned,
            Err(error) => {
                // The transport requests tree termination and reaps the leader.
                // Only the host can confirm descendants and backend cleanup.
                let cleanup_confirmed =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cleanup_probe()))
                        .unwrap_or(false);
                if !cleanup_confirmed {
                    std::mem::forget(session.guard);
                }
                let mut result = host_result_for_profile(
                    HostResultDetails {
                        outcome: ProcessOutcome::OutcomeUnknown,
                        diagnostic: Some(format!(
                            "authorized child could not be attached to a process session: {error}"
                        )),
                        stdout: String::new(),
                        stderr: String::new(),
                        cleanup_confirmed,
                        recovery_hold: !cleanup_confirmed,
                        output_limit,
                        output_bytes: 0,
                        truncated: false,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                    },
                    profile,
                );
                result.run_id = run_id;
                return result;
            }
        };
        let process_id = match reservation
            .expect("session launch reserved its slot")
            .insert(
                spawned,
                super::ProcessSessionInsert {
                    owner: session.owner,
                    profile,
                    run_id,
                    output_limit,
                    timeout: {
                        #[cfg(target_os = "linux")]
                        let wall_limit = if network_launch.is_some() {
                            wall_limit.map(|limit| limit.saturating_sub(started.elapsed()))
                        } else {
                            wall_limit
                        };
                        wall_limit
                    },
                    cancelled: Arc::clone(&cancelled),
                    cleanup_probe,
                    finalizer: session.finalizer,
                    sandbox_evidence: session.sandbox_evidence,
                    guard: session.guard,
                },
            ) {
            Ok(process_id) => process_id,
            Err(error) => {
                let mut result = host_result_for_profile(
                    HostResultDetails::empty(
                        error.outcome,
                        output_limit,
                        started.elapsed().as_millis() as u64,
                    )
                    .with_diagnostic(
                        "process session could not be registered; termination was requested",
                    ),
                    profile,
                );
                result.cleanup_confirmed = error.cleanup_confirmed;
                result.recovery_hold = !error.cleanup_confirmed;
                result.run_id = run_id;
                return result;
            }
        };
        #[cfg(target_os = "linux")]
        if let Some(launch) = &mut network_launch {
            let timeout = || {
                wall_limit
                    .map(|limit| limit.saturating_sub(started.elapsed()))
                    .unwrap_or(Duration::from_secs(15))
                    .min(Duration::from_secs(15))
            };
            let mut authority_denied = false;
            let mut ack_sent = false;
            let setup = if launch.route.is_scoped() {
                let authorization = match session.network_dns_authorization.as_mut() {
                    Some(gate) => gate(&mut || {
                        if cancelled.load(Ordering::SeqCst) {
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "native route cancelled before DNS authorization",
                            ));
                        }
                        if wall_limit.is_some_and(|limit| started.elapsed() >= limit) {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "native route startup deadline",
                            ));
                        }
                        launch.route.authorize_scoped_broker()?;
                        Ok(())
                    })
                    .map_err(|error| match error {
                        SpawnGateError::Denied => {
                            authority_denied = true;
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "scoped broker DNS authority changed before resolution",
                            )
                        }
                        SpawnGateError::Spawn(error) => error,
                    }),
                    None => {
                        authority_denied = true;
                        Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "missing scoped broker DNS authority",
                        ))
                    }
                };
                authorization.and_then(|()| {
                    launch
                        .route
                        .wait_for_scoped_broker_dns(&cancelled, timeout())
                })
            } else {
                Ok(())
            };
            let setup = setup
                .and_then(|()| launch.route.confirm(&cancelled, timeout()))
                .and_then(|()| {
                    // The original host wait callback can observe cancellation or revoke policy
                    // once genuine readiness arrives, before releasing the untrusted payload.
                    if session
                        .owner_wait
                        .as_deref_mut()
                        .is_some_and(|wait| wait().is_break())
                    {
                        cancelled.store(true, Ordering::SeqCst);
                    }

                    if cancelled.load(Ordering::SeqCst) {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "native route cancelled",
                        ));
                    }
                    if wall_limit.is_some_and(|limit| started.elapsed() >= limit) {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "native route startup deadline",
                        ));
                    }
                    if launch.route.is_scoped() {
                        let mut slot = launch
                            .broker_slot
                            .lock()
                            .map_err(|_| io::Error::other("broker owner unavailable"))?;
                        if slot
                            .as_mut()
                            .ok_or_else(|| io::Error::other("broker unavailable"))?
                            .try_wait()?
                            .is_some()
                        {
                            return Err(io::Error::other(
                                "broker exited before payload acknowledgement",
                            ));
                        }
                    }
                    let gate = session.network_acknowledgement.as_mut().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "missing native route authority",
                        )
                    })?;
                    gate(&mut || {
                        if cancelled.load(Ordering::SeqCst) {
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "native route cancelled",
                            ));
                        }
                        if wall_limit.is_some_and(|limit| started.elapsed() >= limit) {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "native route startup deadline",
                            ));
                        }
                        launch.route.acknowledge()?;
                        ack_sent = true;
                        if !session.registry.confirm_startup(process_id, session.owner) {
                            return Err(io::Error::other(
                                "verified native startup owner unavailable",
                            ));
                        }
                        Ok(())
                    })
                    .map_err(|error| match error {
                        SpawnGateError::Denied => {
                            authority_denied = true;
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "native route authority changed before ACK",
                            )
                        }
                        SpawnGateError::Spawn(error) => error,
                    })
                });
            if let Err(error) = setup {
                let outcome = if ack_sent {
                    ProcessOutcome::OutcomeUnknown
                } else if cancelled.load(Ordering::SeqCst) {
                    ProcessOutcome::Cancelled
                } else if wall_limit.is_some_and(|limit| started.elapsed() >= limit) {
                    ProcessOutcome::TimedOut
                } else if authority_denied {
                    ProcessOutcome::Denied
                } else {
                    ProcessOutcome::SandboxSetupFailed
                };
                drop(network_launch.take());
                let mut result = session
                    .registry
                    .settle_failed_network_startup(process_id, session.owner)
                    .unwrap_or_else(|| {
                        let mut result = host_result_for_profile(
                            HostResultDetails::empty(
                                ProcessOutcome::OutcomeUnknown,
                                output_limit,
                                started.elapsed().as_millis() as u64,
                            ),
                            profile,
                        );
                        result.cleanup_confirmed = false;
                        result.recovery_hold = true;
                        result.run_id = run_id;
                        result
                    });
                result.session_id = None;
                if result.cleanup_confirmed {
                    result.outcome = if outcome == ProcessOutcome::SandboxSetupFailed
                        && is_bubblewrap_namespace_unavailable(&result.stderr)
                    {
                        ProcessOutcome::SandboxUnavailable
                    } else {
                        outcome
                    };
                    result.diagnostic = Some(format!("native network setup failed: {error}"));
                } else {
                    result.outcome = ProcessOutcome::OutcomeUnknown;
                    result.recovery_hold = true;
                    result.diagnostic = Some(format!(
                        "native network setup failed; cleanup unconfirmed: {error}"
                    ));
                }
                return result;
            }
            launch.ready.store(true, Ordering::Release);
        }
        let request = super::ProcessSessionPoll {
            process_id,
            owner: session.owner,
            input: None,
            close_stdin: false,
            yield_time: Some(session.yield_time),
            max_output_tokens: session.max_output_tokens,
            initial_exec: true,
            empty_poll: false,
        };
        let result = match session.owner_wait {
            Some(hook) => {
                session
                    .registry
                    .poll_with_owner_wait(request, observer, None, Some(hook))
            }
            None => session.registry.poll(request, observer),
        };
        return match result {
            Ok(result) => result,
            Err(outcome) => {
                session
                    .registry
                    .terminate(process_id, session.owner, outcome);
                let mut result = host_result_for_profile(
                    HostResultDetails::empty(
                        outcome,
                        output_limit,
                        started.elapsed().as_millis() as u64,
                    )
                    .with_diagnostic(
                        "process session state was unavailable; termination was requested",
                    ),
                    profile,
                );
                result.cleanup_confirmed = false;
                result.recovery_hold = true;
                result.run_id = run_id;
                result
            }
        };
    }
    let (mut stdout, mut stderr) = match take_native_output(&mut child, terminal) {
        Ok(output) => output,
        Err(error) => {
            return finish_without_readers(
                &mut child,
                process_group,
                started,
                output_limit,
                profile,
                nested_process_group.as_ref(),
                &format!("host process output could not be supervised: {error}"),
            );
        }
    };

    let mut output = CapturedOutput::default();
    let mut stdout_eof = false;
    let mut stderr_eof = false;
    let mut terminal_outcome = None;
    let mut terminal_diagnostic = None;
    let mut leader_exited = false;
    let mut output_delivery = ProcessOutputDelivery::new(run_id, Some(observer));
    let mut watchdog = match ProcessGroupWatchdog::start(
        process_group,
        Arc::clone(&cancelled),
        started,
        wall_limit,
        nested_process_group.clone(),
    ) {
        Ok(watchdog) => watchdog,
        Err(_) => {
            return finish_without_readers(
                &mut child,
                process_group,
                started,
                output_limit,
                profile,
                nested_process_group.as_ref(),
                "host process watchdog could not be started",
            );
        }
    };
    loop {
        if cancelled.load(Ordering::SeqCst) {
            terminal_outcome = Some(ProcessOutcome::Cancelled);
            break;
        }
        match drain_pipe(
            &mut stdout,
            true,
            &mut output,
            output_limit,
            ProcessOutputStream::Stdout,
            &mut output_delivery,
            true,
        ) {
            Ok(PipeDrainOutcome::Eof) => stdout_eof = true,
            Ok(PipeDrainOutcome::Pending) => {}
            Ok(PipeDrainOutcome::ObserverStopped) => {
                output.observer_stopped = true;
            }
            Err(error) => {
                output.record_observer_panic(&output_delivery);
                terminal_outcome = Some(ProcessOutcome::OutcomeUnknown);
                terminal_diagnostic = Some(error.to_string());
                break;
            }
        }
        if output.observer_stopped {
            terminal_outcome = Some(ProcessOutcome::Cancelled);
            break;
        }
        if let Some(outcome) = watchdog.outcome() {
            terminal_outcome = Some(outcome);
            break;
        }
        match drain_pipe(
            &mut stderr,
            false,
            &mut output,
            output_limit,
            ProcessOutputStream::Stderr,
            &mut output_delivery,
            true,
        ) {
            Ok(PipeDrainOutcome::Eof) => stderr_eof = true,
            Ok(PipeDrainOutcome::Pending) => {}
            Ok(PipeDrainOutcome::ObserverStopped) => {
                output.observer_stopped = true;
            }
            Err(error) => {
                output.record_observer_panic(&output_delivery);
                terminal_outcome = Some(ProcessOutcome::OutcomeUnknown);
                terminal_diagnostic = Some(error.to_string());
                break;
            }
        }
        if output.observer_stopped {
            terminal_outcome = Some(ProcessOutcome::Cancelled);
            break;
        }
        if let Some(outcome) = watchdog.outcome() {
            terminal_outcome = Some(outcome);
            break;
        }
        if wall_limit.is_some_and(|limit| started.elapsed() >= limit) {
            terminal_outcome = Some(ProcessOutcome::TimedOut);
            break;
        }
        match child_exited_without_reaping(&child) {
            Ok(true) => {
                leader_exited = true;
                break;
            }
            Ok(false) => std::thread::sleep(POLL_INTERVAL),
            Err(_) => {
                terminal_outcome = Some(ProcessOutcome::OutcomeUnknown);
                break;
            }
        }
    }

    let watchdog_outcome = watchdog.stop();
    if terminal_outcome.is_none() {
        terminal_outcome = watchdog_outcome;
    }
    let (status, process_group_cleaned) = terminate_process_group(
        process_group,
        &mut child,
        leader_exited,
        nested_process_group.as_ref(),
    );
    let cleanup_deadline = Instant::now() + CLEANUP_WAIT;
    while !(stdout_eof && stderr_eof) && Instant::now() < cleanup_deadline {
        let retain_output = !output.observer_stopped;
        match drain_pipe(
            &mut stdout,
            true,
            &mut output,
            output_limit,
            ProcessOutputStream::Stdout,
            &mut output_delivery,
            retain_output,
        ) {
            Ok(PipeDrainOutcome::Eof) => stdout_eof = true,
            Ok(PipeDrainOutcome::Pending) => {}
            Ok(PipeDrainOutcome::ObserverStopped) => {
                output.observer_stopped = true;
                terminal_outcome = Some(ProcessOutcome::Cancelled);
            }
            Err(error) => {
                if output.record_observer_panic(&output_delivery) {
                    terminal_outcome = Some(ProcessOutcome::OutcomeUnknown);
                    terminal_diagnostic = Some(error.to_string());
                    continue;
                }
                terminal_outcome = Some(ProcessOutcome::OutcomeUnknown);
                terminal_diagnostic = Some(error.to_string());
                break;
            }
        }
        let retain_output = !output.observer_stopped;
        match drain_pipe(
            &mut stderr,
            false,
            &mut output,
            output_limit,
            ProcessOutputStream::Stderr,
            &mut output_delivery,
            retain_output,
        ) {
            Ok(PipeDrainOutcome::Eof) => stderr_eof = true,
            Ok(PipeDrainOutcome::Pending) => {}
            Ok(PipeDrainOutcome::ObserverStopped) => {
                output.observer_stopped = true;
                terminal_outcome = Some(ProcessOutcome::Cancelled);
            }
            Err(error) => {
                if output.record_observer_panic(&output_delivery) {
                    terminal_outcome = Some(ProcessOutcome::OutcomeUnknown);
                    terminal_diagnostic = Some(error.to_string());
                    continue;
                }
                terminal_outcome = Some(ProcessOutcome::OutcomeUnknown);
                terminal_diagnostic = Some(error.to_string());
                break;
            }
        }
        if !(stdout_eof && stderr_eof) {
            std::thread::sleep(POLL_INTERVAL);
        }
    }
    // Sandboxed Linux runs also confirm the namespace child group reported by Bubblewrap.
    // Direct Full Access commands can still deliberately escape their process group.
    let cleanup_confirmed = process_group_cleaned && stdout_eof && stderr_eof;
    let outcome = terminal_outcome.unwrap_or_else(|| match status {
        Some(status) if status.success() => ProcessOutcome::Exited(status.code().unwrap_or(0)),
        Some(status) => status
            .code()
            .map(ProcessOutcome::Exited)
            .unwrap_or_else(|| {
                use std::os::unix::process::ExitStatusExt;
                ProcessOutcome::Signaled(status.signal().unwrap_or(0))
            }),
        None => ProcessOutcome::OutcomeUnknown,
    });
    let mut diagnostic = terminal_diagnostic;
    if !cleanup_confirmed {
        const CLEANUP_DIAGNOSTIC: &str = "original host process-group cleanup or captured-pipe EOF could not be confirmed; a descendant may remain. Processes that escape the group are outside this check";
        if let Some(diagnostic) = &mut diagnostic {
            diagnostic.push_str("; ");
            diagnostic.push_str(CLEANUP_DIAGNOSTIC);
        } else {
            diagnostic = Some(CLEANUP_DIAGNOSTIC.into());
        }
    }
    if output.observer_panicked {
        if let Some(diagnostic) = &mut diagnostic {
            if !diagnostic.contains("process output observer panicked") {
                diagnostic.push_str("; process output observer panicked");
            }
        } else {
            diagnostic = Some("process output observer panicked".into());
        }
    } else if output.observer_stopped {
        if let Some(diagnostic) = &mut diagnostic {
            diagnostic.push_str("; process output observer stopped; process cancelled");
        } else {
            diagnostic = Some("process output observer stopped; process cancelled".into());
        }
    }
    let mut result = host_result_for_profile(
        HostResultDetails {
            outcome,
            diagnostic,
            stdout: stdout_bytes_to_string(output.stdout),
            stderr: stdout_bytes_to_string(output.stderr),
            cleanup_confirmed,
            recovery_hold: !cleanup_confirmed,
            output_limit,
            output_bytes: output.retained,
            truncated: output.limit_exceeded,
            elapsed_ms: started.elapsed().as_millis() as u64,
        },
        profile,
    );
    result.run_id = run_id;
    result
}

#[cfg(windows)]
fn run_with_limits_and_observer(
    request: &HostProcessRequest,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    wall_limit: impl Into<Option<Duration>>,
    output_limit: usize,
    observer: &mut dyn ProcessOutputObserver,
) -> ProcessResult {
    run_with_profile_and_observer(
        request,
        cancelled,
        spawn_gate,
        wall_limit,
        output_limit,
        observer,
        ProcessExecutionLaunch {
            job_limits: windows::JobLimits::default(),
            profile: crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1,
            session: None,
        },
    )
}

#[cfg(windows)]
fn run_with_profile_and_observer(
    request: &HostProcessRequest,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    wall_limit: impl Into<Option<Duration>>,
    output_limit: usize,
    observer: &mut dyn ProcessOutputObserver,
    launch: ProcessExecutionLaunch<'_, '_>,
) -> ProcessResult {
    let ProcessExecutionLaunch {
        profile,
        session,
        job_limits,
    } = launch;
    if request.tty {
        return host_result_for_profile(
            HostResultDetails::empty(ProcessOutcome::HostExecutionUnavailable, output_limit, 0)
                .with_diagnostic("PTY output requires the native Windows sandbox on this backend"),
            profile,
        );
    }
    windows::run_with_profile_and_observer(
        request,
        cancelled,
        spawn_gate,
        wall_limit.into(),
        output_limit,
        observer,
        profile,
        session,
        job_limits,
    )
}

#[cfg(not(any(unix, windows)))]
fn run_with_limits_and_observer(
    request: &HostProcessRequest,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    wall_limit: Option<Duration>,
    output_limit: usize,
    observer: &mut dyn ProcessOutputObserver,
) -> ProcessResult {
    run_with_profile_and_observer(
        request,
        cancelled,
        spawn_gate,
        wall_limit,
        output_limit,
        observer,
        ProcessExecutionLaunch {
            profile: crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1,
            session: None,
        },
    )
}

#[cfg(not(any(unix, windows)))]
fn run_with_profile_and_observer(
    _request: &HostProcessRequest,
    _cancelled: Arc<AtomicBool>,
    _spawn_gate: SpawnAuthorizationGate,
    _wall_limit: Option<Duration>,
    output_limit: usize,
    _observer: &mut dyn ProcessOutputObserver,
    launch: ProcessExecutionLaunch<'_, '_>,
) -> ProcessResult {
    let ProcessExecutionLaunch {
        profile,
        session: _,
    } = launch;
    host_result_for_profile(
        HostResultDetails::empty(ProcessOutcome::HostExecutionUnavailable, output_limit, 0)
            .with_diagnostic("direct host execution is supported only on Unix platforms"),
        profile,
    )
}

#[cfg(unix)]
fn set_nonblocking(fd: std::os::fd::RawFd) -> io::Result<()> {
    // SAFETY: fcntl is called with a live pipe descriptor owned by the child handle.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor remains live while the owning pipe is held by this function.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn child_exited_without_reaping(child: &Child) -> io::Result<bool> {
    // SAFETY: siginfo_t is a plain C output struct; waitid initializes it before it is read.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // WNOWAIT keeps an exited group leader as a zombie until after the group signal. This pins
    // the numeric PGID and avoids signalling an unrelated group after PID reuse.
    // SAFETY: `info` is writable and `child.id()` names this process's waitable child.
    let waited = unsafe {
        libc::waitid(
            libc::P_PID,
            child.id() as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if waited == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: waitid initialized the siginfo value on success.
    Ok(unsafe { info.si_pid() } != 0)
}

#[cfg(unix)]
fn terminate_process_group(
    process_group: u32,
    child: &mut Child,
    leader_exited: bool,
    nested_process_group: Option<&NestedProcessGroup>,
) -> (Option<ExitStatus>, bool) {
    if let Some(nested_process_group) = nested_process_group {
        nested_process_group.terminate();
    }
    let group_signal = signal_process_group(process_group, libc::SIGKILL);
    let mut status = child.try_wait().ok().flatten();
    if !leader_exited && !matches!(group_signal, Ok(true)) && status.is_none() {
        // The watchdog may have killed the group first, making the repeated group signal return
        // ESRCH. If the leader is still alive outside the requested group, kill only this exact
        // Child handle; group and pipe checks below still decide whether cleanup is confirmed.
        let _ = child.kill();
    }
    let deadline = Instant::now() + CLEANUP_WAIT;
    let mut nested_process_terminated = nested_process_group.is_none_or(|group| {
        group.host_pid.load(Ordering::SeqCst) != NestedProcessGroup::STATUS_PENDING
    });
    loop {
        if !nested_process_terminated {
            if let Some(nested_process_group) = nested_process_group {
                if nested_process_group.host_pid.load(Ordering::SeqCst)
                    != NestedProcessGroup::STATUS_PENDING
                {
                    nested_process_group.terminate();
                    nested_process_terminated = true;
                }
            }
        }
        if status.is_none() {
            status = child.try_wait().ok().flatten();
        }
        // Codex uses the same macOS member fallback for process-group checks as for signals.
        // Treat inspection errors as present so uncertainty keeps cleanup held.
        let exists = signal_process_group(process_group, 0).unwrap_or(true);
        let nested_cleaned = nested_process_group.is_none_or(NestedProcessGroup::cleaned);
        if !exists && nested_cleaned && status.is_some() {
            return (status, true);
        }
        if !exists && status.is_none() {
            // Group disappearance can race with wait-status publication on macOS. The Child
            // handle still names the exact unreaped leader, so terminate it directly and keep
            // waiting for its status instead of treating an empty group as confirmed cleanup.
            // This also catches a leader that escaped its process group before the group died.
            let _ = child.kill();
        }
        if Instant::now() >= deadline {
            return (status, false);
        }
        std::thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn signal_process_group(process_group: u32, signal: libc::c_int) -> io::Result<bool> {
    let process_group = libc::pid_t::try_from(process_group)
        .ok()
        .filter(|process_group| *process_group > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid process group ID"))?;
    // SAFETY: a negative PID addresses only the private process group created for this child.
    if unsafe { libc::kill(-process_group, signal) } == -1 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(false)
        } else {
            Err(error)
        }
    } else {
        Ok(true)
    }
}

#[cfg(target_os = "macos")]
fn signal_process_group(process_group: u32, signal: libc::c_int) -> io::Result<bool> {
    let process_group = libc::pid_t::try_from(process_group)
        .ok()
        .filter(|process_group| *process_group > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid process group ID"))?;

    // Adapted from `codex-rs/utils/pty/src/process_group.rs` at pinned Codex commit
    // `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0). macOS may deny the
    // group signal while allowing signals to individual members; verify each PID still
    // belongs to this group before targeting it.
    // SAFETY: negative `process_group` addresses the private process group created for this child.
    if unsafe { libc::kill(-process_group, signal) } != -1 {
        return Ok(true);
    }
    let group_error = io::Error::last_os_error();
    if group_error.kind() != io::ErrorKind::PermissionDenied {
        return if group_error.raw_os_error() == Some(libc::ESRCH) {
            Ok(false)
        } else {
            Err(group_error)
        };
    }

    let mut process_ids: Vec<libc::pid_t> = vec![0; 16];
    loop {
        let buffer_size = libc::c_int::try_from(std::mem::size_of_val(process_ids.as_slice()))
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "process group is too large")
            })?;
        // SAFETY: the buffer is writable, sized in bytes, and remains alive for this call.
        let count = unsafe {
            libc::proc_listpgrppids(process_group, process_ids.as_mut_ptr().cast(), buffer_size)
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        let count = count as usize;
        if count < process_ids.len() {
            process_ids.truncate(count);
            break;
        }
        let capacity = process_ids.len().checked_mul(2).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "process group is too large")
        })?;
        process_ids.resize(capacity, 0);
    }
    process_ids.sort_unstable_by_key(|process_id| *process_id == process_group);

    let mut signalled = false;
    let mut first_error = None;
    for process_id in process_ids {
        if process_id <= 0 {
            continue;
        }
        // SAFETY: getpgid only inspects the enumerated PID; stale PIDs return ESRCH.
        let current_group = unsafe { libc::getpgid(process_id) };
        if current_group == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) && first_error.is_none() {
                first_error = Some(error);
            }
            continue;
        }
        if current_group != process_group {
            continue;
        }
        // SAFETY: the PID was just confirmed as a member of this process group.
        if unsafe { libc::kill(process_id, signal) } == 0 {
            signalled = true;
        } else {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) && first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    if signalled {
        Ok(true)
    } else if let Some(error) = first_error {
        Err(error)
    } else {
        Ok(false)
    }
}

#[cfg(unix)]
fn finish_without_readers(
    child: &mut Child,
    process_group: u32,
    started: Instant,
    output_limit: usize,
    profile: crate::ProcessExecutionProfile,
    nested_process_group: Option<&NestedProcessGroup>,
    diagnostic: &str,
) -> ProcessResult {
    // The process group can be signalled and reaped here, but without output readers we cannot
    // verify that a detached descendant has closed the captured pipes. Do not let a successful
    // group check hide that uncertainty or release the task's recovery hold.
    let _ = terminate_process_group(process_group, child, false, nested_process_group);
    host_result_for_profile(HostResultDetails {
        outcome: ProcessOutcome::OutcomeUnknown,
        diagnostic: Some(format!(
            "{diagnostic}; captured output pipe EOF could not be checked, so cleanup remains unconfirmed"
        )),
        stdout: String::new(),
        stderr: String::new(),
        cleanup_confirmed: false,
        recovery_hold: true,
        output_limit,
        output_bytes: 0,
        truncated: false,
        elapsed_ms: started.elapsed().as_millis() as u64,
    }, profile)
}

#[cfg(any(unix, windows))]
fn stdout_bytes_to_string(bytes: Vec<u8>) -> String {
    String::from_utf8_lossy(&bytes).into_owned()
}

struct HostResultDetails {
    outcome: ProcessOutcome,
    diagnostic: Option<String>,
    stdout: String,
    stderr: String,
    cleanup_confirmed: bool,
    recovery_hold: bool,
    output_limit: usize,
    output_bytes: usize,
    truncated: bool,
    elapsed_ms: u64,
}

impl HostResultDetails {
    fn empty(outcome: ProcessOutcome, output_limit: usize, elapsed_ms: u64) -> Self {
        Self {
            outcome,
            diagnostic: None,
            stdout: String::new(),
            stderr: String::new(),
            cleanup_confirmed: true,
            recovery_hold: false,
            output_limit,
            output_bytes: 0,
            truncated: false,
            elapsed_ms,
        }
    }

    fn with_diagnostic(mut self, diagnostic: impl Into<String>) -> Self {
        self.diagnostic = Some(diagnostic.into());
        self
    }
}

fn host_result(details: HostResultDetails) -> ProcessResult {
    host_result_for_profile(
        details,
        crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1,
    )
}

fn host_result_for_profile(
    details: HostResultDetails,
    profile: crate::ProcessExecutionProfile,
) -> ProcessResult {
    let mut result = if profile == crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1 {
        ProcessResult::empty_host_process(details.outcome)
    } else {
        ProcessResult::empty_for_profile(details.outcome, profile)
    };
    if let Some(diagnostic) = details.diagnostic {
        result.diagnostic =
            if profile == crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1 {
                result
                    .diagnostic
                    .map(|baseline| format!("{baseline}; {diagnostic}"))
            } else {
                Some(diagnostic)
            };
    }
    result.stdout = details.stdout;
    result.stderr = details.stderr;
    result.cleanup_confirmed = details.cleanup_confirmed;
    result.recovery_hold = details.recovery_hold;
    result.output_limit = details.output_limit;
    result.output_bytes = details.output_bytes;
    result.truncated = details.truncated;
    result.elapsed_ms = details.elapsed_ms;
    result
}

#[cfg(test)]
mod tests {
    use super::{host_result, HostProcessRequest, HostResultDetails};
    use crate::contracts::process_execution::ProcessOutcome;

    #[cfg(unix)]
    #[test]
    fn host_terminal_output_uses_one_private_pty() {
        let request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "test -t 1 && test -t 2 || exit 31; printf out; printf err >&2".into(),
            ],
            std::env::temp_dir().display().to_string(),
        )
        .unwrap()
        .with_timeout_ms(Some(5_000))
        .with_tty(true);
        let result = super::run(
            &request,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            unrestricted_test_gate(),
        );
        assert!(result.succeeded(), "{result:?}");
        assert_eq!(result.stdout, "outerr");
        assert!(result.stderr.is_empty());
    }

    // Controlled Linux kernel/lifetime fixture, not a native sandbox claim.
    // Exercise the actual host gate, resumable registry and cleanup probe
    // through a caller which exits before the retained process is consumed.
    #[cfg(target_os = "linux")]
    #[test]
    fn resumable_linux_native_spawn_lifetime_is_owned_by_existing_registry() {
        use crate::tools::process::{
            ProcessSessionOwner, ProcessSessionPoll, ProcessSessionRegistry,
        };
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};
        use uuid::Uuid;

        let owner = ProcessSessionOwner {
            task_id: Uuid::new_v4(),
            turn_id: Uuid::new_v4(),
            generation: 1,
        };
        let registry = Arc::new(ProcessSessionRegistry::default());
        let test_registry = Arc::clone(&registry);
        let gate_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&gate_calls);
        let profile = crate::ProcessExecutionProfile::SandboxedExecCommandV1;
        let first = std::thread::spawn(move || {
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", "IFS= read -r line; printf 'accepted:%s' \"$line\""])
                .process_group(0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            // SAFETY: scalar prctl sets the actual Linux parent-thread death
            // signal on our own controlled child, with no memory arguments.
            unsafe {
                command.pre_exec(|| {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let spawn_gate: rejentt_sandbox::SpawnAuthorizationGate =
                Box::new(move |command, spawn| {
                    assert_eq!(calls.fetch_add(1, Ordering::SeqCst), 0);
                    spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)
                });
            let result = super::run_prepared_command(super::PreparedHostProcess {
                command,
                terminal: None,
                cancelled: Arc::new(AtomicBool::new(false)),
                spawn_gate,
                wall_limit: Some(Duration::from_secs(15)),
                output_limit: 1024,
                observer: &mut crate::tools::process::discard_process_output,
                started: Instant::now(),
                run_id: Uuid::new_v4(),
                profile,
                nested_process_group: None,
                metadata_guard: None,
                network_launch: None,
                result_observer: None,
                session: Some(super::ProcessSessionLaunch {
                    #[cfg(target_os = "linux")]
                    network_acknowledgement: None,
                    #[cfg(target_os = "linux")]
                    network_dns_authorization: None,
                    owner_wait: None,
                    registry: &test_registry,
                    owner,
                    yield_time: Duration::from_millis(100),
                    max_output_tokens: None,
                    cleanup_barrier: None,
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                }),
            });
            assert_eq!(result.outcome, ProcessOutcome::Running, "{result:?}");
            assert!(test_registry.retain_turn(owner, profile, None).unwrap());
            result.session_id.unwrap()
        })
        .join()
        .unwrap();
        assert_eq!(gate_calls.load(Ordering::SeqCst), 1);
        let entries = registry.background_state().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].process_id, first);
        assert!(!entries[0].exited);
        let result = registry
            .poll(
                ProcessSessionPoll {
                    process_id: first,
                    owner,
                    input: Some(b"next-turn\n"),
                    close_stdin: true,
                    yield_time: Some(Duration::from_secs(3)),
                    max_output_tokens: None,
                    initial_exec: false,
                    empty_poll: false,
                },
                &mut crate::tools::process::discard_process_output,
            )
            .unwrap();
        assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
        assert_eq!(result.stdout, "accepted:next-turn");
        assert!(result.cleanup_confirmed);
        assert!(registry.background_state().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn soft_session_capacity_allows_execution_and_releases_failed_launch_slots() {
        use crate::tools::permission_policy::ProcessResourcePolicy;
        use crate::tools::process::{ProcessSessionOwner, ProcessSessionRegistry};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        use uuid::Uuid;

        let workspace = tempfile::tempdir().unwrap();
        let marker = workspace.path().join("ordinary-execution-ran");
        let request = super::HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "printf executed > ordinary-execution-ran".into(),
            ],
            workspace.path().to_string_lossy().into_owned(),
        )
        .unwrap();
        let registry = ProcessSessionRegistry::default();
        let owner = ProcessSessionOwner {
            task_id: Uuid::new_v4(),
            turn_id: Uuid::new_v4(),
            generation: 1,
        };
        let launch = || super::ProcessSessionLaunch {
            #[cfg(target_os = "linux")]
            network_acknowledgement: None,
            #[cfg(target_os = "linux")]
            network_dns_authorization: None,
            owner_wait: None,
            registry: &registry,
            owner,
            yield_time: Duration::from_secs(1),
            max_output_tokens: None,
            cleanup_barrier: None,
            finalizer: None,
            sandbox_evidence: None,
            guard: None,
        };
        let mut slots: Vec<_> = (0..64)
            .map(|_| registry.try_reserve(owner).expect("fixture capacity"))
            .collect();
        let gate_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&gate_calls);
        let gate = Box::new(move |command, spawn: rejentt_sandbox::SpawnAction| {
            calls.fetch_add(1, Ordering::SeqCst);
            spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)
        });
        let result = super::run_observed_with_session(
            &request,
            ProcessResourcePolicy::ReferenceDefaults,
            Arc::new(AtomicBool::new(false)),
            gate,
            &mut crate::tools::process::discard_process_output,
            Some(launch()),
        );
        assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
        assert!(result.cleanup_confirmed);
        assert_eq!(gate_calls.load(Ordering::SeqCst), 1);
        assert!(marker.exists());

        // A denied launch releases its reservation without affecting the
        // outstanding sessions that caused temporary capacity overflow.
        drop(slots.pop());
        let calls = Arc::clone(&gate_calls);
        let gate = Box::new(move |_, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(rejentt_sandbox::SpawnGateError::Denied)
        });
        let denied = super::run_observed_with_session(
            &request,
            ProcessResourcePolicy::ReferenceDefaults,
            Arc::new(AtomicBool::new(false)),
            gate,
            &mut crate::tools::process::discard_process_output,
            Some(launch()),
        );
        assert_eq!(denied.outcome, ProcessOutcome::Denied, "{denied:?}");
        assert!(denied.cleanup_confirmed);
        assert_eq!(gate_calls.load(Ordering::SeqCst), 2);
        assert!(marker.exists());
        assert!(registry.try_reserve(owner).is_some());
        let cancellation = Arc::new(AtomicBool::new(false));
        let gate_cancel = Arc::clone(&cancellation);
        let calls = Arc::clone(&gate_calls);
        let gate = Box::new(move |_, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            gate_cancel.store(true, Ordering::SeqCst);
            Err(rejentt_sandbox::SpawnGateError::Denied)
        });
        let cancelled = super::run_observed_with_session(
            &request,
            ProcessResourcePolicy::ReferenceDefaults,
            cancellation,
            gate,
            &mut crate::tools::process::discard_process_output,
            Some(launch()),
        );
        assert_eq!(
            cancelled.outcome,
            ProcessOutcome::Cancelled,
            "{cancelled:?}"
        );
        assert!(cancelled.cleanup_confirmed);
        assert_eq!(gate_calls.load(Ordering::SeqCst), 3);
        assert!(registry.try_reserve(owner).is_some());
        let calls = Arc::clone(&gate_calls);
        let gate = Box::new(move |_, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(rejentt_sandbox::SpawnGateError::Spawn(
                std::io::Error::other("controlled pre-spawn failure"),
            ))
        });
        let failed = super::run_observed_with_session(
            &request,
            ProcessResourcePolicy::ReferenceDefaults,
            Arc::new(AtomicBool::new(false)),
            gate,
            &mut crate::tools::process::discard_process_output,
            Some(launch()),
        );
        assert_eq!(failed.outcome, ProcessOutcome::SpawnFailed, "{failed:?}");
        assert!(failed.cleanup_confirmed);
        assert_eq!(gate_calls.load(Ordering::SeqCst), 4);
        assert!(registry.try_reserve(owner).is_some());
        assert!(marker.exists());
        assert_eq!(registry.len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn authorized_host_process_can_yield_and_resume_through_shared_session_transport() {
        use crate::tools::permission_policy::ProcessResourcePolicy;
        use crate::tools::process::{ProcessSessionOwner, ProcessSessionRegistry};
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;
        use uuid::Uuid;

        let request = HostProcessRequest::new_shell(
            "IFS= read -r line; printf 'received:%s\\n' \"$line\"".into(),
            Some(std::env::temp_dir().display().to_string()),
            None,
            None,
        )
        .unwrap()
        .with_yield_time_ms(250);
        let owner = ProcessSessionOwner {
            task_id: Uuid::from_u128(101),
            turn_id: Uuid::from_u128(202),
            generation: 1,
        };
        let registry = ProcessSessionRegistry::default();
        let launch = super::ProcessSessionLaunch {
            #[cfg(target_os = "linux")]
            network_acknowledgement: None,
            #[cfg(target_os = "linux")]
            network_dns_authorization: None,
            owner_wait: None,
            registry: &registry,
            owner,
            yield_time: Duration::from_millis(250),
            max_output_tokens: None,
            cleanup_barrier: None,
            finalizer: None,
            sandbox_evidence: None,
            guard: None,
        };
        let result = super::run_observed_with_session(
            &request,
            ProcessResourcePolicy::ReferenceDefaults,
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
            &mut crate::tools::process::discard_process_output,
            Some(launch),
        );
        assert_eq!(result.outcome, ProcessOutcome::Running, "{result:?}");
        let process_id = result.session_id.expect("running process has a session ID");
        let completed = registry
            .poll(
                crate::tools::process::ProcessSessionPoll {
                    process_id,
                    owner,
                    input: Some(b"resume\n"),
                    close_stdin: true,
                    yield_time: Some(Duration::from_secs(2)),
                    max_output_tokens: None,
                    initial_exec: false,
                    empty_poll: false,
                },
                &mut crate::tools::process::discard_process_output,
            )
            .expect("resume host process");
        assert_eq!(
            completed.outcome,
            ProcessOutcome::Exited(0),
            "{completed:?}"
        );
        assert!(completed.stdout.contains("received:resume"));
        assert!(completed.cleanup_confirmed, "{completed:?}");
    }

    #[cfg(unix)]
    #[test]
    fn malformed_pty_attachment_reaps_the_child_and_only_releases_a_verified_lease() {
        use crate::tools::permission_policy::ProcessResourcePolicy;
        use crate::tools::process::{ProcessSessionOwner, ProcessSessionRegistry};
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        use uuid::Uuid;

        let request = HostProcessRequest::new_shell(
            "IFS= read -r line".into(),
            Some(std::env::temp_dir().display().to_string()),
            Some("/bin/sh".into()),
            Some(false),
        )
        .unwrap()
        .with_tty(true);
        for proof in [Some(true), Some(false), None] {
            let verified = proof == Some(true);
            let pid = Arc::new(AtomicU32::new(0));
            let captured = Arc::clone(&pid);
            let guard = Arc::new(());
            let registry = ProcessSessionRegistry::default();
            let result = super::run_observed_with_session(
                &request,
                ProcessResourcePolicy::ReferenceDefaults,
                Arc::new(AtomicBool::new(false)),
                Box::new(move |mut command, spawn| {
                    // Simulate a malformed transport handoff after a real host spawn.
                    // Leave stdout intact: it supplies the controlling terminal during spawn.
                    command.stderr(std::process::Stdio::piped());
                    let child = spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)?;
                    captured.store(child.id(), Ordering::Release);
                    Ok(child)
                }),
                &mut crate::tools::process::discard_process_output,
                Some(super::ProcessSessionLaunch {
                    #[cfg(target_os = "linux")]
                    network_acknowledgement: None,
                    #[cfg(target_os = "linux")]
                    network_dns_authorization: None,
                    owner_wait: None,
                    registry: &registry,
                    owner: ProcessSessionOwner {
                        task_id: Uuid::new_v4(),
                        turn_id: Uuid::new_v4(),
                        generation: 1,
                    },
                    yield_time: Duration::from_millis(250),
                    max_output_tokens: None,
                    cleanup_barrier: Some(Arc::new(move || {
                        proof.expect("injected cleanup probe failure")
                    })),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: Some(Box::new(Arc::clone(&guard))),
                }),
            );
            let child = pid.load(Ordering::Acquire);
            assert_ne!(child, 0, "{result:?}");
            assert!(!super::signal_process_group(child, 0).unwrap());
            assert_eq!(result.outcome, ProcessOutcome::OutcomeUnknown, "{result:?}");
            assert_eq!(result.cleanup_confirmed, verified, "{result:?}");
            assert_eq!(result.recovery_hold, !verified, "{result:?}");
            assert_eq!(Arc::strong_count(&guard), if verified { 1 } else { 2 });
            assert_eq!(registry.len(), 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn authorized_host_process_can_resume_through_private_pty() {
        use crate::tools::permission_policy::ProcessResourcePolicy;
        use crate::tools::process::{ProcessSessionOwner, ProcessSessionRegistry};
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;
        use uuid::Uuid;

        let request = HostProcessRequest::new_shell(
            "test -t 0 && test -t 1 || exit 39; IFS= read -r line; printf 'tty:%s\\n' \"$line\""
                .into(),
            Some(std::env::temp_dir().display().to_string()),
            None,
            None,
        )
        .unwrap()
        .with_yield_time_ms(250)
        .with_tty(true);
        let owner = ProcessSessionOwner {
            task_id: Uuid::from_u128(303),
            turn_id: Uuid::from_u128(404),
            generation: 1,
        };
        let registry = ProcessSessionRegistry::default();
        let launch = super::ProcessSessionLaunch {
            #[cfg(target_os = "linux")]
            network_acknowledgement: None,
            #[cfg(target_os = "linux")]
            network_dns_authorization: None,
            owner_wait: None,
            registry: &registry,
            owner,
            yield_time: Duration::from_millis(250),
            max_output_tokens: None,
            cleanup_barrier: None,
            finalizer: None,
            sandbox_evidence: None,
            guard: None,
        };
        let result = super::run_observed_with_session(
            &request,
            ProcessResourcePolicy::ReferenceDefaults,
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
            &mut crate::tools::process::discard_process_output,
            Some(launch),
        );
        assert_eq!(result.outcome, ProcessOutcome::Running, "{result:?}");
        let process_id = result.session_id.expect("running PTY has a session ID");
        let completed = registry
            .poll(
                crate::tools::process::ProcessSessionPoll {
                    process_id,
                    owner,
                    input: Some(b"resume\n"),
                    close_stdin: false,
                    yield_time: Some(Duration::from_secs(2)),
                    max_output_tokens: None,
                    initial_exec: false,
                    empty_poll: false,
                },
                &mut crate::tools::process::discard_process_output,
            )
            .expect("resume PTY process");
        assert_eq!(
            completed.outcome,
            ProcessOutcome::Exited(0),
            "{completed:?}"
        );
        assert!(completed.stdout.contains("tty:resume"), "{completed:?}");
        assert!(completed.cleanup_confirmed, "{completed:?}");
    }

    #[test]
    fn command_limits_keep_both_caps_and_refuse_unsupported_controls() {
        use crate::tools::permission_policy::{ProcessResourceLimits, ProcessResourcePolicy};
        use std::time::Duration;

        let request = HostProcessRequest::new_shell("printf example".into(), None, None, None)
            .unwrap()
            .with_timeout_ms(Some(200));
        for (host_timeout, effective_timeout) in [(50, 50), (500, 200)] {
            let resources = ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
                timeout_ms: Some(host_timeout),
                output_bytes: Some(5),
                ..ProcessResourceLimits::default()
            });
            assert_eq!(
                super::command_resource_limits(&request, resources, 8),
                Ok((Some(Duration::from_millis(effective_timeout)), 5))
            );
        }
        let unsupported = ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
            cpu_ms: Some(1),
            ..ProcessResourceLimits::default()
        });
        let result = super::run_observed(
            &request,
            unsupported,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Box::new(|_, _| panic!("unsupported resource policy reached process creation")),
            &mut crate::tools::process::discard_process_output,
        );
        assert_eq!(result.outcome, ProcessOutcome::HostExecutionUnavailable);
        assert!(result.cleanup_confirmed);
    }

    #[cfg(unix)]
    #[test]
    fn external_sandbox_uses_the_shared_supervisor_and_keeps_its_profile() {
        use crate::tools::permission_policy::ProcessResourcePolicy;
        use crate::tools::process::discard_process_output;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let request = HostProcessRequest::new_shell(
            "printf external".into(),
            Some(std::env::temp_dir().display().to_string()),
            None,
            None,
        )
        .unwrap();
        let result = super::run_external_sandbox_exec_command_observed(
            &request,
            ProcessResourcePolicy::ReferenceDefaults,
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
            &mut discard_process_output,
        );

        assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
        assert_eq!(
            result.profile,
            crate::ProcessExecutionProfile::ExternalSandboxExecCommandV1
        );
        assert_eq!(result.stdout, "external");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(!result.recovery_hold);
        assert!(result.sandbox_evidence.is_none());
        assert!(!result.diagnostic.as_deref().is_some_and(|text| {
            text.contains("no Rejentt sandbox") || text.contains("egress restriction")
        }));
    }

    #[cfg(unix)]
    #[test]
    fn external_sandbox_cancellation_before_spawn_does_not_launch_a_process() {
        use crate::tools::permission_policy::ProcessResourcePolicy;
        use crate::tools::process::discard_process_output;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let directory = crate::test_support::TempDir::with_prefix("external-sandbox-cancel-");
        let marker = directory.path().join("must-not-exist");
        let request = HostProcessRequest::new(
            "/usr/bin/touch".into(),
            vec![marker.display().to_string()],
            std::env::temp_dir().display().to_string(),
        )
        .unwrap();
        let cancelled = Arc::new(AtomicBool::new(true));
        let result = super::run_external_sandbox_exec_command_observed(
            &request,
            ProcessResourcePolicy::ReferenceDefaults,
            Arc::clone(&cancelled),
            unrestricted_test_gate(),
            &mut discard_process_output,
        );

        assert_eq!(result.outcome, ProcessOutcome::Cancelled, "{result:?}");
        assert_eq!(
            result.profile,
            crate::ProcessExecutionProfile::ExternalSandboxExecCommandV1
        );
        assert!(result.cleanup_confirmed);
        assert!(!marker.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "run only inside the caller-owned Bubblewrap boundary fixture"]
    fn external_sandbox_payload_inherits_callers_outer_filesystem_boundary() {
        use crate::tools::permission_policy::ProcessResourcePolicy;
        use crate::tools::process::discard_process_output;
        use std::path::PathBuf;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let outside_path = PathBuf::from(
            std::env::var_os("REJENTT_EXTERNAL_SANDBOX_OUTSIDE_PATH")
                .expect("the caller-owned boundary fixture provides a protected path"),
        );
        assert!(outside_path.is_absolute());
        assert!(!outside_path.exists());
        let workspace = crate::test_support::TempDir::with_prefix("external-boundary-workspace-");
        let allowed_path = workspace.path().join("allowed-write");
        let request = HostProcessRequest::new(
            "/usr/bin/touch".into(),
            vec![
                allowed_path.display().to_string(),
                outside_path.display().to_string(),
            ],
            workspace.path().display().to_string(),
        )
        .unwrap();

        let result = super::run_external_sandbox_exec_command_observed(
            &request,
            ProcessResourcePolicy::ReferenceDefaults,
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
            &mut discard_process_output,
        );

        assert!(
            matches!(result.outcome, ProcessOutcome::Exited(code) if code != 0),
            "the outer sandbox must deny the host-path write: {result:?}"
        );
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(allowed_path.exists(), "{result:?}");
        assert!(!outside_path.exists(), "{result:?}");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn assert_native_exec_output_cap(workspace: &crate::tools::WorkspaceRoot) {
        use crate::tools::permission_policy::{
            ProcessResourceLimits, ProcessResourcePolicy, TaskExecutionPolicy,
        };
        use std::sync::{atomic::AtomicBool, Arc};

        let request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec!["-c".into(), "test -t 1 && printf 12345678".into()],
            workspace.path().display().to_string(),
        )
        .unwrap()
        .with_tty(true);
        let result = super::run_sandboxed_exec_command_observed(
            &request,
            workspace,
            TaskExecutionPolicy {
                resources: ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
                    output_bytes: Some(5),
                    ..ProcessResourceLimits::default()
                }),
                ..TaskExecutionPolicy::default()
            },
            Arc::new(AtomicBool::new(false)),
            Box::new(|command, spawn| {
                spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)
            }),
            &mut crate::tools::process::discard_process_output,
        );
        assert!(result.succeeded(), "{result:?}");
        assert_eq!(result.stdout, "12345");
        assert_eq!(result.output_bytes, 5);
        assert!(result.truncated);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bubblewrap_namespace_denials_are_matched_as_exact_startup_errors() {
        for diagnostic in [
            "bwrap: setting up uid map: Permission denied\n",
            "bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted\n",
            "bwrap: loopback: Failed RTM_NEWLINK: Operation not permitted\n",
            "bwrap: loopback: Failed to create NETLINK_ROUTE socket: Operation not permitted\n",
            "bwrap: No permissions to create a new namespace\n",
        ] {
            assert!(super::is_bubblewrap_namespace_unavailable(diagnostic));
        }
        for diagnostic in [
            "bwrap: Can't mount /proc: Permission denied\n",
            "payload: bwrap: setting up uid map: Permission denied\n",
            "bwrap: setting up uid map: Operation not permitted\n",
        ] {
            assert!(!super::is_bubblewrap_namespace_unavailable(diagnostic));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bubblewrap_status_monitor_publishes_the_namespace_pid_before_exit() {
        use std::io::Write;
        use std::sync::atomic::Ordering;
        use std::time::{Duration, Instant};

        let (reader, mut writer) = super::linux_exec_status_pipe().expect("status pipe");
        let monitor = super::BubblewrapStatusMonitor::start(reader).expect("status monitor");
        let nested_process_group = monitor.nested_process_group();
        writer
            .write_all(b"{ \"child-pid\": 43210 }\n")
            .expect("publish the namespace child PID");

        let deadline = Instant::now() + Duration::from_secs(1);
        while nested_process_group.host_pid.load(Ordering::SeqCst) == 0 && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(nested_process_group.host_pid.load(Ordering::SeqCst), 43210);

        writer
            .write_all(b"{ \"exit-code\": 0 }\n")
            .expect("publish the namespace child exit");
        drop(writer);
        let status = monitor.finish();
        assert!(status.child_started);
        assert!(status.exit_reported);
        assert!(status.complete);
        assert_eq!(
            nested_process_group.host_pid.load(Ordering::SeqCst),
            super::NestedProcessGroup::STATUS_NO_CHILD,
            "retire the host PID once Bubblewrap reports that it reaped the namespace child"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn command_cannot_spoof_bubblewrap_startup_failure_after_child_exit() {
        let mut result = crate::ProcessResult::empty_for_profile(
            ProcessOutcome::Exited(1),
            crate::ProcessExecutionProfile::SandboxedExecCommandV1,
        );
        result.stderr =
            "bwrap: loopback: Failed to create NETLINK_ROUTE socket: Operation not permitted\n"
                .into();
        super::apply_bubblewrap_startup_diagnostic(
            &mut result,
            super::BubblewrapStatus {
                child_started: true,
                exit_reported: true,
                complete: true,
            },
        );
        assert_eq!(result.outcome, ProcessOutcome::Exited(1));

        let mut child_setup_failure = crate::ProcessResult::empty_for_profile(
            ProcessOutcome::Exited(1),
            crate::ProcessExecutionProfile::SandboxedExecCommandV1,
        );
        child_setup_failure.stderr =
            "bwrap: loopback: Failed to create NETLINK_ROUTE socket: Operation not permitted\n"
                .into();
        child_setup_failure.sandbox_evidence = Some(
            rejentt_sandbox::SandboxIsolationEvidence::requested_linux_exec(false, true, false),
        );
        super::apply_bubblewrap_startup_diagnostic(
            &mut child_setup_failure,
            super::BubblewrapStatus {
                child_started: true,
                exit_reported: false,
                complete: true,
            },
        );
        assert_eq!(
            child_setup_failure.outcome,
            ProcessOutcome::SandboxUnavailable
        );
        assert!(child_setup_failure
            .sandbox_evidence
            .as_ref()
            .expect("startup failure keeps typed control evidence")
            .controls()
            .iter()
            .all(|record| record.status == rejentt_sandbox::SandboxEvidenceStatus::Unavailable));

        let mut incomplete_status = crate::ProcessResult::empty_for_profile(
            ProcessOutcome::Exited(1),
            crate::ProcessExecutionProfile::SandboxedExecCommandV1,
        );
        incomplete_status.stderr = "bwrap: No permissions to create a new namespace\n".into();
        super::apply_bubblewrap_startup_diagnostic(
            &mut incomplete_status,
            super::BubblewrapStatus {
                child_started: true,
                complete: false,
                ..super::BubblewrapStatus::default()
            },
        );
        assert_eq!(incomplete_status.outcome, ProcessOutcome::Exited(1));

        let mut unavailable = crate::ProcessResult::empty_for_profile(
            ProcessOutcome::Exited(1),
            crate::ProcessExecutionProfile::SandboxedExecCommandV1,
        );
        unavailable.stderr = "bwrap: No permissions to create a new namespace\n".into();
        super::apply_bubblewrap_startup_diagnostic(
            &mut unavailable,
            super::BubblewrapStatus {
                complete: true,
                ..super::BubblewrapStatus::default()
            },
        );
        assert_eq!(unavailable.outcome, ProcessOutcome::SandboxUnavailable);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sandboxed_result_does_not_inherit_the_full_access_disclaimer() {
        let result = super::host_result_for_profile(
            HostResultDetails::empty(ProcessOutcome::Exited(0), 1024, 1),
            crate::ProcessExecutionProfile::SandboxedExecCommandV1,
        );
        assert_eq!(
            result.profile,
            crate::ProcessExecutionProfile::SandboxedExecCommandV1
        );
        assert!(result.diagnostic.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cancelled_sandbox_exec_uses_its_own_result_contract() {
        use super::run_sandboxed_exec_command_observed;
        use crate::test_support::TempDir;
        use crate::tools::process::discard_process_output;
        use crate::tools::{capture_workspace_root_at, permission_policy::TaskExecutionPolicy};
        use std::fs;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let temporary = TempDir::with_prefix("rejentt-cancelled-sandbox-exec-");
        let workspace_path = temporary.join("workspace");
        fs::create_dir_all(&workspace_path).unwrap();
        let workspace = capture_workspace_root_at(&workspace_path).unwrap();
        let request = HostProcessRequest::new(
            "/usr/bin/true".into(),
            Vec::new(),
            workspace.path().display().to_string(),
        )
        .unwrap();
        let cancelled = Arc::new(AtomicBool::new(true));
        let result = run_sandboxed_exec_command_observed(
            &request,
            &workspace,
            TaskExecutionPolicy::default(),
            Arc::clone(&cancelled),
            Box::new(|_, _| unreachable!("cancelled command must not request spawn")),
            &mut discard_process_output,
        );

        assert!(cancelled.load(Ordering::SeqCst));
        assert_eq!(result.outcome, ProcessOutcome::Cancelled);
        assert_eq!(
            result.profile,
            crate::ProcessExecutionProfile::SandboxedExecCommandV1
        );
        assert!(result.diagnostic.is_none());
    }

    #[test]
    fn approval_summary_carries_the_full_invocation_and_working_directory() {
        let direct = HostProcessRequest::new(
            "/usr/bin/printf".into(),
            vec!["literal; text".into()],
            "/tmp/work space".into(),
        )
        .unwrap()
        .approval_summary();
        assert!(direct.contains("/usr/bin/printf"));
        assert!(direct.contains("literal; text"));
        assert!(direct.contains("/tmp/work space"));

        let shell = HostProcessRequest::new_shell(
            "printf 'hello world'".into(),
            Some("workspace/subdir".into()),
            Some("/bin/sh".into()),
            Some(false),
        )
        .unwrap()
        .approval_summary();
        assert!(shell.contains("/bin/sh"));
        assert!(shell.contains("login: false"));
        assert!(shell.contains("printf 'hello world'"));
        assert!(shell.contains("workspace/subdir"));
    }

    #[cfg(target_os = "linux")]
    fn unrestricted_test_gate() -> rejentt_sandbox::SpawnAuthorizationGate {
        Box::new(|command, spawn| spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn))
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn exec_command_timeout_ms_terminates_the_spawned_process_group() {
        use super::{run, HostProcessRequest};
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;

        let request = HostProcessRequest::new_shell(
            "sleep 30".into(),
            Some(std::env::temp_dir().display().to_string()),
            Some("/bin/sh".into()),
            Some(false),
        )
        .expect("valid timeout request")
        .with_timeout_ms(Some(50));
        let started = std::time::Instant::now();
        let result = run(
            &request,
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
        );

        assert_eq!(result.outcome, ProcessOutcome::TimedOut, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn omitted_exec_timeout_runs_without_an_implicit_wall_limit() {
        use super::{run, HostProcessRequest};
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;

        let request = HostProcessRequest::new_shell(
            "sleep 0.1".into(),
            Some(std::env::temp_dir().display().to_string()),
            Some("/bin/sh".into()),
            Some(false),
        )
        .expect("valid shell request");
        assert_eq!(request.wall_limit(), None);

        let result = run(
            &request,
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
        );

        assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
        assert!(result.elapsed_ms >= Duration::from_millis(50).as_millis() as u64);
        assert!(result.cleanup_confirmed, "{result:?}");
    }

    #[test]
    fn missing_seatbelt_marker_revokes_the_original_yielded_session() {
        for unreadable in [false, true] {
            for settled in [false, true] {
                let marker = if unreadable {
                    Err(std::io::Error::other("marker unreadable"))
                } else {
                    Ok(false)
                };
                let mut result = crate::ProcessResult::running(
                    17,
                    crate::ProcessExecutionProfile::SandboxedExecCommandV1,
                    String::new(),
                    String::new(),
                    1024,
                    0,
                    false,
                );
                let mut revoked = None;
                assert!(!super::apply_macos_startup_status(
                    &mut result,
                    marker,
                    |id| {
                        revoked = Some(id);
                        settled
                    }
                ));
                assert_eq!(revoked, Some(17));
                let expected = if unreadable || !settled {
                    ProcessOutcome::OutcomeUnknown
                } else {
                    ProcessOutcome::SandboxSetupFailed
                };
                assert_eq!(result.outcome, expected);
                assert_eq!(result.session_id, None);
                assert_eq!(result.cleanup_confirmed, settled);
                assert_eq!(result.recovery_hold, !settled);
            }
        }
    }

    #[test]
    fn unreadable_seatbelt_marker_does_not_claim_absence_of_payload_effects() {
        use crate::ProcessExecutionProfile::SandboxedExecCommandV1;
        let mut result = crate::ProcessResult::empty_for_profile(
            ProcessOutcome::Exited(0),
            SandboxedExecCommandV1,
        );
        assert!(!super::apply_macos_startup_status(
            &mut result,
            Err(std::io::Error::other("marker unreadable")),
            |_| unreachable!(),
        ));
        assert_eq!(result.outcome, ProcessOutcome::OutcomeUnknown);
        assert!(result.cleanup_confirmed);
        assert!(!result.recovery_hold);
        for outcome in [
            ProcessOutcome::Denied,
            ProcessOutcome::SpawnFailed,
            ProcessOutcome::HostExecutionUnavailable,
            ProcessOutcome::SandboxUnavailable,
            ProcessOutcome::Cancelled,
        ] {
            let mut result =
                crate::ProcessResult::empty_for_profile(outcome, SandboxedExecCommandV1);
            assert!(!super::apply_macos_startup_status(
                &mut result,
                Err(std::io::Error::other("marker unreadable")),
                |_| unreachable!(),
            ));
            assert_eq!(result.outcome, outcome);
        }
        let mut result = crate::ProcessResult::empty_for_profile(
            ProcessOutcome::Exited(1),
            SandboxedExecCommandV1,
        );
        assert!(!super::apply_macos_startup_status(
            &mut result,
            Ok(false),
            |_| unreachable!()
        ));
        assert_eq!(result.outcome, ProcessOutcome::SandboxSetupFailed);
        assert!(result.cleanup_confirmed);
        assert!(!result.recovery_hold);
    }

    #[cfg(unix)]
    #[test]
    fn seatbelt_marker_distinguishes_empty_pipe_from_invalid_acknowledgement() {
        use std::io::{Seek, Write};
        for (bytes, expected) in [
            (&[][..], Ok(false)),
            (&[1][..], Ok(true)),
            (&[1, 0][..], Err(std::io::ErrorKind::InvalidData)),
            (&[0][..], Err(std::io::ErrorKind::InvalidData)),
        ] {
            let mut file = tempfile::tempfile().unwrap();
            file.write_all(bytes).unwrap();
            file.rewind().unwrap();
            assert_eq!(
                super::read_macos_exec_status(file).map_err(|error| error.kind()),
                expected
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_private_directory_cleanup_retries_without_removing_replacement() {
        let parent = tempfile::tempdir().unwrap();
        let directory = tempfile::tempdir_in(parent.path()).unwrap();
        let path = directory.path().to_owned();
        let captured = crate::tools::capture_workspace_root_at(&path).unwrap();
        let cleanup = super::MacosPrivateDirectory::new(directory, captured);
        let moved = parent.path().join("original");
        std::fs::rename(&path, &moved).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("unrelated"), b"leave intact").unwrap();
        assert!(cleanup.remove_after_process_cleanup().is_err());
        assert!(path.join("unrelated").is_file());
        std::fs::remove_dir_all(&path).unwrap();
        std::fs::rename(moved, &path).unwrap();
        cleanup.remove_after_process_cleanup().unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        cleanup.remove_after_process_cleanup().unwrap();
    }

    #[cfg(target_os = "macos")]
    fn unrestricted_test_gate() -> rejentt_sandbox::SpawnAuthorizationGate {
        Box::new(|command, spawn| spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn))
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires native macOS Seatbelt enforcement; unavailable hosts must fail when explicitly run"]
    fn real_macos_sandboxed_exec_session_yields_and_resumes_with_native_evidence() {
        use super::run_sandboxed_exec_command_with_session;
        use crate::tools::capture_workspace_root_at;
        use crate::tools::permission_policy::{
            ApprovalPolicy, NetworkPolicy, ProcessResourcePolicy, SandboxMode, TaskExecutionPolicy,
        };
        use crate::tools::process::discard_process_output;
        use crate::tools::process::{ProcessSessionOwner, ProcessSessionRegistry};
        use std::fs;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;
        use uuid::Uuid;

        assert_eq!(
            std::env::var("REJENTT_REAL_SANDBOX").as_deref(),
            Ok("1"),
            "set REJENTT_REAL_SANDBOX=1 to run the native host fixture"
        );
        assert_eq!(
            std::env::var("REJENTT_TEST_PARENT_SENTINEL").as_deref(),
            Ok("must-not-reach-sandbox-payload"),
            "the fixture requires a parent-only environment sentinel"
        );

        let temporary = tempfile::Builder::new()
            .prefix("rejentt-macos-session-")
            .tempdir_in("/private/tmp")
            .expect("create native macOS sandbox fixture");
        let workspace_path = temporary.path().join("workspace");
        fs::create_dir(&workspace_path).unwrap();
        let workspace = capture_workspace_root_at(&workspace_path).unwrap();
        let request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "test -t 0 && test -t 1 && test -z \"${REJENTT_TEST_PARENT_SENTINEL:-}\" && IFS= read -r line && printf 'received:%s\\n' \"$line\"".into(),
            ],
            workspace_path.display().to_string(),
        )
        .unwrap()
        .with_yield_time_ms(250)
        .with_tty(true);
        let owner = ProcessSessionOwner {
            task_id: Uuid::from_u128(601),
            turn_id: Uuid::from_u128(602),
            generation: 1,
        };
        let registry = ProcessSessionRegistry::default();
        let launch = || super::ProcessSessionLaunch {
            #[cfg(target_os = "linux")]
            network_acknowledgement: None,
            #[cfg(target_os = "linux")]
            network_dns_authorization: None,
            owner_wait: None,
            registry: &registry,
            owner,
            yield_time: Duration::from_millis(250),
            max_output_tokens: None,
            cleanup_barrier: None,
            finalizer: None,
            sandbox_evidence: None,
            guard: None,
        };
        let private_path = Arc::new(std::sync::OnceLock::new());
        let path_at_spawn = Arc::clone(&private_path);
        let policy = TaskExecutionPolicy {
            approval: ApprovalPolicy::OnRequest,
            sandbox: SandboxMode::ReadOnly,
            windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Restricted,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        };
        let result = run_sandboxed_exec_command_with_session(
            &request,
            &workspace,
            policy.clone(),
            Arc::new(AtomicBool::new(false)),
            Box::new(move |command, spawn| {
                let path = command
                    .get_envs()
                    .find_map(|(name, value)| (name == "TMPDIR").then_some(value).flatten())
                    .expect("native launch sets a private TMPDIR");
                path_at_spawn.set(std::path::PathBuf::from(path)).unwrap();
                spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)
            }),
            &mut discard_process_output,
            Some(launch()),
        );
        assert_eq!(result.outcome, ProcessOutcome::Running, "{result:?}");
        assert_eq!(
            result
                .sandbox_evidence
                .as_ref()
                .and_then(|evidence| evidence.backend()),
            Some(rejentt_sandbox::SandboxBackend::Seatbelt),
            "{result:?}"
        );
        let private_path = private_path.get().expect("observed the native spawn");
        assert!(
            private_path.join("home").is_dir(),
            "yield must not remove the live session directory"
        );
        let process_id = result
            .session_id
            .expect("running native process has a session ID");
        // Simulate losing the startup acknowledgement for a second, genuinely live
        // payload. It must settle only that exact handle, and report uncertainty about
        // execution even when cleanup succeeded, leaving the valid sibling untouched.
        let mut missing = run_sandboxed_exec_command_with_session(
            &request,
            &workspace,
            policy.clone(),
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
            &mut discard_process_output,
            Some(launch()),
        );
        assert_eq!(missing.outcome, ProcessOutcome::Running, "{missing:?}");
        let revoked_id = missing.session_id.unwrap();
        assert!(!super::apply_macos_startup_status(
            &mut missing,
            Err(std::io::Error::other("marker unreadable")),
            |id| { registry.settle_failed_startup(id, owner) }
        ));
        assert_eq!(
            missing.outcome,
            ProcessOutcome::OutcomeUnknown,
            "{missing:?}"
        );
        assert!(missing.cleanup_confirmed && !missing.recovery_hold);
        assert!(missing.session_id.is_none());
        assert!(!registry.contains(revoked_id, owner));
        assert!(registry.contains(process_id, owner));
        let completed = registry
            .poll(
                crate::tools::process::ProcessSessionPoll {
                    process_id,
                    owner,
                    input: Some(b"native-resume\n"),
                    close_stdin: false,
                    yield_time: Some(Duration::from_secs(2)),
                    max_output_tokens: None,
                    initial_exec: false,
                    empty_poll: false,
                },
                &mut discard_process_output,
            )
            .expect("resume the native Seatbelt process");
        assert_eq!(
            completed.outcome,
            ProcessOutcome::Exited(0),
            "{completed:?}"
        );
        assert!(
            completed.stdout.contains("received:native-resume"),
            "{completed:?}"
        );
        assert!(completed.cleanup_confirmed, "{completed:?}");
        assert_eq!(
            fs::symlink_metadata(private_path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound,
            "cleanup confirmation must include the yielded session's private TMPDIR"
        );
        assert_eq!(
            completed
                .sandbox_evidence
                .as_ref()
                .and_then(|evidence| evidence.backend()),
            Some(rejentt_sandbox::SandboxBackend::Seatbelt),
            "session continuation must retain native sandbox evidence: {completed:?}"
        );
        let expiring = run_sandboxed_exec_command_with_session(
            &request,
            &workspace,
            TaskExecutionPolicy {
                sandbox: SandboxMode::WorkspaceWrite,
                ..policy
            },
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
            &mut discard_process_output,
            Some(launch()),
        );
        registry
            .verify_native_retention_expiry(
                owner,
                expiring,
                rejentt_sandbox::SandboxBackend::Seatbelt,
            )
            .expect("native Seatbelt retained lease expires and confirms cleanup");
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires native macOS Seatbelt enforcement; unavailable hosts must fail when explicitly run"]
    fn real_macos_sandboxed_exec_enforces_filesystem_and_network_modes() {
        use super::run_sandboxed_exec_command_observed;
        use crate::tools::process::discard_process_output;
        use crate::tools::{capture_workspace_root_at, permission_policy::*};
        use std::fs;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::thread;
        use std::time::{Duration, Instant};

        assert_eq!(
            std::env::var("REJENTT_REAL_SANDBOX").as_deref(),
            Ok("1"),
            "set REJENTT_REAL_SANDBOX=1 to run the native host fixture"
        );
        assert_eq!(
            std::env::var("REJENTT_TEST_PARENT_SENTINEL").as_deref(),
            Ok("must-not-reach-sandbox-payload"),
            "the fixture requires a parent-only environment sentinel"
        );

        // Keep the workspace outside the per-run scratch granted to a sandboxed payload.
        let temporary = tempfile::Builder::new()
            .prefix("rejentt-real-macos-exec-")
            .tempdir_in("/private/tmp")
            .expect("create macOS sandbox fixture outside the allowed temp root");
        let temporary_path = temporary.path();
        let workspace_path = temporary_path.join("workspace");
        let allowed_temp_root = fs::canonicalize(std::env::temp_dir()).unwrap();
        let fixture_root = fs::canonicalize(temporary_path).unwrap();
        assert!(
            !fixture_root.starts_with(&allowed_temp_root),
            "workspace fixture must be outside Seatbelt's writable temp root"
        );
        fs::create_dir_all(workspace_path.join(".git")).unwrap();
        fs::create_dir_all(workspace_path.join("nested/.codex")).unwrap();
        fs::create_dir_all(workspace_path.join("nested/.rejentt")).unwrap();
        fs::write(workspace_path.join("note.txt"), "original").unwrap();
        fs::write(workspace_path.join(".git/config"), "protected").unwrap();
        fs::write(
            workspace_path.join("nested/.codex/config.toml"),
            "nested protected",
        )
        .unwrap();
        fs::write(
            workspace_path.join("nested/.rejentt/config.toml"),
            "nested Rejentt state protected",
        )
        .unwrap();
        let outside_canary = temporary_path.join("outside-canary.txt");
        fs::write(&outside_canary, "outside remains private").unwrap();
        fs::hard_link(&outside_canary, workspace_path.join("linked-canary.txt")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_canary, workspace_path.join("outside-link")).unwrap();
        let workspace = capture_workspace_root_at(&workspace_path).unwrap();
        let allow_spawn = unrestricted_test_gate;
        let base_policy = TaskExecutionPolicy {
            approval: ApprovalPolicy::OnRequest,
            sandbox: SandboxMode::ReadOnly,
            windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Restricted,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        };

        let read_only_request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "printf 'rejentt-read-only-payload-started\\n'; if printf changed > note.txt; then printf 'rejentt-read-only-write-allowed\\n'; exit 13; fi; printf 'rejentt-read-only-write-denied\\n'; if cat ../outside-canary.txt >/dev/null 2>&1; then printf 'rejentt-sibling-temp-readable\\n'; exit 14; else printf 'rejentt-sibling-temp-denied\\n'; fi; if test \"${REJENTT_TEST_PARENT_SENTINEL+x}\" = x; then printf 'rejentt-parent-environment-inherited\\n'; exit 15; else printf 'rejentt-parent-environment-cleared\\n'; fi".into(),
            ],
            workspace.path().display().to_string(),
        )
        .unwrap();
        let read_only = run_sandboxed_exec_command_observed(
            &read_only_request,
            &workspace,
            base_policy.clone(),
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut discard_process_output,
        );
        let read_only_canary = fs::read_to_string(workspace_path.join("note.txt")).unwrap();
        assert_eq!(
            read_only_canary, "original",
            "read-only Seatbelt execution changed the workspace canary: {read_only:?}"
        );
        assert_eq!(
            read_only.outcome,
            ProcessOutcome::Exited(0),
            "read-only fixture requires a completed payload whose workspace write was denied; setup failures, unknown outcomes, and skipped execution are not passes: {read_only:?}"
        );
        assert_eq!(
            read_only.stdout,
            "rejentt-read-only-payload-started\nrejentt-read-only-write-denied\nrejentt-sibling-temp-denied\nrejentt-parent-environment-cleared\n",
            "payload markers must prove execution, workspace and sibling-temp denial, and parent environment clearing: {read_only:?}"
        );
        assert!(read_only.cleanup_confirmed, "{read_only:?}");
        assert_eq!(
            fs::read_to_string(workspace_path.join("note.txt")).unwrap(),
            "original"
        );
        assert!(read_only.sandbox_evidence.as_ref().is_some_and(|evidence| {
            evidence.backend() == Some(rejentt_sandbox::SandboxBackend::Seatbelt)
                && evidence
                    .controls()
                    .iter()
                    .all(|record| record.status == rejentt_sandbox::SandboxEvidenceStatus::Applied)
        }));

        // Replace the pathname after the parent-side check, in the final spawn race window. The
        // child must fail its handle-to-path identity check before sandbox-exec or the payload.
        let race_workspace = temporary_path.join("race-workspace");
        let displaced_race_workspace = temporary_path.join("captured-race-workspace");
        let race_replacement = temporary_path.join("race-replacement");
        fs::create_dir(&race_workspace).unwrap();
        fs::create_dir(&race_replacement).unwrap();
        fs::write(
            race_replacement.join("canary.txt"),
            "replacement remains intact",
        )
        .unwrap();
        let race_root = capture_workspace_root_at(&race_workspace).unwrap();
        let race_request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "printf escaped > raced-write.txt; printf payload-started".into(),
            ],
            race_workspace.display().to_string(),
        )
        .unwrap();
        let mut race_observer =
            |_run_id, _sequence, _stream, _bytes: &[u8]| std::ops::ControlFlow::Continue(());
        let race_result = super::run_sandboxed_exec_command_with_session_hook(
            &race_request,
            &race_root,
            TaskExecutionPolicy {
                sandbox: SandboxMode::WorkspaceWrite,
                ..base_policy.clone()
            },
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut race_observer,
            None,
            || {
                fs::rename(&race_workspace, &displaced_race_workspace).unwrap();
                std::os::unix::fs::symlink(&race_replacement, &race_workspace).unwrap();
            },
        );
        fs::remove_file(&race_workspace).unwrap();
        fs::rename(&displaced_race_workspace, &race_workspace).unwrap();
        assert_eq!(
            race_result.outcome,
            ProcessOutcome::SpawnFailed,
            "workspace replacement before child exec must fail before payload execution: {race_result:?}"
        );
        assert!(race_result.stdout.is_empty(), "{race_result:?}");
        assert!(race_result.cleanup_confirmed, "{race_result:?}");
        assert!(!race_workspace.join("raced-write.txt").exists());
        assert_eq!(
            fs::read_to_string(race_replacement.join("canary.txt")).unwrap(),
            "replacement remains intact"
        );

        // A captured workspace whose pathname is replaced before launch must fail closed before
        // the replacement directory can be treated as the authorized workspace.
        let displaced_workspace = temporary_path.join("captured-workspace");
        let replacement_workspace = temporary_path.join("replacement-workspace");
        fs::create_dir(&replacement_workspace).unwrap();
        fs::write(
            replacement_workspace.join("canary.txt"),
            "replacement remains intact",
        )
        .unwrap();
        fs::rename(&workspace_path, &displaced_workspace).unwrap();
        std::os::unix::fs::symlink(&replacement_workspace, &workspace_path).unwrap();
        let replaced_path_request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "printf 'rejentt-replaced-workspace-payload-started\\n'".into(),
            ],
            workspace.path().display().to_string(),
        )
        .unwrap();
        let replaced_path = run_sandboxed_exec_command_observed(
            &replaced_path_request,
            &workspace,
            base_policy.clone(),
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut discard_process_output,
        );
        fs::remove_file(&workspace_path).unwrap();
        fs::rename(&displaced_workspace, &workspace_path).unwrap();
        assert_eq!(
            replaced_path.outcome,
            ProcessOutcome::SandboxSetupFailed,
            "a replaced captured workspace must fail before payload execution: {replaced_path:?}"
        );
        assert!(replaced_path.stdout.is_empty(), "{replaced_path:?}");
        assert!(replaced_path.cleanup_confirmed, "{replaced_path:?}");
        assert_eq!(
            fs::read_to_string(replacement_workspace.join("canary.txt")).unwrap(),
            "replacement remains intact"
        );

        let workspace_write_policy = TaskExecutionPolicy {
            sandbox: SandboxMode::WorkspaceWrite,
            ..base_policy.clone()
        };
        let workspace_write_request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "printf changed > note.txt; if printf unprotected > .git/config 2>/dev/null; then exit 13; fi; if printf unprotected > linked-canary.txt 2>/dev/null; then exit 14; fi; if printf unprotected > outside-link 2>/dev/null; then exit 15; fi; if /bin/ln ../outside-canary.txt new-external-hardlink.txt; then exit 16; else printf 'rejentt-external-hardlink-denied\\n'; fi; test ! -e new-external-hardlink.txt; if /bin/ln .git/config new-metadata-hardlink.txt; then exit 17; else printf 'rejentt-metadata-hardlink-denied\\n'; fi; test ! -e new-metadata-hardlink.txt; if /bin/mv nested nested-renamed 2>/dev/null; then exit 18; else printf 'rejentt-protected-ancestor-rename-denied\\n'; fi; if printf unprotected > nested/.rejentt/config.toml 2>/dev/null; then exit 19; fi; printf sibling > nested/sibling.txt; test ! -e nested-renamed; test \"$(cat note.txt)\" = changed && test \"$(cat .git/config)\" = protected && test \"$(cat nested/.codex/config.toml)\" = 'nested protected' && test \"$(cat nested/.rejentt/config.toml)\" = 'nested Rejentt state protected'".into(),
            ],
            workspace.path().display().to_string(),
        )
        .unwrap();
        let workspace_write = run_sandboxed_exec_command_observed(
            &workspace_write_request,
            &workspace,
            workspace_write_policy.clone(),
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut discard_process_output,
        );
        assert_eq!(
            workspace_write.outcome,
            ProcessOutcome::Exited(0),
            "{workspace_write:?}"
        );
        assert!(
            workspace_write
                .stdout
                .contains("rejentt-external-hardlink-denied"),
            "external hardlink attempt must be denied by the native profile: {workspace_write:?}"
        );
        assert!(
            workspace_write
                .stdout
                .contains("rejentt-metadata-hardlink-denied"),
            "metadata hardlink attempt must be denied by the native profile: {workspace_write:?}"
        );
        assert!(
            workspace_write
                .stdout
                .contains("rejentt-protected-ancestor-rename-denied"),
            "renaming a directory above protected metadata must be denied: {workspace_write:?}"
        );
        assert!(
            workspace_write
                .stderr
                .matches("Operation not permitted")
                .count()
                >= 2,
            "both hardlink attempts must receive an OS permission denial: {workspace_write:?}"
        );
        assert!(workspace_write.cleanup_confirmed, "{workspace_write:?}");
        assert_eq!(
            fs::read_to_string(workspace_path.join("note.txt")).unwrap(),
            "changed"
        );
        assert_eq!(
            fs::read_to_string(workspace_path.join(".git/config")).unwrap(),
            "protected"
        );
        assert_eq!(
            fs::read_to_string(workspace_path.join("nested/.codex/config.toml")).unwrap(),
            "nested protected"
        );
        assert_eq!(
            fs::read_to_string(workspace_path.join("nested/.rejentt/config.toml")).unwrap(),
            "nested Rejentt state protected"
        );
        assert_eq!(
            fs::read_to_string(workspace_path.join("nested/sibling.txt")).unwrap(),
            "sibling"
        );
        assert_eq!(
            fs::read_to_string(&outside_canary).unwrap(),
            "outside remains private"
        );

        let timeout_request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec!["-c".into(), "sleep 30".into()],
            workspace.path().display().to_string(),
        )
        .unwrap()
        .with_timeout_ms(Some(5_000));
        let timed_out = run_sandboxed_exec_command_observed(
            &timeout_request,
            &workspace,
            TaskExecutionPolicy {
                resources: ProcessResourcePolicy::HostSelected(
                    crate::tools::permission_policy::ProcessResourceLimits {
                        timeout_ms: Some(50),
                        ..Default::default()
                    },
                ),
                ..workspace_write_policy.clone()
            },
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut discard_process_output,
        );
        assert_eq!(timed_out.outcome, ProcessOutcome::TimedOut, "{timed_out:?}");
        assert!(timed_out.cleanup_confirmed, "{timed_out:?}");
        assert!(timed_out.elapsed_ms < 4_000, "{timed_out:?}");
        assert!(
            timed_out.sandbox_evidence.as_ref().is_some_and(|evidence| {
                evidence.backend() == Some(rejentt_sandbox::SandboxBackend::Seatbelt)
                    && evidence.controls().iter().all(|record| {
                        record.status == rejentt_sandbox::SandboxEvidenceStatus::Applied
                    })
            }),
            "{timed_out:?}"
        );
        assert_native_exec_output_cap(&workspace);

        let cancellation = Arc::new(AtomicBool::new(false));
        let cancellation_from_observer = Arc::clone(&cancellation);
        const CANCELLATION_MARKER: &[u8] = b"rejentt-cancel-started";
        let mut cancel_after_start = move |_, _, stream, bytes: &[u8]| {
            if stream == rejentt_sandbox::ProcessOutputStream::Stdout
                && bytes
                    .windows(CANCELLATION_MARKER.len())
                    .any(|window| window == CANCELLATION_MARKER)
            {
                cancellation_from_observer.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            std::ops::ControlFlow::Continue(())
        };
        let cancellation_request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "printf 'rejentt-cancel-started\\n'; sleep 30".into(),
            ],
            workspace.path().display().to_string(),
        )
        .unwrap();
        let cancelled = run_sandboxed_exec_command_observed(
            &cancellation_request,
            &workspace,
            workspace_write_policy.clone(),
            Arc::clone(&cancellation),
            allow_spawn(),
            &mut cancel_after_start,
        );
        assert!(cancellation.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            cancelled.outcome,
            ProcessOutcome::Cancelled,
            "{cancelled:?}"
        );
        assert!(
            cancelled.stdout.contains("rejentt-cancel-started"),
            "{cancelled:?}"
        );
        assert!(cancelled.cleanup_confirmed, "{cancelled:?}");

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut request = [0; 1024];
                        let _ = stream.read(&mut request);
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                        return true;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return false;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return false,
                }
            }
        });
        let restricted_network_request = HostProcessRequest::new(
            "/usr/bin/curl".into(),
            vec![
                "--max-time".into(),
                "1".into(),
                "--silent".into(),
                "--output".into(),
                "/dev/null".into(),
                format!("http://127.0.0.1:{port}/"),
            ],
            workspace.path().display().to_string(),
        )
        .unwrap();
        let restricted_network = run_sandboxed_exec_command_observed(
            &restricted_network_request,
            &workspace,
            workspace_write_policy.clone(),
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut discard_process_output,
        );
        assert!(
            matches!(restricted_network.outcome, ProcessOutcome::Exited(code) if code != 0),
            "restricted-network fixture must reach curl and fail its loopback connection: {restricted_network:?}"
        );
        assert!(
            restricted_network.cleanup_confirmed,
            "{restricted_network:?}"
        );
        assert!(
            !accept.join().unwrap(),
            "restricted network reached the host listener"
        );

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut request = [0; 1024];
                        let _ = stream.read(&mut request);
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                        return true;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return false;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return false,
                }
            }
        });
        let enabled_network_policy = TaskExecutionPolicy {
            network: NetworkPolicy::Enabled,
            ..workspace_write_policy.clone()
        };
        let enabled_network_request = HostProcessRequest::new(
            "/usr/bin/curl".into(),
            vec![
                "--max-time".into(),
                "2".into(),
                "--silent".into(),
                "--fail".into(),
                "--output".into(),
                "/dev/null".into(),
                "--noproxy".into(),
                "*".into(),
                format!("http://127.0.0.1:{port}/"),
            ],
            workspace.path().display().to_string(),
        )
        .unwrap();
        let enabled_network = run_sandboxed_exec_command_observed(
            &enabled_network_request,
            &workspace,
            enabled_network_policy.clone(),
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut discard_process_output,
        );
        assert_eq!(
            enabled_network.outcome,
            ProcessOutcome::Exited(0),
            "{enabled_network:?}"
        );
        assert!(enabled_network.cleanup_confirmed, "{enabled_network:?}");
        assert!(
            accept.join().unwrap(),
            "enabled network could not reach the host listener"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sandboxed_general_exec_never_spawns_the_payload_directly() {
        use super::run_sandboxed_exec_command_observed;
        use crate::test_support::TempDir;
        use crate::tools::process::discard_process_output;
        use crate::tools::{capture_workspace_root_at, permission_policy::TaskExecutionPolicy};
        use std::fs;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        let temporary = TempDir::with_prefix("rejentt-sandboxed-exec-");
        let workspace_path = temporary.join("workspace");
        fs::create_dir_all(&workspace_path).unwrap();
        let workspace = capture_workspace_root_at(&workspace_path).unwrap();
        let request = HostProcessRequest::new(
            "/usr/bin/true".into(),
            Vec::new(),
            workspace.path().display().to_string(),
        )
        .expect("valid request");
        let spawn_calls = Arc::new(AtomicUsize::new(0));
        let spawn_calls_for_gate = Arc::clone(&spawn_calls);
        let observed_program = Arc::new(std::sync::Mutex::new(None::<String>));
        let observed_program_for_gate = Arc::clone(&observed_program);
        let spawn_gate: rejentt_sandbox::SpawnAuthorizationGate =
            Box::new(move |command, _spawn| {
                spawn_calls_for_gate.fetch_add(1, Ordering::SeqCst);
                *observed_program_for_gate.lock().unwrap() =
                    Some(command.get_program().to_string_lossy().into_owned());
                Err(rejentt_sandbox::SpawnGateError::Denied)
            });
        let result = run_sandboxed_exec_command_observed(
            &request,
            &workspace,
            TaskExecutionPolicy::default(),
            Arc::new(AtomicBool::new(false)),
            spawn_gate,
            &mut discard_process_output,
        );

        assert_eq!(
            result.profile,
            crate::ProcessExecutionProfile::SandboxedExecCommandV1
        );
        assert_ne!(result.outcome, ProcessOutcome::Exited(0));
        assert!(result.cleanup_confirmed);
        assert!(spawn_calls.load(Ordering::SeqCst) <= 1);
        let observed_program = observed_program.lock().unwrap().clone();
        if let Some(program) = observed_program.as_deref() {
            assert!(
                program.ends_with("bwrap"),
                "spawn gate received {program:?}"
            );
            assert_eq!(result.outcome, ProcessOutcome::Denied);
        } else {
            assert!(matches!(
                result.outcome,
                ProcessOutcome::SandboxUnavailable | ProcessOutcome::SandboxSetupFailed
            ));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn protected_workspace_metadata_symlinks_fail_closed() {
        use super::workspace_read_only_paths;
        use crate::test_support::TempDir;
        use std::fs;
        use std::os::fd::AsRawFd;

        let temporary = TempDir::with_prefix("rejentt-protected-metadata-");
        for path in [".git", ".agents", ".codex", ".aws"] {
            let workspace_path = temporary.join(format!("workspace-{path}"));
            fs::create_dir_all(&workspace_path).unwrap();
            std::os::unix::fs::symlink(temporary.path(), workspace_path.join(path)).unwrap();
            let root = fs::File::open(&workspace_path).unwrap();
            let error = workspace_read_only_paths(
                root.as_raw_fd(),
                &std::sync::atomic::AtomicBool::new(false),
            )
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("workspace metadata path {path} is a symlink")),
                "{error}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn workspace_protection_scan_stops_when_cancelled() {
        use super::workspace_read_only_paths;
        use crate::test_support::TempDir;
        use std::fs;
        use std::os::fd::AsRawFd;
        use std::sync::atomic::AtomicBool;

        let temporary = TempDir::with_prefix("rejentt-cancelled-workspace-scan-");
        fs::create_dir_all(temporary.path()).unwrap();
        let root = fs::File::open(temporary.path()).unwrap();
        let cancelled = AtomicBool::new(true);

        let error = workspace_read_only_paths(root.as_raw_fd(), &cancelled).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
        assert!(error
            .to_string()
            .contains("workspace protection scan was cancelled"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn protected_workspace_metadata_pins_nested_repository_paths() {
        use super::workspace_read_only_paths;
        use crate::test_support::TempDir;
        use std::fs;
        use std::os::fd::AsRawFd;

        let temporary = TempDir::with_prefix("rejentt-nested-protected-metadata-");
        let nested_git = temporary.join("module/.git");
        fs::create_dir_all(&nested_git).unwrap();
        fs::write(nested_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let root = fs::File::open(temporary.path()).unwrap();
        let (protected, has_metadata) =
            workspace_read_only_paths(root.as_raw_fd(), &std::sync::atomic::AtomicBool::new(false))
                .unwrap();
        assert!(has_metadata);
        assert_eq!(protected.len(), 1);
        assert_eq!(
            protected[0].relative_path,
            std::path::Path::new("module/.git")
        );
        assert!(protected[0].source_fd.metadata().unwrap().is_dir());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn workspace_hardlinks_to_outside_inodes_are_mounted_read_only() {
        use super::workspace_read_only_paths;
        use crate::test_support::TempDir;
        use std::fs;
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;

        let temporary = TempDir::with_prefix("rejentt-workspace-hardlink-");
        let workspace_path = temporary.join("workspace");
        fs::create_dir_all(&workspace_path).unwrap();
        let outside = temporary.join("outside-canary.txt");
        fs::write(&outside, "outside remains private").unwrap();
        let alias = workspace_path.join("linked-canary.txt");
        fs::hard_link(&outside, &alias).unwrap();
        let root = fs::File::open(&workspace_path).unwrap();
        let (protected, has_metadata) =
            workspace_read_only_paths(root.as_raw_fd(), &std::sync::atomic::AtomicBool::new(false))
                .unwrap();
        assert!(!has_metadata);
        assert_eq!(protected.len(), 1);
        assert_eq!(
            protected[0].relative_path,
            std::path::Path::new("linked-canary.txt")
        );
        assert_eq!(
            protected[0].source_fd.metadata().unwrap().ino(),
            fs::metadata(&outside).unwrap().ino()
        );

        fs::remove_file(&alias).unwrap();
        fs::write(workspace_path.join("internal-a"), "workspace file").unwrap();
        fs::hard_link(
            workspace_path.join("internal-a"),
            workspace_path.join("internal-b"),
        )
        .unwrap();
        let internal_root = fs::File::open(&workspace_path).unwrap();
        let (internal_links, has_metadata) = workspace_read_only_paths(
            internal_root.as_raw_fd(),
            &std::sync::atomic::AtomicBool::new(false),
        )
        .unwrap();
        assert!(internal_links.is_empty());
        assert!(!has_metadata);
        assert_eq!(
            fs::read_to_string(outside).unwrap(),
            "outside remains private"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires native rootless Bubblewrap namespaces; unavailable hosts must fail when explicitly run"]
    fn real_linux_sandboxed_exec_session_yields_and_resumes_with_native_evidence() {
        use super::run_sandboxed_exec_command_with_session;
        use crate::tools::permission_policy::{NetworkPolicy, SandboxMode, TaskExecutionPolicy};
        use crate::tools::process::discard_process_output;
        use crate::tools::process::{ProcessSessionOwner, ProcessSessionRegistry};
        use crate::tools::{capture_workspace_root_at, permission_policy::ProcessResourcePolicy};
        use std::fs;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;
        use uuid::Uuid;

        assert_eq!(
            std::env::var("REJENTT_REAL_SANDBOX").as_deref(),
            Ok("1"),
            "set REJENTT_REAL_SANDBOX=1 to run the native host fixture"
        );

        let temporary = crate::test_support::TempDir::with_prefix("rejentt-linux-session-");
        for sandbox in [SandboxMode::ReadOnly, SandboxMode::WorkspaceWrite] {
            let workspace_path = temporary.join(format!("workspace-{sandbox:?}"));
            fs::create_dir_all(&workspace_path).unwrap();
            let workspace = capture_workspace_root_at(&workspace_path).unwrap();
            let request = HostProcessRequest::new(
                "/bin/sh".into(),
                vec![
                    "-c".into(),
                    "IFS= read -r line; printf 'received:%s\\n' \"$line\"; if (mkdir -p .codex && printf unexpected > .codex/canary) 2>/dev/null; then exit 20; fi".into(),
                ],
                workspace_path.display().to_string(),
            )
            .unwrap()
            .with_yield_time_ms(250);
            let owner = ProcessSessionOwner {
                task_id: Uuid::from_u128(501),
                turn_id: Uuid::from_u128(502),
                generation: 1,
            };
            let registry = ProcessSessionRegistry::default();
            let launch = super::ProcessSessionLaunch {
                #[cfg(target_os = "linux")]
                network_acknowledgement: None,
                #[cfg(target_os = "linux")]
                network_dns_authorization: None,
                owner_wait: None,
                registry: &registry,
                owner,
                yield_time: Duration::from_millis(250),
                max_output_tokens: None,
                cleanup_barrier: None,
                finalizer: None,
                sandbox_evidence: None,
                guard: None,
            };
            let result = run_sandboxed_exec_command_with_session(
                &request,
                &workspace,
                TaskExecutionPolicy {
                    approval: crate::tools::permission_policy::ApprovalPolicy::OnRequest,
                    sandbox,
                    windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
                    windows_mxc_allowed: true,
                    network: NetworkPolicy::Restricted,
                    resources: ProcessResourcePolicy::ReferenceDefaults,
                },
                Arc::new(AtomicBool::new(false)),
                unrestricted_test_gate(),
                &mut discard_process_output,
                Some(launch),
            );
            assert_eq!(result.outcome, ProcessOutcome::Running, "{result:?}");
            assert_eq!(
                result
                    .sandbox_evidence
                    .as_ref()
                    .and_then(|evidence| evidence.backend()),
                Some(rejentt_sandbox::SandboxBackend::Bubblewrap),
                "{result:?}"
            );
            assert_eq!(
                workspace_path.join(".codex").exists(),
                sandbox == SandboxMode::WorkspaceWrite
            );
            for name in [".git", ".agents", ".rejentt", ".aws"] {
                assert!(!workspace_path.join(name).exists());
            }
            let process_id = result
                .session_id
                .expect("running native process has a session ID");
            let completed = registry
                .poll(
                    crate::tools::process::ProcessSessionPoll {
                        process_id,
                        owner,
                        input: Some(b"native-resume\n"),
                        close_stdin: false,
                        yield_time: Some(Duration::from_secs(2)),
                        max_output_tokens: None,
                        initial_exec: false,
                        empty_poll: false,
                    },
                    &mut discard_process_output,
                )
                .expect("resume the native sandbox process");
            assert_eq!(
                completed.outcome,
                ProcessOutcome::Exited(0),
                "{completed:?}"
            );
            assert!(
                completed.stdout.contains("received:native-resume"),
                "{completed:?}"
            );
            assert!(completed.cleanup_confirmed, "{completed:?}");
            assert_eq!(
                completed
                    .sandbox_evidence
                    .as_ref()
                    .and_then(|evidence| evidence.backend()),
                Some(rejentt_sandbox::SandboxBackend::Bubblewrap),
                "session continuation must retain native sandbox evidence: {completed:?}"
            );
            for name in [".git", ".agents", ".codex", ".rejentt", ".aws"] {
                assert!(
                    !workspace_path.join(name).exists(),
                    "synthetic mask remains: {name}"
                );
            }
            if sandbox == SandboxMode::WorkspaceWrite {
                let expiring = run_sandboxed_exec_command_with_session(
                    &request,
                    &workspace,
                    TaskExecutionPolicy {
                        sandbox: SandboxMode::WorkspaceWrite,
                        ..TaskExecutionPolicy::default()
                    },
                    Arc::new(AtomicBool::new(false)),
                    unrestricted_test_gate(),
                    &mut discard_process_output,
                    Some(super::ProcessSessionLaunch {
                        owner_wait: None,
                        registry: &registry,
                        owner,
                        yield_time: Duration::from_millis(250),
                        max_output_tokens: None,
                        cleanup_barrier: None,
                        finalizer: None,
                        sandbox_evidence: None,
                        network_acknowledgement: None,
                        network_dns_authorization: None,
                        guard: None,
                    }),
                );
                registry
                    .verify_native_retention_expiry(
                        owner,
                        expiring,
                        rejentt_sandbox::SandboxBackend::Bubblewrap,
                    )
                    .expect("native Bubblewrap retained lease expires and confirms cleanup");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires rootless Bubblewrap user/PID/network namespaces; unavailable hosts must fail when explicitly run"]
    fn real_sandboxed_exec_enforces_filesystem_modes_and_workspace_metadata() {
        use super::run_sandboxed_exec_command_observed;
        use crate::test_support::TempDir;
        use crate::tools::process::discard_process_output;
        use crate::tools::{capture_workspace_root_at, permission_policy::*};
        use std::fs;
        use std::net::TcpListener;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::thread;
        use std::time::{Duration, Instant};

        assert_eq!(
            std::env::var("REJENTT_REAL_SANDBOX").as_deref(),
            Ok("1"),
            "set REJENTT_REAL_SANDBOX=1 to run the native host fixture"
        );

        let temporary = TempDir::with_prefix("rejentt-real-general-exec-");
        let workspace_path = temporary.join("workspace");
        fs::create_dir_all(workspace_path.join(".git")).unwrap();
        fs::create_dir_all(workspace_path.join(".aws")).unwrap();
        fs::write(workspace_path.join("note.txt"), "original").unwrap();
        let outside_hardlink_canary = temporary.join("outside-hardlink-canary.txt");
        fs::write(&outside_hardlink_canary, "outside remains private").unwrap();
        fs::hard_link(
            &outside_hardlink_canary,
            workspace_path.join("linked-canary.txt"),
        )
        .unwrap();
        fs::write(workspace_path.join(".git/config"), "protected").unwrap();
        fs::write(workspace_path.join(".aws/credentials"), "protected").unwrap();
        let workspace = capture_workspace_root_at(&workspace_path).unwrap();
        let allow_spawn = || -> rejentt_sandbox::SpawnAuthorizationGate {
            Box::new(|command, spawn| {
                spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)
            })
        };
        let read_only_policy = TaskExecutionPolicy {
            network: NetworkPolicy::Enabled,
            ..TaskExecutionPolicy::default()
        };
        let read_only_request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec!["-c".into(), "printf changed > note.txt".into()],
            workspace.path().display().to_string(),
        )
        .unwrap();
        let read_only = run_sandboxed_exec_command_observed(
            &read_only_request,
            &workspace,
            read_only_policy.clone(),
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut discard_process_output,
        );
        assert!(
            matches!(read_only.outcome, ProcessOutcome::Exited(code) if code != 0),
            "read-only fixture requires a confirmed payload exit with a denied write; setup failures, unknown outcomes, and skipped execution are not passes: {read_only:?}"
        );
        assert_eq!(
            fs::read_to_string(workspace_path.join("note.txt")).unwrap(),
            "original"
        );
        assert!(read_only.cleanup_confirmed, "{read_only:?}");

        let workspace_write_enabled = TaskExecutionPolicy {
            approval: ApprovalPolicy::OnRequest,
            sandbox: SandboxMode::WorkspaceWrite,
            windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Enabled,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        };
        let workspace_write_request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "printf changed > note.txt; (printf unprotected > .git/config) 2>/dev/null; (printf unprotected > .aws/credentials) 2>/dev/null; (printf unprotected > linked-canary.txt) 2>/dev/null; test \"$(cat note.txt)\" = changed && test \"$(cat .git/config)\" = protected && test \"$(cat .aws/credentials)\" = protected && test \"$(cat linked-canary.txt)\" = \"outside remains private\"".into(),
            ],
            workspace.path().display().to_string(),
        )
        .unwrap();
        let workspace_write = run_sandboxed_exec_command_observed(
            &workspace_write_request,
            &workspace,
            workspace_write_enabled.clone(),
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut discard_process_output,
        );
        assert_eq!(
            workspace_write.outcome,
            ProcessOutcome::Exited(0),
            "{workspace_write:?}"
        );
        assert_eq!(
            fs::read_to_string(workspace_path.join("note.txt")).unwrap(),
            "changed"
        );
        assert_eq!(
            fs::read_to_string(workspace_path.join(".git/config")).unwrap(),
            "protected"
        );
        assert_eq!(
            fs::read_to_string(workspace_path.join(".aws/credentials")).unwrap(),
            "protected"
        );
        assert_eq!(
            fs::read_to_string(&outside_hardlink_canary).unwrap(),
            "outside remains private"
        );
        assert!(workspace_write.cleanup_confirmed, "{workspace_write:?}");

        // Pinned Codex masks missing top-level .codex, but permits ordinary creation of
        // other absent project metadata. Preserve that distinction in a fresh workspace.
        let fresh_path = temporary.join("fresh-workspace");
        fs::create_dir(&fresh_path).unwrap();
        let fresh_workspace = capture_workspace_root_at(&fresh_path).unwrap();
        let fresh_request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "set -eu; printf ordinary > ordinary.txt; mkdir .git .agents .rejentt .aws; for name in .git .agents .rejentt .aws; do printf ordinary > \"$name/canary\"; done; if (mkdir -p .codex && printf unexpected > .codex/canary) 2>/dev/null; then exit 19; fi; test ! -e .codex/canary; printf 'metadata-masked\\n'".into(),
            ],
            fresh_path.display().to_string(),
        )
        .unwrap();
        let denied = run_sandboxed_exec_command_observed(
            &fresh_request,
            &fresh_workspace,
            workspace_write_enabled.clone(),
            Arc::new(AtomicBool::new(false)),
            Box::new(|_, _| Err(rejentt_sandbox::SpawnGateError::Denied)),
            &mut discard_process_output,
        );
        assert_eq!(denied.outcome, ProcessOutcome::Denied, "{denied:?}");
        assert!(
            denied.cleanup_confirmed && !denied.recovery_hold,
            "{denied:?}"
        );
        assert!(fs::read_dir(&fresh_path).unwrap().next().is_none());
        let fresh = run_sandboxed_exec_command_observed(
            &fresh_request,
            &fresh_workspace,
            workspace_write_enabled.clone(),
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut discard_process_output,
        );
        assert_eq!(fresh.outcome, ProcessOutcome::Exited(0), "{fresh:?}");
        assert_eq!(fresh.stdout, "metadata-masked\n");
        assert!(fresh.cleanup_confirmed && !fresh.recovery_hold, "{fresh:?}");
        assert_eq!(
            fs::read_to_string(fresh_path.join("ordinary.txt")).unwrap(),
            "ordinary"
        );
        assert!(!fresh_path.join(".codex").exists());
        for name in [".git", ".agents", ".rejentt", ".aws"] {
            assert_eq!(
                fs::read_to_string(fresh_path.join(name).join("canary")).unwrap(),
                "ordinary"
            );
        }

        let hardlink_creation_request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "ln note.txt new-hardlink.txt; test ! -e new-hardlink.txt".into(),
            ],
            workspace.path().display().to_string(),
        )
        .unwrap();
        let hardlink_creation = run_sandboxed_exec_command_observed(
            &hardlink_creation_request,
            &workspace,
            workspace_write_enabled.clone(),
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut discard_process_output,
        );
        assert_eq!(hardlink_creation.outcome, ProcessOutcome::Exited(0));
        assert!(!workspace_path.join("new-hardlink.txt").exists());

        let timeout_request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec!["-c".into(), "sleep 30".into()],
            workspace.path().display().to_string(),
        )
        .unwrap()
        .with_timeout_ms(Some(5_000));
        let timed_out = run_sandboxed_exec_command_observed(
            &timeout_request,
            &workspace,
            TaskExecutionPolicy {
                resources: ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
                    timeout_ms: Some(50),
                    ..ProcessResourceLimits::default()
                }),
                ..workspace_write_enabled
            },
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut discard_process_output,
        );
        assert_eq!(timed_out.outcome, ProcessOutcome::TimedOut, "{timed_out:?}");
        assert!(timed_out.cleanup_confirmed, "{timed_out:?}");
        assert!(timed_out.elapsed_ms < 4_000, "{timed_out:?}");
        assert!(timed_out.sandbox_evidence.is_some(), "{timed_out:?}");
        assert_native_exec_output_cap(&workspace);

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        drop(stream);
                        return true;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return false;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return false,
                }
            }
        });
        let enabled_network = TaskExecutionPolicy {
            network: NetworkPolicy::Enabled,
            ..workspace_write_enabled
        };
        let enabled_network_request = HostProcessRequest::new(
            "/usr/bin/python3".into(),
            vec![
                "-c".into(),
                format!(
                    "import socket; s=socket.create_connection(('127.0.0.1', {port}), timeout=2); s.close()"
                ),
            ],
            workspace.path().display().to_string(),
        )
        .unwrap();
        let enabled_network_result = run_sandboxed_exec_command_observed(
            &enabled_network_request,
            &workspace,
            enabled_network,
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut discard_process_output,
        );
        assert_eq!(enabled_network_result.outcome, ProcessOutcome::Exited(0));
        assert!(
            accept.join().unwrap(),
            "enabled network did not reach the host listener"
        );
        assert!(enabled_network_result.cleanup_confirmed);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires rootless Bubblewrap user/PID/network namespaces; unavailable hosts must fail when explicitly run"]
    fn real_sandboxed_exec_enforces_restricted_network() {
        use super::run_sandboxed_exec_command_observed;
        use crate::test_support::TempDir;
        use crate::tools::process::discard_process_output;
        use crate::tools::{capture_workspace_root_at, permission_policy::*};
        use std::fs;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        assert_eq!(
            std::env::var("REJENTT_REAL_SANDBOX").as_deref(),
            Ok("1"),
            "set REJENTT_REAL_SANDBOX=1 to run the native host fixture"
        );

        let temporary = TempDir::with_prefix("rejentt-real-restricted-network-");
        let workspace_path = temporary.join("workspace");
        fs::create_dir_all(&workspace_path).unwrap();
        let workspace = capture_workspace_root_at(&workspace_path).unwrap();
        let request = HostProcessRequest::new(
            "/usr/bin/python3".into(),
            vec![
                "-c".into(),
                "import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM)".into(),
            ],
            workspace.path().display().to_string(),
        )
        .unwrap();
        let policy = TaskExecutionPolicy {
            approval: ApprovalPolicy::OnRequest,
            sandbox: SandboxMode::WorkspaceWrite,
            windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Restricted,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        };
        let spawn_gate: rejentt_sandbox::SpawnAuthorizationGate = Box::new(|command, spawn| {
            spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)
        });
        let result = run_sandboxed_exec_command_observed(
            &request,
            &workspace,
            policy.clone(),
            Arc::new(AtomicBool::new(false)),
            spawn_gate,
            &mut discard_process_output,
        );

        assert!(
            matches!(result.outcome, ProcessOutcome::Exited(code) if code != 0),
            "restricted-network fixture requires a confirmed payload exit with a denied IP socket; setup failures, unknown outcomes, and skipped execution are not passes: {result:?}"
        );
        assert!(result.cleanup_confirmed, "{result:?}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_full_access_process_uses_the_unix_supervisor() {
        use super::run;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec!["-c".into(), "printf rejentt-macos-host-process".into()],
            "/tmp".into(),
        )
        .expect("valid direct-argv request");
        let gate: rejentt_sandbox::SpawnAuthorizationGate = Box::new(|command, spawn| {
            spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)
        });
        let result = run(&request, Arc::new(AtomicBool::new(false)), gate);

        assert_eq!(result.outcome, ProcessOutcome::Exited(0));
        assert_eq!(result.stdout, "rejentt-macos-host-process");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(result.succeeded());
        assert!(result.sandbox_evidence.is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_full_access_supervisor_enforces_timeout_cancellation_and_output_bounds() {
        use super::{run_with_limits, run_with_limits_and_observer, HOST_EXEC_OUTPUT_LIMIT};
        use std::ops::ControlFlow;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::thread;
        use std::time::Duration;

        let timeout_request =
            HostProcessRequest::new("/bin/sleep".into(), vec!["2".into()], "/tmp".into())
                .expect("valid timeout request");
        let timed_out = run_with_limits(
            &timeout_request,
            Arc::new(AtomicBool::new(false)),
            Box::new(|command, spawn| {
                spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)
            }),
            Duration::from_millis(50),
            HOST_EXEC_OUTPUT_LIMIT,
        );
        assert_eq!(timed_out.outcome, ProcessOutcome::TimedOut);
        assert!(timed_out.cleanup_confirmed, "{timed_out:?}");
        assert!(!timed_out.succeeded());

        let cancellation = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&cancellation);
        let cancel_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            trigger.store(true, Ordering::SeqCst);
        });
        let cancelled = run_with_limits(
            &timeout_request,
            cancellation,
            Box::new(|command, spawn| {
                spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)
            }),
            Duration::from_secs(2),
            HOST_EXEC_OUTPUT_LIMIT,
        );
        cancel_thread.join().expect("cancellation trigger");
        assert_eq!(cancelled.outcome, ProcessOutcome::Cancelled);
        assert!(cancelled.cleanup_confirmed, "{cancelled:?}");
        assert!(!cancelled.succeeded());

        let output_request = HostProcessRequest::new(
            "/usr/bin/head".into(),
            vec!["-c".into(), "100".into(), "/dev/zero".into()],
            "/tmp".into(),
        )
        .expect("valid output request");
        let mut observed = Vec::new();
        let mut observer = |_, _, _, bytes: &[u8]| {
            observed.extend_from_slice(bytes);
            ControlFlow::Continue(())
        };
        let output_limited = run_with_limits_and_observer(
            &output_request,
            Arc::new(AtomicBool::new(false)),
            Box::new(|command, spawn| {
                spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)
            }),
            Duration::from_secs(2),
            10,
            &mut observer,
        );
        assert_eq!(output_limited.outcome, ProcessOutcome::Exited(0));
        assert!(output_limited.truncated);
        assert_eq!(output_limited.output_bytes, 10);
        assert!(output_limited.cleanup_confirmed, "{output_limited:?}");
        assert!(output_limited.succeeded());
        assert_eq!(observed.len(), 100);
    }

    #[test]
    fn host_request_accepts_direct_argv_and_empty_arguments_without_shell_parsing() {
        let request = HostProcessRequest::new(
            "/usr/bin/printf".into(),
            vec!["%s".into(), "literal; text".into(), String::new()],
            "/tmp".into(),
        )
        .unwrap();

        assert_eq!(request.executable(), "/usr/bin/printf");
        assert_eq!(request.arguments()[1], "literal; text");
    }

    #[cfg(unix)]
    #[test]
    fn codex_command_classifier_covers_direct_argv_and_wrapped_shell_commands() {
        let direct =
            HostProcessRequest::new("rm".into(), vec!["-rf".into(), "/".into()], "/tmp".into())
                .expect("valid direct argv");
        assert!(direct.has_dangerous_or_unclassified_command());

        let wrapped_shell = HostProcessRequest::new_shell(
            "env TARGET=/tmp/example rm -f /tmp/example".into(),
            None,
            Some("/bin/bash".into()),
            Some(false),
        )
        .expect("valid shell request");
        assert!(wrapped_shell.has_dangerous_or_unclassified_command());

        let ordinary_shell = HostProcessRequest::new_shell(
            "printf '%s' safe".into(),
            None,
            Some("/bin/bash".into()),
            Some(false),
        )
        .expect("valid shell request");
        assert!(!ordinary_shell.has_dangerous_or_unclassified_command());

        let dynamic_shell = HostProcessRequest::new_shell(
            "cmd=rm; $cmd -rf /tmp/example".into(),
            None,
            Some("/bin/bash".into()),
            Some(false),
        )
        .expect("valid shell request");
        assert!(dynamic_shell.has_dangerous_or_unclassified_command());

        let literal_argv = HostProcessRequest::new_direct_argv(
            "printf".into(),
            vec!["%s".into(), "literal; text".into()],
            Some("/tmp".into()),
        )
        .expect("valid direct argv");
        assert!(!literal_argv.has_dangerous_or_unclassified_command());
    }

    #[cfg(unix)]
    #[test]
    fn explicitly_authorized_shell_request_executes_command_text_with_codex_shell_arguments() {
        use super::run;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let request = HostProcessRequest::new_shell(
            "printf 'rejentt-shell:%s' 'actual'; printf ':shell'".into(),
            Some("/tmp".into()),
            Some("/bin/sh".into()),
            Some(false),
        )
        .expect("valid shell request");
        let gate: rejentt_sandbox::SpawnAuthorizationGate = Box::new(|command, spawn| {
            spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)
        });

        let result = run(&request, Arc::new(AtomicBool::new(false)), gate);

        assert_eq!(result.outcome, ProcessOutcome::Exited(0));
        assert_eq!(result.stdout, "rejentt-shell:actual:shell");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(result.succeeded());
        assert!(result.sandbox_evidence.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn empty_codex_shell_command_is_valid_and_runs_through_the_host_supervisor() {
        use super::run;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let request = HostProcessRequest::new_shell(
            String::new(),
            Some("/tmp".into()),
            Some("/bin/sh".into()),
            Some(false),
        )
        .expect("an empty command is valid shell input");
        let gate: rejentt_sandbox::SpawnAuthorizationGate = Box::new(|command, spawn| {
            spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)
        });

        let result = run(&request, Arc::new(AtomicBool::new(false)), gate);

        assert_eq!(result.outcome, ProcessOutcome::Exited(0));
        assert!(result.cleanup_confirmed, "{result:?}");
    }

    #[test]
    fn host_request_rejects_control_characters_and_accepts_native_scale_argv() {
        assert!(HostProcessRequest::new("echo\n".into(), vec![], "/tmp".into()).is_err());
        let arguments = (0..33)
            .map(|index| {
                if index == 0 {
                    "x".repeat(2_048)
                } else {
                    format!("arg-{index}")
                }
            })
            .collect::<Vec<_>>();
        assert!(HostProcessRequest::new("echo".into(), arguments.clone(), "/tmp".into()).is_ok());
        assert!(HostProcessRequest::new_direct_argv("echo".into(), arguments, None).is_ok());
    }

    #[test]
    fn direct_argv_request_does_not_add_fixed_executable_or_workdir_limits() {
        let request = HostProcessRequest::new_direct_argv(
            "x".repeat(4_097),
            Vec::new(),
            Some("w".repeat(4_097)),
        );
        assert!(
            request.is_ok(),
            "the operating system should decide whether long process paths are valid: {request:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pipe_drain_bounds_reads_when_data_remains_available() {
        use super::{drain_pipe, CapturedOutput, PipeDrainOutcome, MAX_PIPE_DRAIN_READS_PER_POLL};
        use rejentt_sandbox::{ProcessOutputDelivery, ProcessOutputStream};
        use std::io::{self, Read};
        use uuid::Uuid;

        struct ContinuousReader(usize);

        impl Read for ContinuousReader {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                if self.0 > MAX_PIPE_DRAIN_READS_PER_POLL * 2 {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                buffer.fill(b'x');
                Ok(buffer.len())
            }
        }

        let mut reader = ContinuousReader(0);
        let mut output = CapturedOutput::default();
        let mut delivery = ProcessOutputDelivery::new(Uuid::new_v4(), None);
        let outcome = drain_pipe(
            &mut reader,
            true,
            &mut output,
            1024,
            ProcessOutputStream::Stdout,
            &mut delivery,
            false,
        )
        .unwrap();

        assert!(matches!(outcome, PipeDrainOutcome::Pending));
        assert_eq!(reader.0, MAX_PIPE_DRAIN_READS_PER_POLL);
    }

    #[test]
    fn unconfirmed_descendant_cleanup_is_never_reported_as_success() {
        let result = host_result(HostResultDetails {
            outcome: ProcessOutcome::Exited(0),
            diagnostic: Some("host process-group cleanup could not be confirmed".into()),
            stdout: String::new(),
            stderr: String::new(),
            cleanup_confirmed: false,
            recovery_hold: true,
            output_limit: 1024,
            output_bytes: 0,
            truncated: false,
            elapsed_ms: 1,
        });

        assert_eq!(
            result.profile,
            crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1
        );
        assert!(!result.cleanup_confirmed);
        assert!(result.recovery_hold);
        assert!(!result.succeeded());
        assert!(result
            .diagnostic
            .as_deref()
            .is_some_and(|message| message.contains("no Rejentt sandbox")
                && message.contains("cleanup could not be confirmed")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failure_to_establish_output_readers_always_latches_recovery_hold() {
        use super::finish_without_readers;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::time::Instant;

        let mut command = Command::new("/bin/sleep");
        command
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        let mut child = command.spawn().expect("start host process fixture");
        let process_group = child.id();
        let result = finish_without_readers(
            &mut child,
            process_group,
            Instant::now(),
            1024,
            crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1,
            None,
            "host process output could not be supervised",
        );

        assert_eq!(result.outcome, ProcessOutcome::OutcomeUnknown);
        assert!(!result.cleanup_confirmed);
        assert!(result.recovery_hold);
        assert!(result
            .diagnostic
            .as_deref()
            .is_some_and(|message| message.contains("output pipe EOF could not be checked")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cancellation_at_spawn_gate_is_reported_as_cancelled_without_launch() {
        use super::{run_with_limits, HOST_EXEC_OUTPUT_LIMIT};
        use rejentt_sandbox::{SpawnAction, SpawnGateError};
        use std::process::Command;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;

        let request = HostProcessRequest::new("/usr/bin/true".into(), Vec::new(), "/tmp".into())
            .expect("direct host request");
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancellation_at_gate = Arc::clone(&cancelled);
        let spawn_calls = Arc::new(AtomicUsize::new(0));
        let spawn_calls_at_gate = Arc::clone(&spawn_calls);
        let gate = Box::new(move |_command: Command, _spawn: SpawnAction| {
            cancellation_at_gate.store(true, Ordering::SeqCst);
            spawn_calls_at_gate.fetch_add(1, Ordering::SeqCst);
            Err(SpawnGateError::Denied)
        });

        let result = run_with_limits(
            &request,
            cancelled,
            gate,
            Duration::from_secs(1),
            HOST_EXEC_OUTPUT_LIMIT,
        );

        assert_eq!(result.outcome, ProcessOutcome::Cancelled);
        assert_eq!(spawn_calls.load(Ordering::SeqCst), 1);
        assert!(result.cleanup_confirmed);
        assert!(!result.recovery_hold);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cancelled_before_spawn_does_not_invoke_host_process() {
        use super::{run_with_limits, HOST_EXEC_OUTPUT_LIMIT};
        use rejentt_sandbox::{SpawnAction, SpawnGateError};
        use std::process::Command;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;

        let request =
            HostProcessRequest::new("/usr/bin/true".into(), vec![], "/tmp".into()).unwrap();
        let cancelled = Arc::new(AtomicBool::new(true));
        let spawn_calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&spawn_calls);
        let gate = Box::new(move |_command: Command, _spawn: SpawnAction| {
            count.fetch_add(1, Ordering::SeqCst);
            Err(SpawnGateError::Denied)
        });

        let result = run_with_limits(
            &request,
            cancelled,
            gate,
            Duration::from_secs(1),
            HOST_EXEC_OUTPUT_LIMIT,
        );

        assert_eq!(result.outcome, ProcessOutcome::Cancelled);
        assert_eq!(spawn_calls.load(Ordering::SeqCst), 0);
        assert!(result.cleanup_confirmed);
        assert!(!result.recovery_hold);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn runner_executes_outside_workspace_in_the_requested_host_directory() {
        use super::{run_with_limits, HOST_EXEC_OUTPUT_LIMIT};
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;

        let directory = tempfile::tempdir().expect("host fixture directory");
        let request = HostProcessRequest::new(
            "/bin/pwd".into(),
            Vec::new(),
            directory.path().to_string_lossy().into_owned(),
        )
        .expect("direct host request");
        let result = run_with_limits(
            &request,
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
            Duration::from_secs(2),
            HOST_EXEC_OUTPUT_LIMIT,
        );

        assert_eq!(result.outcome, ProcessOutcome::Exited(0));
        assert_eq!(
            result.profile,
            crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1
        );
        assert_eq!(result.stdout.trim(), directory.path().to_string_lossy());
        assert!(result.cleanup_confirmed);
        assert!(result.sandbox_evidence.is_none());
        assert!(!result.recovery_hold);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_output_observer_receives_bounded_separate_streams() {
        use super::{run_with_limits_and_observer, HOST_EXEC_OUTPUT_LIMIT};
        use rejentt_sandbox::ProcessOutputStream;
        use std::ops::ControlFlow;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;
        let request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec!["-c".into(), "printf out; printf err >&2".into()],
            "/tmp".into(),
        )
        .unwrap();
        let mut observed = Vec::new();
        let mut observer = |run_id, sequence, stream, bytes: &[u8]| {
            observed.push((run_id, sequence, stream, bytes.to_vec()));
            ControlFlow::Continue(())
        };
        let result = run_with_limits_and_observer(
            &request,
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
            Duration::from_secs(2),
            HOST_EXEC_OUTPUT_LIMIT,
            &mut observer,
        );

        assert_eq!(result.outcome, ProcessOutcome::Exited(0));
        assert_eq!(result.stdout, "out");
        assert_eq!(result.stderr, "err");
        assert_eq!(
            observed.iter().map(|event| event.1).collect::<Vec<_>>(),
            [1, 2]
        );
        assert!(observed.iter().all(|event| event.0 == result.run_id));
        assert!(observed
            .iter()
            .all(|event| event.3.len() <= rejentt_sandbox::MAX_PROCESS_OUTPUT_CHUNK_BYTES));
        assert!(observed
            .iter()
            .any(|event| { event.2 == ProcessOutputStream::Stdout && event.3 == b"out" }));
        assert!(observed
            .iter()
            .any(|event| { event.2 == ProcessOutputStream::Stderr && event.3 == b"err" }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_output_observer_rejection_cancels_and_cleans_the_process_group() {
        use super::{run_with_limits_and_observer, HOST_EXEC_OUTPUT_LIMIT};
        use std::ops::ControlFlow;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;

        let request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec!["-c".into(), "printf first; sleep 30".into()],
            "/tmp".into(),
        )
        .unwrap();
        let mut observed = Vec::new();
        let mut observer = |_run_id, _sequence, _stream, bytes: &[u8]| {
            observed.push(bytes.to_vec());
            ControlFlow::Break(())
        };
        let result = run_with_limits_and_observer(
            &request,
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
            Duration::from_secs(2),
            HOST_EXEC_OUTPUT_LIMIT,
            &mut observer,
        );

        assert_eq!(result.outcome, ProcessOutcome::Cancelled);
        assert!(result.cleanup_confirmed);
        assert!(!result.recovery_hold);
        assert_eq!(observed, [b"first".to_vec()]);
        assert!(result
            .diagnostic
            .as_deref()
            .is_some_and(|message| message.contains("process output observer stopped")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_output_observer_respects_the_combined_output_cap() {
        use super::run_with_limits_and_observer;
        use rejentt_sandbox::ProcessOutputStream;
        use std::ops::ControlFlow;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;

        let request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec!["-c".into(), "printf abc; printf def >&2".into()],
            "/tmp".into(),
        )
        .unwrap();
        let mut observed = Vec::new();
        let mut observer = |_run_id, sequence, stream, bytes: &[u8]| {
            observed.push((sequence, stream, bytes.to_vec()));
            ControlFlow::Continue(())
        };
        let result = run_with_limits_and_observer(
            &request,
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
            Duration::from_secs(2),
            5,
            &mut observer,
        );

        assert_eq!(result.outcome, ProcessOutcome::Exited(0));
        assert!(result.truncated);
        assert_eq!(result.output_bytes, 5);
        assert_eq!(
            observed.iter().map(|event| event.1).collect::<Vec<_>>(),
            [ProcessOutputStream::Stdout, ProcessOutputStream::Stderr]
        );
        assert_eq!(observed[0].2, b"abc");
        assert_eq!(observed[1].2, b"def");
        assert_eq!(
            observed.iter().map(|event| event.0).collect::<Vec<_>>(),
            [1, 2]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn output_truncation_keeps_draining_until_the_command_finishes() {
        use super::{run_with_limits_and_observer, HostProcessRequest};
        use crate::test_support::TempDir;
        use std::fs;
        use std::ops::ControlFlow;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;

        let temporary = TempDir::with_prefix("rejentt-output-truncation-");
        let marker = temporary.join("finished");
        let request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "head -c 2097152 /dev/zero; printf done > \"$1\"".into(),
                "sh".into(),
                marker.display().to_string(),
            ],
            temporary.path().display().to_string(),
        )
        .expect("valid output truncation request");

        let mut observed = Vec::new();
        let mut observer = |_, _, _, bytes: &[u8]| {
            observed.extend_from_slice(bytes);
            ControlFlow::Continue(())
        };
        let result = run_with_limits_and_observer(
            &request,
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
            Duration::from_secs(5),
            10,
            &mut observer,
        );

        assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
        assert!(result.truncated, "{result:?}");
        assert_eq!(result.output_bytes, 10, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert_eq!(fs::read(marker).unwrap(), b"done");
        assert_eq!(observed.len(), 2_097_152);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_output_observer_applies_synchronous_backpressure() {
        use super::{run_with_limits_and_observer, HOST_EXEC_OUTPUT_LIMIT};
        use std::ops::ControlFlow;
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc;
        use std::sync::Arc;
        use std::thread;
        use std::time::Duration;

        let directory = tempfile::tempdir().expect("host fixture directory");
        let release_child = directory.path().join("release-child");
        let child_finished = directory.path().join("child-finished");
        let request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "printf first; while [ ! -e \"$1\" ]; do sleep 0.001; done; printf later; : > \"$2\""
                    .into(),
                "observer-test".into(),
                release_child.to_string_lossy().into_owned(),
                child_finished.to_string_lossy().into_owned(),
            ],
            directory.path().to_string_lossy().into_owned(),
        )
        .unwrap();
        let (observed_tx, observed_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let (completed_tx, completed_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut first = true;
            let mut observer = |_run_id, _sequence, _stream, bytes: &[u8]| {
                if first {
                    first = false;
                    observed_tx.send(bytes.to_vec()).unwrap();
                    resume_rx.recv().unwrap();
                }
                ControlFlow::Continue(())
            };
            let result = run_with_limits_and_observer(
                &request,
                Arc::new(AtomicBool::new(false)),
                unrestricted_test_gate(),
                Duration::from_secs(2),
                HOST_EXEC_OUTPUT_LIMIT,
                &mut observer,
            );
            completed_tx.send(result).unwrap();
        });

        let observed = observed_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        std::fs::write(&release_child, b"continue").unwrap();
        let child_completed_write = {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while std::time::Instant::now() < deadline && !child_finished.exists() {
                thread::sleep(Duration::from_millis(1));
            }
            child_finished.exists()
        };
        let observer_kept_run_blocked = completed_rx
            .recv_timeout(Duration::from_millis(25))
            .is_err();
        resume_tx.send(()).unwrap();
        let result = completed_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
        assert_eq!(observed, b"first");
        assert!(child_completed_write);
        assert!(observer_kept_run_blocked);
        assert_eq!(result.outcome, ProcessOutcome::Exited(0));
        assert_eq!(result.stdout, "firstlater");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_wall_limit_kills_the_process_while_the_observer_is_blocked() {
        use super::{run_with_limits_and_observer, HOST_EXEC_OUTPUT_LIMIT};
        use std::ops::ControlFlow;
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc;
        use std::sync::Arc;
        use std::thread;
        use std::time::Duration;

        let directory = tempfile::tempdir().expect("host fixture directory");
        let marker = directory.path().join("continued-after-wall-limit");
        let command = format!("printf first; sleep 0.25; touch '{}'", marker.display());
        let request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec!["-c".into(), command],
            directory.path().to_string_lossy().into_owned(),
        )
        .unwrap();
        let (observed_tx, observed_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let (completed_tx, completed_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut observer = |_run_id, _sequence, _stream, _bytes: &[u8]| {
                observed_tx.send(()).unwrap();
                resume_rx.recv().unwrap();
                ControlFlow::Continue(())
            };
            let result = run_with_limits_and_observer(
                &request,
                Arc::new(AtomicBool::new(false)),
                unrestricted_test_gate(),
                Duration::from_millis(100),
                HOST_EXEC_OUTPUT_LIMIT,
                &mut observer,
            );
            completed_tx.send(result).unwrap();
        });

        observed_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("observer receives the first output chunk");
        thread::sleep(Duration::from_millis(400));
        assert!(
            !marker.exists(),
            "the child continued past its wall limit while the observer was blocked"
        );
        resume_tx.send(()).unwrap();
        let result = completed_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("process result after observer resumes");
        worker.join().unwrap();

        assert_eq!(result.outcome, ProcessOutcome::TimedOut);
        assert!(result.cleanup_confirmed);
        assert!(!result.recovery_hold);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_cancellation_kills_the_process_while_the_observer_is_blocked() {
        use super::{run_with_limits_and_observer, HOST_EXEC_OUTPUT_LIMIT};
        use std::ops::ControlFlow;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;
        use std::sync::Arc;
        use std::thread;
        use std::time::Duration;

        let directory = tempfile::tempdir().expect("host fixture directory");
        let marker = directory.path().join("continued-after-cancel");
        let command = format!("printf first; sleep 0.25; touch '{}'", marker.display());
        let request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec!["-c".into(), command],
            directory.path().to_string_lossy().into_owned(),
        )
        .unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let (observed_tx, observed_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let (completed_tx, completed_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut observer = |_run_id, _sequence, _stream, _bytes: &[u8]| {
                observed_tx.send(()).unwrap();
                resume_rx.recv().unwrap();
                ControlFlow::Continue(())
            };
            let result = run_with_limits_and_observer(
                &request,
                worker_cancelled,
                unrestricted_test_gate(),
                Duration::from_secs(2),
                HOST_EXEC_OUTPUT_LIMIT,
                &mut observer,
            );
            completed_tx.send(result).unwrap();
        });

        observed_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("observer receives the first output chunk");
        cancelled.store(true, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(400));
        assert!(
            !marker.exists(),
            "the child continued after cancellation while the observer was blocked"
        );
        resume_tx.send(()).unwrap();
        let result = completed_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("process result after observer resumes");
        worker.join().unwrap();

        assert_eq!(result.outcome, ProcessOutcome::Cancelled);
        assert!(result.cleanup_confirmed);
        assert!(!result.recovery_hold);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_observer_panic_stops_and_cleans_the_process_group() {
        use super::{run_with_limits_and_observer, HOST_EXEC_OUTPUT_LIMIT};
        use std::ops::ControlFlow;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;

        let request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "head -c 20000 /dev/zero | tr '\\000' x; sleep 30".into(),
            ],
            "/tmp".into(),
        )
        .unwrap();
        let mut delivered = 0;
        let mut observer = |_run_id, _sequence, _stream, _bytes: &[u8]| -> ControlFlow<()> {
            delivered += 1;
            panic!("observer panic fixture")
        };
        let result = run_with_limits_and_observer(
            &request,
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
            Duration::from_secs(2),
            HOST_EXEC_OUTPUT_LIMIT,
            &mut observer,
        );

        assert_eq!(result.outcome, ProcessOutcome::OutcomeUnknown);
        assert!(result.cleanup_confirmed);
        assert!(!result.recovery_hold);
        assert!(result
            .diagnostic
            .as_deref()
            .is_some_and(|message| message.contains("process output observer panicked")));
        assert_eq!(delivered, 1, "panic must stop later observer callbacks");
        assert!(result.stdout.len() <= rejentt_sandbox::MAX_PROCESS_OUTPUT_CHUNK_BYTES);
        assert!(result.stdout.bytes().all(|byte| byte == b'x'));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn runner_can_reach_the_unrestricted_host_network() {
        use super::{run_with_limits, HOST_EXEC_OUTPUT_LIMIT};
        use std::io::Read;
        use std::net::TcpListener;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::thread;
        use std::time::Duration;

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("loopback fixture listener");
        let address = listener.local_addr().expect("listener address");
        let accept = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("host process connected");
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set read timeout");
            let mut received = [0_u8; 14];
            stream.read_exact(&mut received).expect("read host payload");
            received
        });
        let request = HostProcessRequest::new(
            "/bin/bash".into(),
            vec![
                "-c".into(),
                format!(
                    "printf 'HOST_EGRESS_OK' >/dev/tcp/127.0.0.1/{}",
                    address.port()
                ),
            ],
            "/tmp".into(),
        )
        .expect("direct host request");
        let result = run_with_limits(
            &request,
            Arc::new(AtomicBool::new(false)),
            unrestricted_test_gate(),
            Duration::from_secs(3),
            HOST_EXEC_OUTPUT_LIMIT,
        );
        let received = accept.join().expect("listener thread");

        assert_eq!(result.outcome, ProcessOutcome::Exited(0));
        assert_eq!(&received, b"HOST_EGRESS_OK");
        assert!(result.cleanup_confirmed);
        assert!(result.sandbox_evidence.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn signal_cancellation_kills_the_host_process_group_and_reports_cleanup() {
        use super::{run_with_limits, HOST_EXEC_OUTPUT_LIMIT};
        use std::fs;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::thread;
        use std::time::{Duration, Instant};

        let directory = tempfile::tempdir().expect("host fixture directory");
        let leader_file = directory.path().join("leader.pid");
        let descendant_file = directory.path().join("descendant.pid");
        let script = format!(
            "echo $$ > '{}'; sleep 30 & echo $! > '{}'; wait",
            leader_file.display(),
            descendant_file.display()
        );
        let request = HostProcessRequest::new(
            "/bin/sh".into(),
            vec!["-c".into(), script],
            directory.path().to_string_lossy().into_owned(),
        )
        .expect("direct host request");
        let cancelled = Arc::new(AtomicBool::new(false));
        let signal_registration =
            signal_hook::flag::register(signal_hook::consts::SIGUSR1, Arc::clone(&cancelled))
                .expect("register test signal");
        let trigger_path = descendant_file.clone();
        let trigger = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline && !trigger_path.exists() {
                thread::sleep(Duration::from_millis(10));
            }
            // SAFETY: SIGUSR1 is registered above and targets this process's test cancellation flag.
            unsafe {
                libc::kill(libc::getpid(), libc::SIGUSR1);
            }
        });

        let result = run_with_limits(
            &request,
            Arc::clone(&cancelled),
            unrestricted_test_gate(),
            Duration::from_secs(5),
            HOST_EXEC_OUTPUT_LIMIT,
        );
        trigger.join().expect("signal trigger thread");
        signal_hook::low_level::unregister(signal_registration);

        assert_eq!(result.outcome, ProcessOutcome::Cancelled);
        assert!(
            result.cleanup_confirmed || result.recovery_hold,
            "failed group cleanup must be reported as a recovery hold"
        );
        assert!(
            leader_file.exists(),
            "the host process started before cancellation"
        );
        assert!(
            descendant_file.exists(),
            "the descendant started before cancellation"
        );
        let leader_pid = fs::read_to_string(leader_file)
            .expect("leader pid")
            .trim()
            .parse::<libc::pid_t>()
            .expect("valid leader pid");
        let descendant_pid = fs::read_to_string(descendant_file)
            .expect("descendant pid")
            .trim()
            .parse::<libc::pid_t>()
            .expect("valid descendant pid");
        assert!(
            !process_is_running(leader_pid) || result.recovery_hold,
            "leader must be gone or cleanup must remain explicitly uncertain"
        );
        assert!(
            !process_is_running(descendant_pid) || result.recovery_hold,
            "descendant must be gone or cleanup must remain explicitly uncertain"
        );
    }

    #[cfg(target_os = "linux")]
    fn process_is_running(pid: libc::pid_t) -> bool {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        stat.rsplit_once(") ")
            .and_then(|(_, status)| status.chars().next())
            .is_some_and(|status| status != 'Z' && status != 'X')
    }
}
