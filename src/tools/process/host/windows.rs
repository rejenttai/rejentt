//! Windows implementation of the selected danger-full-access command supervisor.
//!
//! Process-tree containment and cleanup adapt `codex-rs/utils/pty/src/win/job.rs` at pinned
//! Codex commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0). Rejentt starts the
//! payload suspended, assigns it to a non-breakaway Job Object before resuming it, and fails
//! closed if that lifecycle cannot be established. This is process cleanup for an explicitly
//! explicitly selected Full Access launch; it does not claim filesystem, network, or syscall confinement.

use super::{host_result, HostProcessRequest, HostResultDetails};
use crate::contracts::process_execution::{ProcessOutcome, ProcessResult};
use rejentt_sandbox::{
    ProcessOutputDelivery, ProcessOutputObserver, ProcessOutputStream, SpawnAction,
    SpawnAuthorizationGate, SpawnGateError,
};
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::os::windows::process::CommandExt;
use std::process::{Child, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_BROKEN_PIPE, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::Storage::FileSystem::ReadFile;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::PeekNamedPipe;
use windows_sys::Win32::System::Threading::{
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
};

const POLL_INTERVAL: Duration = Duration::from_millis(10);
const CLEANUP_WAIT: Duration = Duration::from_millis(500);
const WATCHDOG_EXIT_CODE: u32 = 1;
const WATCHDOG_CANCELLED: u8 = 1;
const WATCHDOG_TIMED_OUT: u8 = 2;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtResumeProcess(process_handle: HANDLE) -> i32;
}

struct JobObject {
    handle: OwnedHandle,
}

impl JobObject {
    fn create() -> io::Result<Self> {
        // SAFETY: null attributes and name create an unnamed Job Object owned by this process.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateJobObjectW returned a new, exclusively owned handle.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle.cast()) };
        let job = Self { handle };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `limits` is the documented structure for this information class and remains
        // live for the duration of the call; the Job Object handle is owned by `job`.
        let set = unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if set == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    fn raw(&self) -> HANDLE {
        self.handle.as_raw_handle().cast()
    }

    fn assign_and_resume(&self, child: &Child) -> io::Result<()> {
        let process = child.as_raw_handle().cast();
        // The child is suspended, so it cannot create a descendant before assignment.
        // SAFETY: both handles remain owned and live across the API call.
        let assigned = unsafe { AssignProcessToJobObject(self.raw(), process) };
        if assigned == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `process` is the live process handle returned by std::process::Command::spawn;
        // the process was created suspended and is assigned to this Job Object above.
        let status = unsafe { NtResumeProcess(process) };
        if status < 0 {
            // SAFETY: the same owned process handle is valid for termination.
            unsafe {
                windows_sys::Win32::System::Threading::TerminateProcess(
                    process,
                    WATCHDOG_EXIT_CODE,
                );
            }
            return Err(io::Error::other(format!(
                "failed to resume suspended host process: NTSTATUS {status:#x}"
            )));
        }
        Ok(())
    }

    fn terminate_and_wait(&self) -> bool {
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: the output buffer matches JobObjectBasicAccountingInformation and is writable.
        let queried = unsafe {
            QueryInformationJobObject(
                self.raw(),
                JobObjectBasicAccountingInformation,
                (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                std::ptr::null_mut(),
            )
        };
        if queried == 0 {
            return false;
        }
        if accounting.ActiveProcesses == 0 {
            return true;
        }
        // Kill any descendants that outlived the command process. The Job Object is configured
        // to kill all remaining members again when its last handle closes.
        if self.terminate_all().is_err() {
            return false;
        }
        // SAFETY: waiting on a live Job Object handle is supported; the timeout is bounded.
        if unsafe { WaitForSingleObject(self.raw(), CLEANUP_WAIT.as_millis() as u32) }
            != WAIT_OBJECT_0
        {
            return false;
        }
        accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: same correctly sized writable output contract as above.
        unsafe {
            QueryInformationJobObject(
                self.raw(),
                JobObjectBasicAccountingInformation,
                (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                std::ptr::null_mut(),
            ) != 0
                && accounting.ActiveProcesses == 0
        }
    }

    fn terminate_all(&self) -> io::Result<()> {
        // SAFETY: `self.raw()` is an owned Job Object handle.
        if unsafe { TerminateJobObject(self.raw(), WATCHDOG_EXIT_CODE) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

fn terminate_child_and_wait(child: &mut Child) -> bool {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return true;
    }
    let _ = child.kill();
    let deadline = Instant::now() + CLEANUP_WAIT;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => std::thread::sleep(POLL_INTERVAL),
            Err(_) => return false,
        }
    }
    matches!(child.try_wait(), Ok(Some(_)))
}

/// Keeps wall-time and cancellation enforcement active while output delivery applies
/// synchronous backpressure in the caller's observer.
struct JobObjectWatchdog {
    stop: Arc<AtomicBool>,
    outcome: Arc<AtomicU8>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl JobObjectWatchdog {
    fn start(
        job: Arc<JobObject>,
        cancelled: Arc<AtomicBool>,
        started: Instant,
        wall_limit: Option<Duration>,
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
                let code = if cancelled.load(Ordering::SeqCst) {
                    WATCHDOG_CANCELLED
                } else if wall_limit.is_some_and(|limit| started.elapsed() >= limit) {
                    WATCHDOG_TIMED_OUT
                } else {
                    0
                };
                if code != 0 {
                    worker_outcome.store(code, Ordering::SeqCst);
                    let _ = job.terminate_all();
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

impl Drop for JobObjectWatchdog {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[derive(Default)]
struct CapturedOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    retained: usize,
    limit_exceeded: bool,
    observer_stopped: bool,
    observer_panicked: bool,
}

enum PipeDrainOutcome {
    Eof,
    Pending,
    ObserverStopped,
}

fn drain_pipe(
    pipe: RawHandle,
    stdout: bool,
    output: &mut CapturedOutput,
    output_limit: usize,
    stream: ProcessOutputStream,
    delivery: &mut ProcessOutputDelivery<'_>,
) -> io::Result<PipeDrainOutcome> {
    let mut buffer = [0_u8; rejentt_sandbox::MAX_PROCESS_OUTPUT_CHUNK_BYTES];
    let mut reads = 0;
    loop {
        if reads >= 8 {
            return Ok(PipeDrainOutcome::Pending);
        }
        let mut available = 0_u32;
        // SAFETY: `pipe` is a live read handle owned by ChildStdout/ChildStderr. No buffer is
        // requested; the API only reports bytes currently available without blocking.
        let peeked = unsafe {
            PeekNamedPipe(
                pipe.cast(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut available,
                std::ptr::null_mut(),
            )
        };
        if peeked == 0 {
            // SAFETY: GetLastError reports the immediately preceding failed PeekNamedPipe call.
            if unsafe { GetLastError() } == ERROR_BROKEN_PIPE {
                return Ok(PipeDrainOutcome::Eof);
            }
            return Err(io::Error::last_os_error());
        }
        if available == 0 {
            return Ok(PipeDrainOutcome::Pending);
        }
        let count = (available as usize).min(buffer.len());
        let mut read = 0_u32;
        // SAFETY: `pipe` is live, the buffer has `count` writable bytes, and PeekNamedPipe
        // confirmed at least that many bytes are available on this anonymous pipe.
        let read_ok = unsafe {
            ReadFile(
                pipe.cast(),
                buffer.as_mut_ptr(),
                count as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if read_ok == 0 {
            // SAFETY: GetLastError reports the immediately preceding failed ReadFile call.
            if unsafe { GetLastError() } == ERROR_BROKEN_PIPE {
                return Ok(PipeDrainOutcome::Eof);
            }
            return Err(io::Error::last_os_error());
        }
        reads += 1;
        if read == 0 {
            return Ok(PipeDrainOutcome::Pending);
        }
        let retained = (read as usize).min(output_limit.saturating_sub(output.retained));
        if stdout {
            output.stdout.extend_from_slice(&buffer[..retained]);
        } else {
            output.stderr.extend_from_slice(&buffer[..retained]);
        }
        output.retained += retained;
        output.limit_exceeded |= retained < read as usize;
        if retained > 0 && delivery.deliver(stream, &buffer[..retained])?.is_break() {
            output.observer_stopped = true;
            output.observer_panicked = delivery.observer_panicked();
            return Ok(PipeDrainOutcome::ObserverStopped);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_with_limits_and_observer(
    request: &HostProcessRequest,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    wall_limit: Option<Duration>,
    output_limit: usize,
    observer: &mut dyn ProcessOutputObserver,
) -> ProcessResult {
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
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);

    let job = match JobObject::create() {
        Ok(job) => job,
        Err(error) => {
            return host_result(
                HostResultDetails::empty(
                    ProcessOutcome::SpawnFailed,
                    output_limit,
                    started.elapsed().as_millis() as u64,
                )
                .with_diagnostic(format!(
                    "could not create process cleanup Job Object: {error}"
                )),
            )
        }
    };
    let spawn: SpawnAction = Box::new(|mut command| command.spawn());
    let mut child = match spawn_gate(command, spawn) {
        Ok(child) => child,
        Err(SpawnGateError::Denied) => {
            let outcome = if cancelled.load(Ordering::SeqCst) {
                ProcessOutcome::Cancelled
            } else {
                ProcessOutcome::Denied
            };
            return host_result(HostResultDetails::empty(outcome, output_limit, 0));
        }
        Err(SpawnGateError::Spawn(error)) => {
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
    if let Err(error) = job.assign_and_resume(&child) {
        let child_cleaned = terminate_child_and_wait(&mut child);
        let cleanup_confirmed = child_cleaned && job.terminate_and_wait();
        let mut result = host_result(
            HostResultDetails::empty(
                ProcessOutcome::SpawnFailed,
                output_limit,
                started.elapsed().as_millis() as u64,
            )
            .with_diagnostic(format!(
                "host process was not resumed because Job Object assignment failed: {error}"
            )),
        );
        result.cleanup_confirmed = cleanup_confirmed;
        result.recovery_hold = !cleanup_confirmed;
        result.run_id = run_id;
        return result;
    }
    let Some(mut stdout) = child.stdout.take() else {
        let job_cleaned = job.terminate_and_wait();
        let mut result = host_result(
            HostResultDetails::empty(
                ProcessOutcome::OutcomeUnknown,
                output_limit,
                started.elapsed().as_millis() as u64,
            )
            .with_diagnostic("host process stdout pipe was unavailable"),
        );
        result.cleanup_confirmed = false;
        result.recovery_hold = true;
        if !job_cleaned {
            result.diagnostic = Some(
                "host process stdout pipe was unavailable; Job Object cleanup was also not confirmed".into(),
            );
        }
        return result;
    };
    let Some(mut stderr) = child.stderr.take() else {
        let job_cleaned = job.terminate_and_wait();
        let mut result = host_result(
            HostResultDetails::empty(
                ProcessOutcome::OutcomeUnknown,
                output_limit,
                started.elapsed().as_millis() as u64,
            )
            .with_diagnostic("host process stderr pipe was unavailable"),
        );
        result.cleanup_confirmed = false;
        result.recovery_hold = true;
        if !job_cleaned {
            result.diagnostic = Some(
                "host process stderr pipe was unavailable; Job Object cleanup was also not confirmed".into(),
            );
        }
        return result;
    };

    let job = Arc::new(job);
    let mut watchdog = match JobObjectWatchdog::start(
        Arc::clone(&job),
        Arc::clone(&cancelled),
        started,
        wall_limit,
    ) {
        Ok(watchdog) => watchdog,
        Err(error) => {
            let cleanup_confirmed = job.terminate_and_wait();
            let mut result = host_result(
                HostResultDetails::empty(
                    ProcessOutcome::OutcomeUnknown,
                    output_limit,
                    started.elapsed().as_millis() as u64,
                )
                .with_diagnostic(format!(
                    "host process watchdog could not be started: {error}"
                )),
            );
            result.cleanup_confirmed = false;
            result.recovery_hold = true;
            if !cleanup_confirmed {
                result.diagnostic = Some(format!(
                    "host process watchdog could not be started: {error}; Job Object cleanup was also not confirmed"
                ));
            }
            result.run_id = run_id;
            return result;
        }
    };

    let mut output = CapturedOutput::default();
    let mut terminal_outcome = None;
    let mut terminal_diagnostic = None;
    let mut status: Option<ExitStatus> = None;
    let mut delivery = ProcessOutputDelivery::new(run_id, Some(observer));
    loop {
        if cancelled.load(Ordering::SeqCst) {
            terminal_outcome = Some(ProcessOutcome::Cancelled);
            break;
        }
        if wall_limit.is_some_and(|limit| started.elapsed() >= limit) {
            terminal_outcome = Some(ProcessOutcome::TimedOut);
            break;
        }
        for (pipe, is_stdout, stream) in [
            (stdout.as_raw_handle(), true, ProcessOutputStream::Stdout),
            (stderr.as_raw_handle(), false, ProcessOutputStream::Stderr),
        ] {
            match drain_pipe(
                pipe,
                is_stdout,
                &mut output,
                output_limit,
                stream,
                &mut delivery,
            ) {
                Ok(PipeDrainOutcome::Eof | PipeDrainOutcome::Pending) => {}
                Ok(PipeDrainOutcome::ObserverStopped) => {
                    terminal_outcome = Some(if output.observer_panicked {
                        ProcessOutcome::OutcomeUnknown
                    } else {
                        ProcessOutcome::Cancelled
                    });
                    break;
                }
                Err(error) => {
                    output.observer_panicked = delivery.observer_panicked();
                    terminal_outcome = Some(ProcessOutcome::OutcomeUnknown);
                    terminal_diagnostic = Some(error.to_string());
                    break;
                }
            }
            if terminal_outcome.is_some() {
                break;
            }
        }
        if terminal_outcome.is_some() {
            break;
        }
        if let Some(outcome) = watchdog.outcome() {
            terminal_outcome = Some(outcome);
            break;
        }
        if cancelled.load(Ordering::SeqCst) {
            terminal_outcome = Some(ProcessOutcome::Cancelled);
            break;
        }
        if wall_limit.is_some_and(|limit| started.elapsed() >= limit) {
            terminal_outcome = Some(ProcessOutcome::TimedOut);
            break;
        }
        match child.try_wait() {
            Ok(Some(exit)) => {
                status = Some(exit);
                break;
            }
            Ok(None) => std::thread::sleep(POLL_INTERVAL),
            Err(error) => {
                terminal_outcome = Some(ProcessOutcome::OutcomeUnknown);
                terminal_diagnostic = Some(error.to_string());
                break;
            }
        }
    }

    if terminal_outcome.is_none() {
        terminal_outcome = watchdog.stop();
    } else {
        let _ = watchdog.stop();
    }
    let cleanup_confirmed = job.terminate_and_wait();
    if status.is_none() {
        status = child.try_wait().ok().flatten();
    }
    if status.is_none() && cleanup_confirmed {
        status = child.wait().ok();
    }
    let cleanup_deadline = Instant::now() + CLEANUP_WAIT;
    let mut stdout_eof = false;
    let mut stderr_eof = false;
    while !(stdout_eof && stderr_eof) && Instant::now() < cleanup_deadline {
        for (pipe, is_stdout, stream, eof) in [
            (
                stdout.as_raw_handle(),
                true,
                ProcessOutputStream::Stdout,
                &mut stdout_eof,
            ),
            (
                stderr.as_raw_handle(),
                false,
                ProcessOutputStream::Stderr,
                &mut stderr_eof,
            ),
        ] {
            if *eof {
                continue;
            }
            match drain_pipe(
                pipe,
                is_stdout,
                &mut output,
                output_limit,
                stream,
                &mut delivery,
            ) {
                Ok(PipeDrainOutcome::Eof) => *eof = true,
                Ok(PipeDrainOutcome::Pending | PipeDrainOutcome::ObserverStopped) => {}
                Err(error) => {
                    output.observer_panicked = delivery.observer_panicked();
                    terminal_outcome = Some(ProcessOutcome::OutcomeUnknown);
                    terminal_diagnostic = Some(error.to_string());
                    break;
                }
            }
        }
        if !(stdout_eof && stderr_eof) {
            std::thread::sleep(POLL_INTERVAL);
        }
    }
    let cleanup_confirmed = cleanup_confirmed && stdout_eof && stderr_eof;
    if output.observer_stopped && terminal_outcome.is_none() {
        terminal_outcome = Some(if output.observer_panicked {
            ProcessOutcome::OutcomeUnknown
        } else {
            ProcessOutcome::Cancelled
        });
    }
    let outcome = terminal_outcome.unwrap_or_else(|| match status {
        Some(status) => ProcessOutcome::Exited(status.code().unwrap_or(1)),
        None => ProcessOutcome::OutcomeUnknown,
    });
    let mut diagnostic = terminal_diagnostic;
    if !cleanup_confirmed {
        const CLEANUP_DIAGNOSTIC: &str = "Windows Job Object process-tree termination or captured-pipe EOF could not be confirmed";
        if let Some(diagnostic) = &mut diagnostic {
            diagnostic.push_str("; ");
            diagnostic.push_str(CLEANUP_DIAGNOSTIC);
        } else {
            diagnostic = Some(CLEANUP_DIAGNOSTIC.into());
        }
    }
    if output.observer_panicked {
        if let Some(diagnostic) = &mut diagnostic {
            diagnostic.push_str("; process output observer panicked");
        } else {
            diagnostic = Some("process output observer panicked".into());
        }
    }
    let mut result = host_result(HostResultDetails {
        outcome,
        diagnostic,
        stdout: super::stdout_bytes_to_string(output.stdout),
        stderr: super::stdout_bytes_to_string(output.stderr),
        cleanup_confirmed,
        recovery_hold: !cleanup_confirmed,
        output_limit,
        output_bytes: output.retained,
        truncated: output.limit_exceeded,
        elapsed_ms: started.elapsed().as_millis() as u64,
    });
    result.run_id = run_id;
    result
}

#[cfg(test)]
mod tests {
    use super::super::{run, run_with_limits, HostProcessRequest};
    use crate::ProcessOutcome;
    use rejentt_sandbox::{SpawnAction, SpawnGateError};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    fn allow_spawn() -> rejentt_sandbox::SpawnAuthorizationGate {
        Box::new(|command, spawn| spawn(command).map_err(SpawnGateError::Spawn))
    }

    fn cmd_request(args: Vec<String>) -> HostProcessRequest {
        let executable = std::env::var("ComSpec").unwrap_or_else(|_| "cmd.exe".into());
        HostProcessRequest::new(executable, args, std::env::temp_dir().display().to_string())
            .expect("bounded Windows command")
    }

    #[test]
    fn windows_full_access_exec_runs_and_confirms_job_cleanup() {
        let request = cmd_request(vec!["/d".into(), "/c".into(), "echo rejentt-win32".into()]);
        let result = run(&request, Arc::new(AtomicBool::new(false)), allow_spawn());

        assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
        assert!(result.stdout.contains("rejentt-win32"), "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(result.succeeded(), "{result:?}");
    }

    #[test]
    fn windows_host_execution_gate_denial_does_not_resume_a_child() {
        let request = cmd_request(vec!["/d".into(), "/c".into(), "echo must-not-run".into()]);
        let gate: rejentt_sandbox::SpawnAuthorizationGate =
            Box::new(|_command: Command, _spawn: SpawnAction| Err(SpawnGateError::Denied));
        let result = run(&request, Arc::new(AtomicBool::new(false)), gate);

        assert_eq!(result.outcome, ProcessOutcome::Denied);
        assert!(result.stdout.is_empty());
        assert!(result.cleanup_confirmed);
    }

    #[test]
    fn windows_wall_limit_terminates_the_assigned_job_and_confirms_cleanup() {
        let request = cmd_request(vec![
            "/d".into(),
            "/c".into(),
            "ping -n 60 127.0.0.1 >NUL".into(),
        ]);
        let result = run_with_limits(
            &request,
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            Duration::from_millis(100),
            1024,
        );

        assert_eq!(result.outcome, ProcessOutcome::TimedOut, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(!result.recovery_hold, "{result:?}");
    }

    #[test]
    fn windows_exec_command_timeout_ms_terminates_the_assigned_job() {
        let request = cmd_request(vec![
            "/d".into(),
            "/c".into(),
            "ping -n 60 127.0.0.1 >NUL".into(),
        ])
        .with_timeout_ms(Some(100));
        let started = std::time::Instant::now();
        let result = run(&request, Arc::new(AtomicBool::new(false)), allow_spawn());

        assert_eq!(result.outcome, ProcessOutcome::TimedOut, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(!result.recovery_hold, "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn windows_task_cancellation_terminates_the_assigned_job_and_confirms_cleanup() {
        let request = cmd_request(vec![
            "/d".into(),
            "/c".into(),
            "ping -n 60 127.0.0.1 >NUL".into(),
        ]);
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_process = Arc::clone(&cancelled);
        let interrupter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            cancel_process.store(true, Ordering::SeqCst);
        });
        let result = run(&request, cancelled, allow_spawn());
        interrupter.join().expect("cancellation trigger thread");

        assert_eq!(result.outcome, ProcessOutcome::Cancelled, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(!result.recovery_hold, "{result:?}");
    }

    #[test]
    fn windows_watchdog_cancels_the_job_while_output_observer_is_blocked() {
        use super::super::run_with_limits_and_observer;
        use std::ops::ControlFlow;
        use std::sync::mpsc;

        let directory = tempfile::tempdir().expect("Windows process fixture directory");
        let marker = directory.path().join("continued-after-cancel.txt");
        let request = cmd_request(vec![
            "/d".into(),
            "/c".into(),
            format!(
                "echo first & ping -n 10 127.0.0.1 >NUL & echo continued > \"{}\"",
                marker.display()
            ),
        ]);
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let (observed_tx, observed_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let (completed_tx, completed_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut observer = |_run_id, _sequence, _stream, _bytes: &[u8]| {
                observed_tx.send(()).expect("test receiver remains open");
                resume_rx.recv().expect("test releases output observer");
                ControlFlow::Continue(())
            };
            let result = run_with_limits_and_observer(
                &request,
                worker_cancelled,
                allow_spawn(),
                Some(Duration::from_secs(5)),
                1024,
                &mut observer,
            );
            completed_tx
                .send(result)
                .expect("test receiver remains open");
        });

        observed_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("observer receives the first output chunk");
        cancelled.store(true, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(350));
        assert!(
            !marker.exists(),
            "the child continued after cancellation while the observer was blocked"
        );
        resume_tx
            .send(())
            .expect("output observer is still blocked");
        let result = completed_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("process result after observer resumes");
        worker.join().expect("process supervisor thread");

        assert_eq!(result.outcome, ProcessOutcome::Cancelled, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(!result.recovery_hold, "{result:?}");
    }

    #[test]
    fn windows_watchdog_enforces_wall_limit_while_output_observer_is_blocked() {
        use super::super::run_with_limits_and_observer;
        use std::ops::ControlFlow;
        use std::sync::mpsc;

        let directory = tempfile::tempdir().expect("Windows process fixture directory");
        let marker = directory.path().join("continued-after-timeout.txt");
        let request = cmd_request(vec![
            "/d".into(),
            "/c".into(),
            format!(
                "echo first & ping -n 10 127.0.0.1 >NUL & echo continued > \"{}\"",
                marker.display()
            ),
        ]);
        let (observed_tx, observed_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let (completed_tx, completed_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut observer = |_run_id, _sequence, _stream, _bytes: &[u8]| {
                observed_tx.send(()).expect("test receiver remains open");
                resume_rx.recv().expect("test releases output observer");
                ControlFlow::Continue(())
            };
            let result = run_with_limits_and_observer(
                &request,
                Arc::new(AtomicBool::new(false)),
                allow_spawn(),
                Some(Duration::from_millis(200)),
                1024,
                &mut observer,
            );
            completed_tx
                .send(result)
                .expect("test receiver remains open");
        });

        observed_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("observer receives the first output chunk");
        std::thread::sleep(Duration::from_millis(350));
        assert!(
            !marker.exists(),
            "the child continued past its wall limit while the observer was blocked"
        );
        resume_tx
            .send(())
            .expect("output observer is still blocked");
        let result = completed_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("process result after observer resumes");
        worker.join().expect("process supervisor thread");

        assert_eq!(result.outcome, ProcessOutcome::TimedOut, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(!result.recovery_hold, "{result:?}");
    }

    #[test]
    fn windows_output_limit_truncates_capture_without_stopping_the_process() {
        let request = cmd_request(vec![
            "/d".into(),
            "/c".into(),
            "for /L %i in (1,1,4096) do @echo output-limit".into(),
        ]);
        let result = run_with_limits(
            &request,
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            Duration::from_secs(10),
            1024,
        );

        assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
        assert!(result.truncated, "{result:?}");
        assert!(result.output_bytes <= 1024, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
    }
}
