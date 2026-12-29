// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
//! Windows command runner used by the **elevated** sandbox path.
//!
//! The CLI launches this binary under the sandbox user when Windows sandbox level is
//! Elevated. It connects to the IPC pipes, reads the framed `SpawnRequest`, derives a
//! restricted token from the sandbox user, and spawns the child process via ConPTY
//! (`tty=true`) or pipes (`tty=false`). It then streams output frames back to the parent,
//! accepts stdin/terminate frames, and emits a final exit frame. The legacy restricted‑token
//! path spawns the child directly and does not use this runner.

#![allow(unsafe_op_in_unsafe_fn)]

mod cwd_junction;
#[cfg(test)]
#[path = "win/input_loop_tests.rs"]
mod input_loop_tests;

use anyhow::Context;
use anyhow::Result;
use rejentt_pty::JobObject;
use rejentt_windows_sandbox::ConsoleMode;
use rejentt_windows_sandbox::ErrorPayload;
use rejentt_windows_sandbox::ErrorStage;
use rejentt_windows_sandbox::ExitPayload;
use rejentt_windows_sandbox::FramedMessage;
use rejentt_windows_sandbox::IPC_PROTOCOL_VERSION;
use rejentt_windows_sandbox::LaunchDesktop;
use rejentt_windows_sandbox::LocalSid;
use rejentt_windows_sandbox::Message;
use rejentt_windows_sandbox::OutputPayload;
use rejentt_windows_sandbox::OutputStream;
use rejentt_windows_sandbox::PipeSpawnHandles;
use rejentt_windows_sandbox::ResizePayload;
use rejentt_windows_sandbox::SpawnReady;
use rejentt_windows_sandbox::SpawnRequest;
use rejentt_windows_sandbox::StderrMode;
use rejentt_windows_sandbox::StdinMode;
use rejentt_windows_sandbox::WindowsSandboxTokenMode;
use rejentt_windows_sandbox::allow_null_device;
use rejentt_windows_sandbox::create_readonly_token_with_caps_and_user_from;
use rejentt_windows_sandbox::create_workspace_write_token_with_caps_and_user_from;
use rejentt_windows_sandbox::decode_bytes;
use rejentt_windows_sandbox::encode_bytes;
use rejentt_windows_sandbox::get_current_token_for_restriction;
use rejentt_windows_sandbox::hide_current_user_profile_dir;
use rejentt_windows_sandbox::log_note;
use rejentt_windows_sandbox::read_frame;
use rejentt_windows_sandbox::read_handle_loop;
use rejentt_windows_sandbox::spawn_process_with_pipes;
use rejentt_windows_sandbox::to_wide;
use rejentt_windows_sandbox::token_mode_for_permission_profile;
use rejentt_windows_sandbox::write_frame;
use std::ffi::OsStr;
use std::fs::File;
use std::os::windows::io::AsHandle;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::FromRawHandle;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::Storage::FileSystem::CreateFileW;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE;
use windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING;
use windows_sys::Win32::System::Console::COORD;
use windows_sys::Win32::System::Console::HPCON;
use windows_sys::Win32::System::Console::ResizePseudoConsole;
use windows_sys::Win32::System::Threading::GetExitCodeProcess;
use windows_sys::Win32::System::Threading::GetProcessId;
use windows_sys::Win32::System::Threading::INFINITE;
use windows_sys::Win32::System::Threading::MUTEX_ALL_ACCESS;
use windows_sys::Win32::System::Threading::OpenMutexW;
use windows_sys::Win32::System::Threading::PROCESS_INFORMATION;
use windows_sys::Win32::System::Threading::TerminateProcess;
use windows_sys::Win32::System::Threading::WaitForSingleObject;

const READ_ACL_MUTEX_NAME: &str = "Local\\RejenttSandboxReadAcl";
const TERMINATION_WAIT_MS: u32 = 5_000;
const WAIT_TIMEOUT: u32 = 0x0000_0102;

struct IpcSpawnedProcess {
    log_dir: PathBuf,
    pi: PROCESS_INFORMATION,
    job: Arc<JobObject>,
    stdout_handle: HANDLE,
    stderr_handle: HANDLE,
    stdin_handle: Option<HANDLE>,
    conpty_owner: Option<rejentt_windows_sandbox::ConptyInstance>,
    hpc_handle: Option<HPCON>,
    _pipe_handles: Option<PipeSpawnHandles>,
}

struct NonOwningProcessHandle(HANDLE);

// SAFETY: Process handles are opaque process-wide tokens that may be used from
// any thread. This wrapper does not own the handle or extend its lifetime.
unsafe impl Send for NonOwningProcessHandle {}

/// Small RAII wrapper for raw Win32 handles.
///
/// The elevated runner has a few early-return paths where we acquire a token, job, or pipe
/// handle and then may fail while preparing the child. Keeping those handles in a guard makes
/// the error paths read more directly and closes the gaps that were previously leaking them.
struct OwnedWinHandle(HANDLE);

impl OwnedWinHandle {
    fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    fn raw(&self) -> HANDLE {
        self.0
    }

    fn into_raw(mut self) -> HANDLE {
        // Transfer ownership to the caller. After this point the caller is responsible for
        // eventually closing the returned HANDLE.
        let handle = self.0;
        self.0 = std::ptr::null_mut();
        handle
    }
}

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Open a named pipe created by the parent process.
fn open_pipe(name: &str, access: u32) -> Result<HANDLE> {
    let path = to_wide(name);
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            0,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        return Err(anyhow::anyhow!("CreateFileW failed for pipe {name}: {err}"));
    }
    Ok(handle)
}

/// Send an error frame back to the parent process.
fn send_error(
    writer: &Arc<StdMutex<File>>,
    stage: ErrorStage,
    windows_error_code: Option<u32>,
    message: String,
) -> Result<()> {
    let msg = FramedMessage {
        version: IPC_PROTOCOL_VERSION,
        message: Message::Error {
            payload: ErrorPayload {
                message,
                stage,
                windows_error_code,
            },
        },
    };
    if let Ok(mut guard) = writer.lock() {
        write_frame(&mut *guard, &msg)?;
    }
    Ok(())
}

fn windows_error_code(err: &anyhow::Error) -> Option<u32> {
    err.chain().find_map(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error)
            .and_then(|code| u32::try_from(code).ok())
    })
}

/// Read and validate the initial spawn request frame.
fn read_spawn_request(reader: &mut File) -> Result<SpawnRequest> {
    let Some(msg) = read_frame(reader)? else {
        anyhow::bail!("runner: pipe closed before spawn_request");
    };
    if msg.version != IPC_PROTOCOL_VERSION {
        anyhow::bail!("runner: unsupported protocol version {}", msg.version);
    }
    match msg.message {
        Message::SpawnRequest { payload } => Ok(*payload),
        other => anyhow::bail!("runner: expected spawn_request, got {other:?}"),
    }
}

fn read_acl_mutex_exists() -> Result<bool> {
    let name = to_wide(OsStr::new(READ_ACL_MUTEX_NAME));
    let handle = unsafe { OpenMutexW(MUTEX_ALL_ACCESS, 0, name.as_ptr()) };
    if handle.is_null() {
        let err = unsafe { GetLastError() };
        if err == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        return Err(anyhow::anyhow!("OpenMutexW failed: {err}"));
    }
    unsafe {
        CloseHandle(handle);
    }
    Ok(true)
}

/// Pick an effective CWD, using a junction if the ACL helper is active.
fn effective_cwd(req_cwd: &Path, log_dir: Option<&Path>) -> PathBuf {
    let use_junction = match read_acl_mutex_exists() {
        Ok(exists) => exists,
        Err(err) => {
            log_note(
                &format!(
                    "junction: failed to probe ACL mutex state: {err}; defaulting to junction cwd"
                ),
                log_dir,
            );
            true
        }
    };
    if use_junction {
        cwd_junction::create_cwd_junction(req_cwd, log_dir).unwrap_or_else(|| req_cwd.to_path_buf())
    } else {
        req_cwd.to_path_buf()
    }
}

fn spawn_ipc_process(req: &SpawnRequest) -> Result<IpcSpawnedProcess> {
    let log_dir = req.rejentt_home.clone();
    hide_current_user_profile_dir(req.rejentt_home.as_path());
    let token_mode = token_mode_for_permission_profile(
        &req.permission_profile,
        &req.workspace_roots,
        &req.cwd,
        &req.env,
    )
    .context("resolve permission profile token mode")?;
    let mut cap_psids: Vec<LocalSid> = Vec::new();
    for sid in &req.cap_sids {
        cap_psids.push(
            LocalSid::from_string(sid)
                .context("ConvertStringSidToSidW failed for capability SID")?,
        );
    }
    if cap_psids.is_empty() {
        anyhow::bail!("runner: empty capability SID list");
    }
    let network_proxy_restricting_sid = req
        .network_proxy_restricting_sid
        .as_deref()
        .map(LocalSid::from_string)
        .transpose()
        .context("ConvertStringSidToSidW failed for network proxy restricting SID")?;

    // The token helpers still take raw SID pointers, but we keep ownership in `LocalSid`
    // wrappers for as long as possible. That way any failure after SID parsing but before the
    // child is fully spawned still releases the backing LocalAlloc memory automatically.
    let cap_psid_ptrs: Vec<*mut _> = cap_psids.iter().map(LocalSid::as_ptr).collect();
    let additional_restricting_sid_ptrs: Vec<*mut _> = network_proxy_restricting_sid
        .iter()
        .map(LocalSid::as_ptr)
        .collect();
    let base = OwnedWinHandle::new(unsafe { get_current_token_for_restriction()? });
    let h_token = unsafe {
        match token_mode {
            WindowsSandboxTokenMode::ReadOnlyCapability => {
                create_readonly_token_with_caps_and_user_from(
                    base.raw(),
                    &cap_psid_ptrs,
                    &additional_restricting_sid_ptrs,
                )
            }
            WindowsSandboxTokenMode::WritableRootsCapability => {
                create_workspace_write_token_with_caps_and_user_from(
                    base.raw(),
                    &cap_psid_ptrs,
                    &additional_restricting_sid_ptrs,
                )
            }
        }
    }?;
    // SAFETY: Both token helpers transfer ownership of the returned handle to the caller.
    let h_token = unsafe { OwnedHandle::from_raw_handle(h_token) };
    unsafe {
        // These ACL adjustments need the raw SID values, but ownership stays with `cap_psids`.
        // We do not manually `LocalFree` anything here; the wrappers handle every return path.
        allow_null_device(cap_psid_ptrs[0]);
        for psid in &cap_psid_ptrs {
            allow_null_device(*psid);
        }
    }

    let effective_cwd = effective_cwd(&req.cwd, Some(log_dir.as_path()));
    let desktop = LaunchDesktop::open_private(
        req.private_desktop_name
            .as_deref()
            .context("runner: missing parent-owned private desktop")?,
    )?;

    let mut conpty_owner = None;
    let mut hpc_handle: Option<HPCON> = None;
    let mut pipe_handles = None;
    let (pi, job, stdout_handle, stderr_handle, stdin_handle) = if req.tty {
        let (pi, mut conpty) = rejentt_windows_sandbox::spawn_conpty_process_as_user(
            h_token.as_handle(),
            &req.command,
            &effective_cwd,
            &req.env,
            desktop,
            None,
        )?;
        let job = conpty
            .job()
            .context("spawned ConPTY is missing its process job")?;
        hpc_handle = conpty.raw_handle();
        let input_write = conpty.take_input_write();
        let output_read = conpty.take_output_read();
        conpty_owner = Some(conpty);
        let stdin_handle = if req.stdin_open {
            Some(input_write)
        } else {
            unsafe {
                CloseHandle(input_write);
            }
            None
        };
        (
            pi,
            job,
            output_read,
            windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE,
            stdin_handle,
        )
    } else {
        let stdin_mode = if req.stdin_open {
            StdinMode::Open
        } else {
            StdinMode::Closed
        };
        let spawned_pipes: PipeSpawnHandles = spawn_process_with_pipes(
            h_token.as_handle(),
            &req.command,
            &effective_cwd,
            &req.env,
            stdin_mode,
            StderrMode::Separate,
            ConsoleMode::NoWindow,
            desktop,
            Some(log_dir.as_path()),
            None,
        )?;
        let pi = spawned_pipes.process;
        let stdout_handle = spawned_pipes.stdout_read;
        let stderr_handle = spawned_pipes
            .stderr_read
            .unwrap_or(windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE);
        let stdin_handle = spawned_pipes.stdin_write;
        let job = spawned_pipes.job();
        pipe_handles = Some(spawned_pipes);
        (pi, job, stdout_handle, stderr_handle, stdin_handle)
    };
    Ok(IpcSpawnedProcess {
        log_dir,
        pi,
        job,
        stdout_handle,
        stderr_handle,
        stdin_handle,
        conpty_owner,
        hpc_handle,
        _pipe_handles: pipe_handles,
    })
}

/// Stream stdout/stderr from the child into Output frames.
fn spawn_output_reader(
    writer: Arc<StdMutex<File>>,
    handle: HANDLE,
    stream: OutputStream,
    log_dir: Option<PathBuf>,
) -> std::thread::JoinHandle<()> {
    // SAFETY: The spawn path transfers this pipe's read end to the reader.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    read_handle_loop(handle, move |chunk| {
        let msg = FramedMessage {
            version: IPC_PROTOCOL_VERSION,
            message: Message::Output {
                payload: OutputPayload {
                    data_b64: encode_bytes(chunk),
                    stream,
                },
            },
        };
        if let Ok(mut guard) = writer.lock()
            && let Err(err) = write_frame(&mut *guard, &msg)
        {
            log_note(
                &format!("runner output write failed: {err}"),
                log_dir.as_deref(),
            );
        }
    })
}

fn terminate_job_or_process(
    job: &JobObject,
    process: &NonOwningProcessHandle,
    log_dir: Option<&Path>,
) {
    if let Err(job_err) = job.terminate() {
        log_note(
            &format!("runner failed to terminate process tree: {job_err}"),
            log_dir,
        );
        if unsafe { TerminateProcess(process.0, 1) } == 0 {
            log_note(
                &format!("runner failed to terminate root process: {}", unsafe {
                    GetLastError()
                }),
                log_dir,
            );
        }
    }
}

fn terminate_job_and_confirm_empty(job: &JobObject, log_dir: Option<&Path>) -> bool {
    if let Err(error) = job.terminate() {
        log_note(
            &format!("runner failed to terminate sandbox process tree: {error}"),
            log_dir,
        );
        return false;
    }
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_millis(u64::from(TERMINATION_WAIT_MS));
    loop {
        match job.active_process_count() {
            Ok(0) => return true,
            Ok(_) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Ok(_) => {
                log_note(
                    "runner could not confirm sandbox process-tree cleanup before deadline",
                    log_dir,
                );
                return false;
            }
            Err(error) => {
                log_note(
                    &format!("runner could not query sandbox process-tree state: {error}"),
                    log_dir,
                );
                return false;
            }
        }
    }
}

/// Complete the elevated runner's existing tree contract, including cancellation
/// received after leader exit. `drain` releases ConPTY and joins live streams.
fn finish_runner_output(
    job: &JobObject,
    initial_cleanup: bool,
    child_stopped: bool,
    remaining: Option<std::time::Duration>,
    termination_requested: &AtomicBool,
    log_dir: Option<&Path>,
    drain: impl FnOnce(bool) -> bool + Send + 'static,
) -> std::io::Result<(bool, bool, bool)> {
    let initially_stopped = initial_cleanup && terminate_job_and_confirm_empty(job, log_dir);
    let should_join = child_stopped && (!initial_cleanup || initially_stopped);
    let remaining = if initial_cleanup || !child_stopped {
        Some(std::time::Duration::from_millis(u64::from(
            TERMINATION_WAIT_MS,
        )))
    } else {
        remaining
    };
    let (readers_stopped, drain_timed_out) =
        job.drain_with_deadline(remaining, termination_requested, move || drain(should_join))?;
    let cancelled = termination_requested.load(Ordering::SeqCst);
    let process_tree_stopped = if initial_cleanup {
        child_stopped && initially_stopped
    } else if drain_timed_out || cancelled || !readers_stopped {
        terminate_job_and_confirm_empty(job, log_dir) && child_stopped
    } else {
        if let Err(err) = job.preserve_descendants() {
            log_note(
                &format!("runner failed to preserve descendants after session completion: {err}"),
                log_dir,
            );
        }
        false
    };

    if !readers_stopped {
        return Err(std::io::Error::other(
            "native output completion could not be verified",
        ));
    }
    Ok((drain_timed_out, cancelled, process_tree_stopped))
}

/// Only send a terminal IPC receipt after both output readers released their
/// shared transport. A reader that failed to settle may still own the writer
/// mutex while blocked in synchronous IPC. Returning a nonzero process exit
/// without any receipt is deliberate: the host cannot prove cleanup.
fn runner_exit_after_drain(
    output: std::io::Result<(bool, bool, bool)>,
    log_dir: Option<&Path>,
    finish: impl FnOnce((bool, bool, bool)) -> i32,
) -> i32 {
    match output {
        Ok(output) => finish(output),
        Err(error) => {
            log_note(
                &format!("runner output drain unconfirmed: {error}"),
                log_dir,
            );
            1
        }
    }
}

/// Read stdin/terminate frames and forward to the child process.
fn spawn_input_loop(
    mut reader: File,
    stdin_handle: Option<HANDLE>,
    hpc_handle: Arc<StdMutex<Option<HPCON>>>,
    job: Arc<JobObject>,
    process: NonOwningProcessHandle,
    termination_requested: Arc<AtomicBool>,
    log_dir: Option<PathBuf>,
) -> std::thread::JoinHandle<()> {
    // SAFETY: The spawn path transfers the pipe's write end to this input loop.
    let stdin_handle = stdin_handle.map(|handle| unsafe { OwnedHandle::from_raw_handle(handle) });
    std::thread::spawn(move || {
        let mut stdin_handle = stdin_handle;
        loop {
            let msg = match read_frame(&mut reader) {
                Ok(Some(v)) => v,
                Ok(None) | Err(_) => {
                    termination_requested.store(true, Ordering::SeqCst);
                    terminate_job_or_process(&job, &process, log_dir.as_deref());
                    break;
                }
            };
            match msg.message {
                Message::Stdin { payload } => {
                    let Ok(bytes) = decode_bytes(&payload.data_b64) else {
                        continue;
                    };
                    if let Some(handle) = &stdin_handle {
                        let mut offset = 0usize;
                        // `WriteFile` can report success after consuming only part of the buffer
                        // when the target is a pipe. Treat this like a normal partial write and
                        // keep advancing until every decoded stdin byte has been forwarded.
                        //
                        // If the child closes stdin or the pipe enters an error state, we log
                        // that fact, close our local HANDLE, and stop trying to forward later
                        // `Stdin` frames. That prevents silent truncation while also avoiding an
                        // endless stream of failing writes after the child is already gone.
                        while offset < bytes.len() {
                            let chunk = &bytes[offset..];
                            let chunk_len = chunk.len().min(u32::MAX as usize);
                            let mut written = 0u32;
                            let ok = unsafe {
                                windows_sys::Win32::Storage::FileSystem::WriteFile(
                                    handle.as_raw_handle(),
                                    chunk.as_ptr(),
                                    chunk_len as u32,
                                    &mut written,
                                    ptr::null_mut(),
                                )
                            };
                            if ok == 0 {
                                log_note(
                                    &format!(
                                        "runner stdin write failed after {offset} bytes: {}",
                                        unsafe { GetLastError() }
                                    ),
                                    log_dir.as_deref(),
                                );
                                stdin_handle = None;
                                break;
                            }
                            if written == 0 {
                                log_note(
                                    "runner stdin write made no progress; closing child stdin",
                                    log_dir.as_deref(),
                                );
                                stdin_handle = None;
                                break;
                            }
                            offset += written as usize;
                        }
                    }
                }
                Message::CloseStdin { .. } => {
                    drop(stdin_handle.take());
                }
                Message::Resize {
                    payload: ResizePayload { rows, cols },
                } => {
                    if let Ok(guard) = hpc_handle.lock()
                        && let Some(hpc) = guard.as_ref()
                    {
                        unsafe {
                            let _ = ResizePseudoConsole(
                                *hpc,
                                COORD {
                                    X: cols as i16,
                                    Y: rows as i16,
                                },
                            );
                        }
                    }
                }
                Message::Terminate { .. } => {
                    termination_requested.store(true, Ordering::SeqCst);
                    terminate_job_or_process(&job, &process, log_dir.as_deref());
                }
                Message::SpawnRequest { .. } => {}
                Message::SpawnReady { .. } => {}
                Message::Output { .. } => {}
                Message::Exit { .. } => {}
                Message::Error { .. } => {}
            }
        }
    })
}

/// Entry point for the Windows command runner process.
pub fn main() -> Result<()> {
    let mut pipe_in = None;
    let mut pipe_out = None;
    for arg in std::env::args().skip(1) {
        if let Some(rest) = arg.strip_prefix("--pipe-in=") {
            pipe_in = Some(rest.to_string());
        } else if let Some(rest) = arg.strip_prefix("--pipe-out=") {
            pipe_out = Some(rest.to_string());
        }
    }

    let Some(pipe_in) = pipe_in else {
        anyhow::bail!("runner: no pipe-in provided");
    };
    let Some(pipe_out) = pipe_out else {
        anyhow::bail!("runner: no pipe-out provided");
    };

    // Open both pipe ends under guards first so a failure on the second open cannot leak the
    // first HANDLE. Only after both opens succeed do we transfer ownership into `File`, which
    // then becomes responsible for closing them.
    let h_pipe_in = OwnedWinHandle::new(open_pipe(&pipe_in, FILE_GENERIC_READ)?);
    let h_pipe_out = OwnedWinHandle::new(open_pipe(&pipe_out, FILE_GENERIC_WRITE)?);
    let mut pipe_read = unsafe { File::from_raw_handle(h_pipe_in.into_raw() as _) };
    let pipe_write = Arc::new(StdMutex::new(unsafe {
        File::from_raw_handle(h_pipe_out.into_raw() as _)
    }));

    let req = match read_spawn_request(&mut pipe_read) {
        Ok(v) => v,
        Err(err) => {
            let _ = send_error(
                &pipe_write,
                ErrorStage::ReadSpawnRequest,
                /*windows_error_code*/ None,
                err.to_string(),
            );
            return Err(err);
        }
    };

    let ipc_spawn = match spawn_ipc_process(&req) {
        Ok(value) => value,
        Err(err) => {
            let _ = send_error(
                &pipe_write,
                ErrorStage::SpawnChild,
                windows_error_code(&err),
                err.to_string(),
            );
            return Err(err);
        }
    };
    let log_dir = Some(ipc_spawn.log_dir.as_path());
    let pi = ipc_spawn.pi;
    let stdout_handle = ipc_spawn.stdout_handle;
    let stderr_handle = ipc_spawn.stderr_handle;
    let job = Arc::clone(&ipc_spawn.job);
    let mut conpty_owner = ipc_spawn.conpty_owner;
    let stdin_handle = ipc_spawn.stdin_handle;
    let hpc_handle = Arc::new(StdMutex::new(ipc_spawn.hpc_handle));

    let msg = FramedMessage {
        version: IPC_PROTOCOL_VERSION,
        message: Message::SpawnReady {
            payload: SpawnReady {
                process_id: unsafe { GetProcessId(pi.hProcess) },
            },
        },
    };
    if let Err(err) = if let Ok(mut guard) = pipe_write.lock() {
        write_frame(&mut *guard, &msg)
    } else {
        anyhow::bail!("runner spawn_ready write failed: pipe_write lock poisoned");
    } {
        let _ = send_error(
            &pipe_write,
            ErrorStage::WriteSpawnReady,
            /*windows_error_code*/ None,
            err.to_string(),
        );
        return Err(err);
    }
    let log_dir_owned = log_dir.map(Path::to_path_buf);
    let out_thread = spawn_output_reader(
        Arc::clone(&pipe_write),
        stdout_handle,
        OutputStream::Stdout,
        log_dir_owned.clone(),
    );
    let err_thread = if stderr_handle != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        Some(spawn_output_reader(
            Arc::clone(&pipe_write),
            stderr_handle,
            OutputStream::Stderr,
            log_dir_owned.clone(),
        ))
    } else {
        None
    };

    let termination_requested = Arc::new(AtomicBool::new(false));
    let _input_thread = spawn_input_loop(
        pipe_read,
        stdin_handle,
        Arc::clone(&hpc_handle),
        Arc::clone(&job),
        NonOwningProcessHandle(pi.hProcess),
        Arc::clone(&termination_requested),
        log_dir_owned,
    );

    let timeout = req
        .timeout_ms
        .map(|ms| ms.min(u64::from(u32::MAX - 1)) as u32)
        .unwrap_or(INFINITE);
    let started = std::time::Instant::now();
    let wait_res = unsafe { WaitForSingleObject(pi.hProcess, timeout) };
    let timed_out = wait_res == WAIT_TIMEOUT;
    let child_stopped = if timed_out {
        terminate_job_or_process(&job, &NonOwningProcessHandle(pi.hProcess), log_dir);
        let termination_wait = unsafe { WaitForSingleObject(pi.hProcess, TERMINATION_WAIT_MS) };
        if termination_wait != WAIT_OBJECT_0 {
            log_note(
                "runner root process did not exit after termination",
                log_dir,
            );
            false
        } else {
            true
        }
    } else if wait_res == WAIT_OBJECT_0 {
        true
    } else {
        log_note(
            &format!("runner failed to wait for the root process: {}", unsafe {
                GetLastError()
            }),
            log_dir,
        );
        false
    };

    // A one-shot capture owns the whole tree immediately. For an interactive
    // request, keep the job and input loop *live* until both streams reach EOF.
    let initial_cleanup = timed_out
        || req.terminate_descendants_on_exit
        || termination_requested.load(Ordering::SeqCst);
    let remaining = (timeout != INFINITE && !initial_cleanup && child_stopped).then(|| {
        std::time::Duration::from_millis(u64::from(timeout)).saturating_sub(started.elapsed())
    });
    let output_log = log_dir.map(Path::to_owned);
    let output = finish_runner_output(
        &job,
        initial_cleanup,
        child_stopped,
        remaining,
        &termination_requested,
        log_dir,
        move |should_join| {
            if let Ok(mut guard) = hpc_handle.lock() {
                let _ = guard.take();
            }
            drop(conpty_owner.take());
            if !should_join {
                return false;
            }
            let stdout_stopped = out_thread.join().is_ok();
            let stderr_stopped = err_thread.is_none_or(|thread| thread.join().is_ok());
            if !(stdout_stopped && stderr_stopped) {
                log_note(
                    "runner output reader thread panicked",
                    output_log.as_deref(),
                );
            }
            stdout_stopped && stderr_stopped
        },
    );
    let exit_code = runner_exit_after_drain(
        output,
        log_dir,
        |(drain_timed_out, cancelled, process_tree_stopped)| {
            let timed_out = timed_out || drain_timed_out;

            let exit_code: i32;
            unsafe {
                if timed_out {
                    exit_code = 128 + 64;
                } else {
                    let mut raw_exit: u32 = 1;
                    GetExitCodeProcess(pi.hProcess, &mut raw_exit);
                    exit_code = if cancelled && raw_exit == 0 {
                        1
                    } else {
                        raw_exit as i32
                    };
                }
                if !pi.hThread.is_null() {
                    CloseHandle(pi.hThread);
                }
                // The input thread still borrows hProcess for its termination fallback.
                // Keep it valid until process::exit atomically ends all runner threads.
            }

            let exit_msg = FramedMessage {
                version: IPC_PROTOCOL_VERSION,
                message: Message::Exit {
                    payload: ExitPayload {
                        exit_code,
                        timed_out,
                        process_tree_stopped,
                    },
                },
            };
            if let Ok(mut guard) = pipe_write.lock()
                && let Err(err) = write_frame(&mut *guard, &exit_msg)
            {
                log_note(&format!("runner exit write failed: {err}"), log_dir);
            }

            exit_code
        },
    );
    std::process::exit(exit_code);
}
