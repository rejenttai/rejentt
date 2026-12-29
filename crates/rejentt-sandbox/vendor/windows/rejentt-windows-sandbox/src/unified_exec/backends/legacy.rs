// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
use super::windows_common::finish_driver_spawn;
use crate::conpty::ConptyInstance;
use crate::conpty::spawn_conpty_process_as_user;
use crate::desktop::LaunchDesktop;
use crate::logging::log_failure;
use crate::logging::log_note;
use crate::logging::log_success;
use crate::process::ConsoleMode;
use crate::process::StderrMode;
use crate::process::StdinMode;
use crate::process::read_handle_loop;
use crate::process::spawn_process_with_pipes;
use crate::resolved_permissions::ResolvedWindowsSandboxPermissions;
use crate::spawn_prep::LegacyAclSids;
use crate::spawn_prep::LegacySessionSecurity;
use crate::spawn_prep::SpawnPrepOptions;
use crate::spawn_prep::allow_null_device_for_workspace_write;
use crate::spawn_prep::apply_legacy_session_acl_rules;
use crate::spawn_prep::legacy_session_capability_roots;
use crate::spawn_prep::prepare_legacy_session_security;
use crate::spawn_prep::prepare_legacy_spawn_context;
use anyhow::Result;
use rejentt_absolute_path::AbsolutePathBuf;
use rejentt_pty::JobObject;
use rejentt_pty::ProcessDriver;
use rejentt_pty::SpawnedProcess;
use rejentt_pty::TerminalSize;
use rejentt_pty::WindowsTtyInputNormalizer;
use rejentt_sandbox_permissions::models::PermissionProfile;
use std::collections::HashMap;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::BorrowedHandle;
use std::os::windows::io::FromRawHandle;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::ptr;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::WriteFile;
use windows_sys::Win32::System::Console::COORD;
use windows_sys::Win32::System::Console::HPCON;
use windows_sys::Win32::System::Console::ResizePseudoConsole;
use windows_sys::Win32::System::Threading::GetExitCodeProcess;
use windows_sys::Win32::System::Threading::INFINITE;
use windows_sys::Win32::System::Threading::PROCESS_INFORMATION;
use windows_sys::Win32::System::Threading::TerminateProcess;
use windows_sys::Win32::System::Threading::WaitForSingleObject;

struct NonOwningProcessHandle(HANDLE);

// SAFETY: Process handles are opaque process-wide tokens that may be used from
// any thread. This wrapper does not own the handle or extend its lifetime.
unsafe impl Send for NonOwningProcessHandle {}

impl NonOwningProcessHandle {
    fn raw(&self) -> HANDLE {
        self.0
    }
}

struct LegacyProcessHandles {
    process: PROCESS_INFORMATION,
    job: Arc<JobObject>,
    output_joins: Vec<std::thread::JoinHandle<()>>,
    writer_handle: tokio::task::JoinHandle<()>,
    hpc: Option<HPCON>,
    conpty_owner: Option<ConptyInstance>,
    token_handle: HANDLE,
    desktop: Option<LaunchDesktop>,
}

#[allow(clippy::too_many_arguments)]
fn spawn_legacy_process(
    security: &LegacySessionSecurity,
    permissions: &ResolvedWindowsSandboxPermissions,
    additional_deny_write_paths: &[std::path::PathBuf],
    command: &[String],
    cwd: &Path,
    env_map: &HashMap<String, String>,
    private_desktop_name: Option<&str>,
    tty: bool,
    stdin_open: bool,
    stdout_tx: mpsc::Sender<Vec<u8>>,
    stderr_tx: Option<mpsc::Sender<Vec<u8>>>,
    writer_rx: mpsc::Receiver<Vec<u8>>,
    logs_base_dir: Option<&Path>,
    required_job: Option<Arc<JobObject>>,
) -> Result<LegacyProcessHandles> {
    let h_token = security.h_token;
    // SAFETY: The caller keeps security.h_token open throughout this synchronous spawn.
    let token = unsafe { BorrowedHandle::borrow_raw(h_token) };
    let launch_desktop = match private_desktop_name {
        Some(name) => LaunchDesktop::open_private(name)?,
        None => LaunchDesktop::prepare_legacy(
            permissions,
            cwd,
            env_map,
            security,
            additional_deny_write_paths,
            logs_base_dir,
        )?,
    };
    let (pi, job, output_joins, writer_handle, hpc, conpty_owner, desktop) = if tty {
        let (pi, mut conpty) = spawn_conpty_process_as_user(
            token,
            command,
            cwd,
            env_map,
            launch_desktop,
            required_job,
        )?;
        let job = conpty
            .job()
            .ok_or_else(|| anyhow::anyhow!("spawned ConPTY is missing its process job"))?;
        let hpc = conpty.raw_handle();
        let output_join = spawn_output_reader(conpty.take_output_read(), stdout_tx);
        let writer_handle = spawn_input_writer(
            Some(conpty.take_input_write()),
            writer_rx,
            /*normalize_newlines*/ true,
        );
        (
            pi,
            job,
            vec![output_join],
            writer_handle,
            hpc,
            Some(conpty),
            None,
        )
    } else {
        let pipe_handles = spawn_process_with_pipes(
            token,
            command,
            cwd,
            env_map,
            if stdin_open {
                StdinMode::Open
            } else {
                StdinMode::Closed
            },
            StderrMode::Separate,
            ConsoleMode::NoWindow,
            launch_desktop,
            logs_base_dir,
            required_job,
        )?;
        let stdout_join = spawn_output_reader(pipe_handles.stdout_read, stdout_tx);
        let Some(stderr_read) = pipe_handles.stderr_read else {
            anyhow::bail!("separate stderr handle should be present");
        };
        let Some(stderr_tx) = stderr_tx else {
            anyhow::bail!("separate stderr channel should be present");
        };
        let stderr_join = spawn_output_reader(stderr_read, stderr_tx);
        let output_joins = vec![stdout_join, stderr_join];
        let writer_handle = spawn_input_writer(
            pipe_handles.stdin_write,
            writer_rx,
            /*normalize_newlines*/ false,
        );
        (
            pipe_handles.process,
            pipe_handles.job(),
            output_joins,
            writer_handle,
            None,
            None,
            Some(pipe_handles.desktop),
        )
    };
    Ok(LegacyProcessHandles {
        process: pi,
        job,
        output_joins,
        writer_handle,
        hpc,
        conpty_owner,
        token_handle: h_token,
        desktop,
    })
}

fn spawn_output_reader(
    output_read: HANDLE,
    output_tx: mpsc::Sender<Vec<u8>>,
) -> std::thread::JoinHandle<()> {
    // SAFETY: The spawn path transfers this pipe's read end to the reader.
    let output_read = unsafe { OwnedHandle::from_raw_handle(output_read) };
    read_handle_loop(output_read, move |chunk| {
        let _ = output_tx.blocking_send(chunk.to_vec());
    })
}

fn spawn_input_writer(
    input_write: Option<HANDLE>,
    mut writer_rx: mpsc::Receiver<Vec<u8>>,
    normalize_newlines: bool,
) -> tokio::task::JoinHandle<()> {
    // SAFETY: The spawn path transfers the pipe's write end to this writer.
    let input_write = input_write.map(|handle| unsafe { OwnedHandle::from_raw_handle(handle) });
    tokio::task::spawn_blocking(move || {
        let mut windows_input = WindowsTtyInputNormalizer::default();
        while let Some(bytes) = writer_rx.blocking_recv() {
            let Some(handle) = &input_write else {
                continue;
            };
            let bytes = if normalize_newlines {
                windows_input.normalize(&bytes)
            } else {
                bytes
            };
            if write_all_handle(handle.as_raw_handle(), &bytes).is_err() {
                break;
            }
        }
    })
}

fn terminate_job_or_process(
    job: &JobObject,
    process_handle: &Arc<StdMutex<Option<NonOwningProcessHandle>>>,
    logs_base_dir: Option<&Path>,
) {
    if let Err(job_err) = job.terminate() {
        log_note(
            &format!("legacy spawn failed to terminate process tree: {job_err}"),
            logs_base_dir,
        );
        if let Ok(guard) = process_handle.lock()
            && let Some(handle) = guard.as_ref()
            && unsafe { TerminateProcess(handle.raw(), 1) } == 0
        {
            log_note(
                &format!(
                    "legacy spawn failed to terminate root process: {}",
                    unsafe { GetLastError() }
                ),
                logs_base_dir,
            );
        }
    }
}

fn write_all_handle(handle: HANDLE, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        let mut written = 0u32;
        let ok = unsafe {
            WriteFile(
                handle,
                bytes.as_ptr() as *const _,
                bytes.len() as u32,
                &mut written,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() } as i32;
            return Err(anyhow::anyhow!("WriteFile failed: {err}"));
        }
        if written == 0 {
            anyhow::bail!("WriteFile returned success but wrote 0 bytes");
        }
        bytes = &bytes[written as usize..];
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finalize_exit(
    exit_tx: oneshot::Sender<i32>,
    process_handle: Arc<StdMutex<Option<NonOwningProcessHandle>>>,
    thread_handle: OwnedHandle,
    stopped: bool,
    logs_base_dir: Option<&Path>,
    command: Vec<String>,
) {
    let exit_code = {
        let mut raw_exit = 1u32;
        if let Ok(guard) = process_handle.lock()
            && let Some(handle) = guard.as_ref()
        {
            // On a failed revocation the root is not known to have terminated.
            // Do not publish its exit code or wait without a bound.
            if unsafe { WaitForSingleObject(handle.raw(), 5_000) }
                == windows_sys::Win32::Foundation::WAIT_OBJECT_0
            {
                unsafe {
                    GetExitCodeProcess(handle.raw(), &mut raw_exit);
                }
            }
        }
        raw_exit as i32
    };

    // Callers use completion as the cleanup fence, so close owned process
    // handles before publishing the exit result.
    drop(thread_handle);
    let process = match process_handle.lock() {
        Ok(mut guard) => guard.take(),
        Err(poisoned) => poisoned.into_inner().take(),
    };
    if let Some(handle) = process {
        unsafe {
            CloseHandle(handle.raw());
        }
    }
    let exit_code = if stopped && exit_code == 0 {
        1
    } else {
        exit_code
    };
    let _ = exit_tx.send(exit_code);

    if exit_code == 0 {
        log_success(&command, logs_base_dir);
    } else {
        log_failure(&command, &format!("exit code {exit_code}"), logs_base_dir);
    }
}

fn resize_conpty_handle(hpc: &Arc<StdMutex<Option<HPCON>>>, size: TerminalSize) -> Result<()> {
    let guard = hpc
        .lock()
        .map_err(|_| anyhow::anyhow!("failed to lock ConPTY handle"))?;
    let hpc = guard
        .as_ref()
        .copied()
        .ok_or_else(|| anyhow::anyhow!("process is not attached to a PTY"))?;
    let result = unsafe {
        ResizePseudoConsole(
            hpc,
            COORD {
                X: size.cols as i16,
                Y: size.rows as i16,
            },
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "failed to resize console: HRESULT {result}"
        ))
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_windows_sandbox_session_legacy(
    permission_profile: &PermissionProfile,
    workspace_roots: &[AbsolutePathBuf],
    rejentt_home: &Path,
    command: Vec<String>,
    cwd: &Path,
    mut env_map: HashMap<String, String>,
    timeout_ms: Option<u64>,
    additional_deny_read_paths: &[AbsolutePathBuf],
    additional_deny_write_paths: &[AbsolutePathBuf],
    tty: bool,
    stdin_open: bool,
    private_desktop_name: Option<String>,
    required_job: Option<Arc<JobObject>>,
) -> Result<SpawnedProcess> {
    let common = prepare_legacy_spawn_context(
        permission_profile,
        workspace_roots,
        rejentt_home,
        cwd,
        &mut env_map,
        &command,
        SpawnPrepOptions {
            inherit_path: false,
            add_git_safe_directory: false,
        },
    )?;
    if !common.permissions.has_full_disk_read_access() {
        anyhow::bail!("Restricted read-only access requires the elevated Windows sandbox backend");
    }
    // WRITE_RESTRICTED tokens consult restricting SIDs only for writes, so this
    // backend cannot make capability-SID deny-read ACLs authoritative.
    if !additional_deny_read_paths.is_empty() {
        anyhow::bail!("deny-read overrides require the elevated Windows sandbox backend");
    }
    let additional_deny_write_paths = additional_deny_write_paths
        .iter()
        .map(AbsolutePathBuf::to_path_buf)
        .collect::<Vec<_>>();
    let capability_roots = legacy_session_capability_roots(
        &common.permissions,
        &common.current_dir,
        &env_map,
        rejentt_home,
    );
    let security = prepare_legacy_session_security(
        common.uses_write_capabilities,
        rejentt_home,
        cwd,
        capability_roots,
    )?;
    allow_null_device_for_workspace_write(common.uses_write_capabilities);

    if let Err(error) = apply_legacy_session_acl_rules(
        &common.permissions,
        rejentt_home,
        &common.current_dir,
        &env_map,
        &[],
        &additional_deny_write_paths,
        LegacyAclSids {
            readonly_sid: security.readonly_sid.as_ref(),
            readonly_sid_str: security.readonly_sid_str.as_deref(),
            write_root_sids: &security.write_root_sids,
        },
    ) {
        // No process owns the restricted token yet.
        unsafe { CloseHandle(security.h_token) };
        return Err(error);
    }

    let (writer_tx, writer_rx) = mpsc::channel::<Vec<u8>>(128);
    let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>(256);
    let stderr_rx = if tty {
        None
    } else {
        Some(mpsc::channel::<Vec<u8>>(256))
    };
    let (exit_tx, exit_rx) = oneshot::channel::<i32>();

    let strict_tree_cleanup = required_job.is_some();
    let LegacyProcessHandles {
        process: pi,
        job,
        output_joins,
        writer_handle,
        hpc,
        mut conpty_owner,
        token_handle,
        desktop,
    } = match spawn_legacy_process(
        &security,
        &common.permissions,
        &additional_deny_write_paths,
        &command,
        cwd,
        &env_map,
        private_desktop_name.as_deref(),
        tty,
        stdin_open,
        stdout_tx,
        stderr_rx.as_ref().map(|(tx, _rx)| tx.clone()),
        writer_rx,
        common.logs_base_dir.as_deref(),
        required_job,
    ) {
        Ok(handles) => handles,
        Err(err) => {
            unsafe {
                CloseHandle(security.h_token);
            }
            return Err(err);
        }
    };
    let hpc_handle = hpc.map(|hpc| Arc::new(StdMutex::new(Some(hpc))));

    let process_handle = Arc::new(StdMutex::new(Some(NonOwningProcessHandle(pi.hProcess))));
    let wait_handle = Arc::clone(&process_handle);
    let wait_process_handle = NonOwningProcessHandle(pi.hProcess);
    // SAFETY: Successful process creation transfers this thread handle to the wait path.
    let thread_handle = unsafe { OwnedHandle::from_raw_handle(pi.hThread) };
    // SAFETY: spawn_legacy_process transfers the restricted token on success.
    let token_handle = unsafe { OwnedHandle::from_raw_handle(token_handle) };
    let job_for_wait = Arc::clone(&job);
    let command_for_wait = command.clone();
    let hpc_for_wait = hpc_handle.clone();
    let wait_logs_base_dir = common.logs_base_dir.clone();
    let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancelled_for_wait = Arc::clone(&cancelled);
    std::thread::spawn(move || {
        let _desktop = desktop;
        let started = std::time::Instant::now();
        let timeout = timeout_ms.map(|ms| ms.min(u64::from(u32::MAX - 1)) as u32);
        let wait_res =
            unsafe { WaitForSingleObject(wait_process_handle.raw(), timeout.unwrap_or(INFINITE)) };
        let root_exited = wait_res == windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        // An explicitly required resource Job cannot detach descendants on
        // natural exit. Stop the exact Job before draining inherited pipes.
        if !root_exited || strict_tree_cleanup {
            terminate_job_or_process(&job_for_wait, &wait_handle, wait_logs_base_dir.as_deref());
        }
        let remaining = if root_exited && !strict_tree_cleanup {
            timeout.map(|ms| {
                std::time::Duration::from_millis(u64::from(ms)).saturating_sub(started.elapsed())
            })
        } else {
            Some(std::time::Duration::from_secs(5))
        };
        let (readers_ok, drain_timed_out) =
            match job_for_wait.drain_with_deadline(remaining, &cancelled_for_wait, move || {
                if let Some(hpc) = hpc_for_wait
                    && let Ok(mut guard) = hpc.lock()
                {
                    let _ = guard.take();
                }
                drop(conpty_owner.take());
                // Join both streams even when one failed; do not turn a reader panic
                // into a successful output drain or normal descendant detach.
                output_joins
                    .into_iter()
                    .fold(true, |complete, reader| reader.join().is_ok() && complete)
            }) {
                Ok(result) => result,
                Err(error) => {
                    log_note(
                        &format!("legacy output drain unconfirmed: {error}"),
                        wait_logs_base_dir.as_deref(),
                    );
                    (false, false)
                }
            };
        if !readers_ok {
            terminate_job_or_process(&job_for_wait, &wait_handle, wait_logs_base_dir.as_deref());
        }
        let stopped = !root_exited
            || !readers_ok
            || drain_timed_out
            || cancelled_for_wait.load(std::sync::atomic::Ordering::SeqCst);
        if !stopped
            && !strict_tree_cleanup
            && let Err(err) = job_for_wait.preserve_descendants()
        {
            log_note(
                &format!(
                    "legacy spawn failed to preserve descendants after session completion: {err}"
                ),
                wait_logs_base_dir.as_deref(),
            );
        }
        drop(token_handle);
        finalize_exit(
            exit_tx,
            wait_handle,
            thread_handle,
            stopped,
            wait_logs_base_dir.as_deref(),
            command_for_wait,
        );
    });

    let terminator = {
        let job = Arc::clone(&job);
        let process_handle = Arc::clone(&process_handle);
        let logs_base_dir = common.logs_base_dir;
        Some(Box::new(move || {
            cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
            terminate_job_or_process(&job, &process_handle, logs_base_dir.as_deref());
        }) as Box<dyn FnMut() + Send + Sync>)
    };

    let driver = ProcessDriver {
        writer_tx,
        stdout_rx,
        stderr_rx: stderr_rx.map(|(_tx, rx)| rx),
        exit_rx,
        terminator,
        writer_handle: Some(writer_handle),
        resizer: hpc_handle.map(|hpc| {
            Box::new(move |size| resize_conpty_handle(&hpc, size))
                as Box<dyn FnMut(TerminalSize) -> Result<()> + Send>
        }),
        tty,
    };

    Ok(finish_driver_spawn(driver, stdin_open))
}
