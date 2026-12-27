// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
//! Adapted from OpenAI Codex at commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0).
//! Rejentt adds the product launch gate, bounded capture, and explicit cleanup evidence.

use rejentt_absolute_path::AbsolutePathBuf;
use rejentt_sandbox_permissions::models::PermissionProfile;
use std::collections::HashMap;
use std::io;
use std::ops::ControlFlow;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

/// Result of an elevated payload launch, exposed so Rejentt can authorize it
/// at its existing final process effect boundary.
pub type ElevatedSandboxSpawnAction =
    Box<dyn FnOnce(Command) -> io::Result<crate::elevated::runner_client::RunnerTransport>>;

/// Product-owned authorization result for one elevated payload launch.
#[derive(Debug)]
pub enum ElevatedSandboxSpawnGateError {
    Denied,
    Spawn(io::Error),
}

pub type ElevatedSandboxSpawnGate = Box<
    dyn FnOnce(
        Command,
        ElevatedSandboxSpawnAction,
    ) -> std::result::Result<
        crate::elevated::runner_client::RunnerTransport,
        ElevatedSandboxSpawnGateError,
    >,
>;

/// Failure classification for the Windows sandbox capture path.
#[derive(Debug)]
pub enum ElevatedSandboxCaptureError {
    Denied,
    Failed(anyhow::Error),
    OutcomeUnknown {
        message: String,
        cleanup_confirmed: bool,
    },
}

impl std::fmt::Display for ElevatedSandboxCaptureError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied => {
                formatter.write_str("Windows sandbox launch was denied by Rejentt authorization")
            }
            Self::Failed(error) => write!(formatter, "Windows sandbox setup failed: {error:#}"),
            Self::OutcomeUnknown {
                message,
                cleanup_confirmed,
            } => write!(
                formatter,
                "Windows sandbox command outcome is unknown (cleanup confirmed: {cleanup_confirmed}): {message}"
            ),
        }
    }
}

impl std::error::Error for ElevatedSandboxCaptureError {}

impl From<anyhow::Error> for ElevatedSandboxCaptureError {
    fn from(error: anyhow::Error) -> Self {
        Self::Failed(error)
    }
}

/// Maximum aggregate output retained by one native Windows sandbox capture.
pub const MAX_ELEVATED_CAPTURE_OUTPUT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureOutputStream {
    Stdout,
    Stderr,
}

/// Synchronously observes retained output. Break stops delivery and cancels the command.
pub type CaptureOutputObserver<'a> = dyn FnMut(CaptureOutputStream, &[u8]) -> ControlFlow<()> + 'a;

#[derive(Debug, Default)]
pub struct ElevatedSandboxCaptureResult {
    pub sandbox_started: bool,
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub output_bytes: usize,
    pub output_limit_bytes: usize,
    pub truncated: bool,
    pub observer_stopped: bool,
    pub observer_panicked: bool,
    /// False when the caller had to terminate the command runner after its
    /// exit frame. This is not sufficient evidence that the runner's logon
    /// session was released cleanly.
    pub runner_stopped_gracefully: bool,
    pub cleanup_confirmed: bool,
}

pub struct ElevatedSandboxProfileCaptureRequest<'a> {
    pub permission_profile: &'a PermissionProfile,
    pub workspace_roots: &'a [AbsolutePathBuf],
    pub rejentt_home: &'a Path,
    pub command: Vec<String>,
    pub cwd: &'a Path,
    pub env_map: HashMap<String, String>,
    pub timeout_ms: Option<u64>,
    pub tty: bool,
    pub cancellation: Option<crate::WindowsSandboxCancellationToken>,
    pub spawn_gate: ElevatedSandboxSpawnGate,
    pub output_limit_bytes: usize,
    pub output_observer: Option<&'a mut CaptureOutputObserver<'a>>,
    pub proxy_enforced: bool,
    pub network_proxy_restricting_sid: Option<String>,
    pub read_roots_override: Option<&'a [PathBuf]>,
    pub read_roots_include_platform_defaults: bool,
    pub write_roots_override: Option<&'a [PathBuf]>,
    pub deny_read_paths_override: &'a [AbsolutePathBuf],
    pub deny_write_paths_override: &'a [AbsolutePathBuf],
}

mod windows_impl {
    use super::ElevatedSandboxCaptureResult;
    use super::ElevatedSandboxProfileCaptureRequest;
    use crate::acl::allow_null_device;
    use crate::cap::load_or_create_cap_sids;
    use crate::cap::workspace_write_cap_sid_for_root;
    use crate::env::ensure_non_interactive_pager;
    use crate::env::inherit_path_env;
    use crate::env::normalize_null_device_env;
    use crate::identity::refresh_logon_sandbox_creds;
    use crate::identity::require_logon_sandbox_creds;
    use crate::ipc_framed::EmptyPayload;
    use crate::ipc_framed::FramedMessage;
    use crate::ipc_framed::Message;
    use crate::ipc_framed::OutputStream;
    use crate::ipc_framed::SpawnRequest;
    use crate::ipc_framed::decode_bytes;
    use crate::ipc_framed::read_frame;
    use crate::ipc_framed::write_frame;
    use crate::logging::log_failure;
    use crate::logging::log_start;
    use crate::logging::log_success;
    use crate::resolved_permissions::ResolvedWindowsSandboxPermissions;
    use crate::runner_client::retry_runner_spawn_once;
    use crate::runner_client::spawn_runner_transport;
    use crate::sandbox_utils::ensure_rejentt_home_exists;
    use crate::sandbox_utils::inject_git_safe_directory;
    use crate::setup::effective_write_roots_for_permissions;
    use crate::token::LocalSid;
    use anyhow::Result;
    use rejentt_absolute_path::AbsolutePathBuf;
    use std::fs::File;
    use std::io;
    use std::os::windows::io::OwnedHandle;
    use std::path::Path;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    /// Polls for cancellation and sends the runner's terminate IPC frame when requested.
    ///
    /// The 50 ms park bounds cancellation latency without busy-waiting.
    fn spawn_cancel_writer(
        pipe_write: &File,
        cancellation: crate::WindowsSandboxCancellationToken,
    ) -> Result<(std::thread::JoinHandle<()>, Arc<AtomicBool>)> {
        let mut pipe_write = pipe_write.try_clone()?;
        let done = Arc::new(AtomicBool::new(false));
        let done_for_thread = Arc::clone(&done);
        let handle = std::thread::Builder::new().spawn(move || {
            while !done_for_thread.load(Ordering::SeqCst) {
                if cancellation.is_cancelled() {
                    let _ = write_frame(
                        &mut pipe_write,
                        &FramedMessage {
                            version: crate::ipc_framed::IPC_PROTOCOL_VERSION,
                            message: Message::Terminate {
                                payload: EmptyPayload::default(),
                            },
                        },
                    );
                    break;
                }
                std::thread::park_timeout(Duration::from_millis(50));
            }
        })?;
        Ok((handle, done))
    }

    /// Ask the already-started one-shot runner to terminate the complete Job Object and wait a
    /// bounded interval for its explicit empty-tree acknowledgement.
    fn terminate_and_confirm_capture_tree(pipe_write: &mut File, pipe_read: &mut File) -> bool {
        use crate::ipc_framed::{EmptyPayload, FramedMessage, Message, read_frame, write_frame};

        if write_frame(
            pipe_write,
            &FramedMessage {
                version: crate::ipc_framed::IPC_PROTOCOL_VERSION,
                message: Message::Terminate {
                    payload: EmptyPayload::default(),
                },
            },
        )
        .is_err()
        {
            return false;
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if crate::framed_io::wait_for_complete_frame(pipe_read, deadline).is_err() {
                return false;
            }
            match read_frame(&mut *pipe_read) {
                Ok(Some(message)) => match message.message {
                    Message::Exit { payload } => return payload.process_tree_stopped,
                    Message::Error { .. } => return false,
                    _ => {}
                },
                _ => return false,
            }
        }
    }

    fn stop_failed_capture(
        mut pipe_write: File,
        mut pipe_read: File,
        runner_process: OwnedHandle,
        error: anyhow::Error,
    ) -> super::ElevatedSandboxCaptureError {
        let process_tree_stopped =
            terminate_and_confirm_capture_tree(&mut pipe_write, &mut pipe_read);
        drop(pipe_write);
        drop(pipe_read);
        let runner_stopped = crate::runner_client::stop_runner_process(&runner_process);
        let runner_stopped_gracefully = runner_stopped.as_ref().is_ok_and(|stopped| *stopped);
        super::ElevatedSandboxCaptureError::OutcomeUnknown {
            message: format!(
                "{error:#}; runner exited gracefully={}",
                runner_stopped_gracefully
            ),
            cleanup_confirmed: process_tree_stopped && runner_stopped_gracefully,
        }
    }

    /// Launches the command runner under the sandbox user and captures its output.
    #[allow(clippy::too_many_arguments)]
    pub fn run_windows_sandbox_capture_for_permission_profile(
        request: ElevatedSandboxProfileCaptureRequest<'_>,
    ) -> std::result::Result<ElevatedSandboxCaptureResult, super::ElevatedSandboxCaptureError> {
        let ElevatedSandboxProfileCaptureRequest {
            permission_profile,
            workspace_roots,
            rejentt_home,
            command,
            cwd,
            mut env_map,
            timeout_ms,
            tty,
            cancellation,
            spawn_gate,
            output_limit_bytes,
            mut output_observer,
            proxy_enforced,
            network_proxy_restricting_sid,
            read_roots_override,
            read_roots_include_platform_defaults,
            write_roots_override,
            deny_read_paths_override,
            deny_write_paths_override,
        } = request;
        if proxy_enforced || network_proxy_restricting_sid.is_some() {
            return Err(anyhow::anyhow!(
                "managed Windows launch requires the owned preprovisioned admission path"
            )
            .into());
        }
        if output_limit_bytes > super::MAX_ELEVATED_CAPTURE_OUTPUT_BYTES {
            return Err(anyhow::anyhow!(
                "Windows sandbox output limit exceeds the one-shot capture ceiling"
            )
            .into());
        }
        if cancellation
            .as_ref()
            .is_some_and(crate::WindowsSandboxCancellationToken::is_cancelled)
        {
            return Err(
                anyhow::anyhow!("Windows sandbox command was cancelled before launch").into(),
            );
        }
        let permissions =
            ResolvedWindowsSandboxPermissions::try_from_permission_profile_for_workspace_roots(
                permission_profile,
                workspace_roots,
            )?;
        let deny_read_paths_override = deny_read_paths_override
            .iter()
            .map(AbsolutePathBuf::to_path_buf)
            .collect::<Vec<_>>();
        let deny_write_paths_override = deny_write_paths_override
            .iter()
            .map(AbsolutePathBuf::to_path_buf)
            .collect::<Vec<_>>();
        normalize_null_device_env(&mut env_map);
        ensure_non_interactive_pager(&mut env_map);
        inherit_path_env(&mut env_map);
        inject_git_safe_directory(&mut env_map, cwd);
        // Use a temp-based log dir that the sandbox user can write.
        let sandbox_base = rejentt_home.join(".sandbox");
        ensure_rejentt_home_exists(&sandbox_base)?;

        let logs_base_dir: Option<&Path> = Some(sandbox_base.as_path());
        log_start(&command, logs_base_dir);
        let sandbox_creds = require_logon_sandbox_creds(
            &permissions,
            cwd,
            &env_map,
            rejentt_home,
            read_roots_override,
            read_roots_include_platform_defaults,
            write_roots_override,
            &deny_read_paths_override,
            &deny_write_paths_override,
            proxy_enforced,
            crate::WindowsSandboxProxySettingsMode::Reconcile,
        )?;
        // Build capability SID for ACL grants.
        let caps = load_or_create_cap_sids(rejentt_home)?;
        let (sid_for_null, cap_sids) = if permissions.uses_write_capabilities_for_cwd(cwd, &env_map)
        {
            let write_roots = effective_write_roots_for_permissions(
                &permissions,
                cwd,
                &env_map,
                rejentt_home,
                write_roots_override,
            );
            let cap_sids = write_roots
                .iter()
                .map(|root| workspace_write_cap_sid_for_root(rejentt_home, cwd, root))
                .collect::<Result<Vec<_>>>()?;
            if cap_sids.is_empty() {
                return Err(anyhow::anyhow!(
                    "workspace-write sandbox has no writable root capability SIDs"
                )
                .into());
            }
            (LocalSid::from_string(&cap_sids[0])?, cap_sids)
        } else {
            let sid = LocalSid::from_string(&caps.readonly)?;
            (sid, vec![caps.readonly])
        };

        (|| -> std::result::Result<_, super::ElevatedSandboxCaptureError> {
            let desktop_policy = crate::desktop::DesktopPolicy::elevated(
                crate::setup::SandboxSetupRequest {
                    permissions: &permissions,
                    command_cwd: cwd,
                    env_map: &env_map,
                    rejentt_home,
                    proxy_enforced,
                },
                crate::setup::SetupRootOverrides {
                    read_roots: read_roots_override.map(<[PathBuf]>::to_vec),
                    read_roots_include_platform_defaults,
                    write_roots: write_roots_override.map(<[PathBuf]>::to_vec),
                    deny_read_paths: Some(deny_read_paths_override.clone()),
                    deny_write_paths: Some(deny_write_paths_override.clone()),
                },
                &cap_sids,
                network_proxy_restricting_sid.as_deref(),
            )?;
            let spawn_request = SpawnRequest {
                command: command.clone(),
                cwd: cwd.to_path_buf(),
                env: env_map.clone(),
                permission_profile: permission_profile.clone(),
                workspace_roots: workspace_roots.to_vec(),
                rejentt_home: sandbox_base.clone(),
                real_rejentt_home: rejentt_home.to_path_buf(),
                cap_sids,
                network_proxy_restricting_sid,
                timeout_ms,
                tty,
                stdin_open: tty,
                terminate_descendants_on_exit: true,
                private_desktop_name: None,
            };
            let program = spawn_request
                .command
                .first()
                .ok_or_else(|| anyhow::anyhow!("Windows sandbox command is empty"))?;
            let mut payload_command = Command::new(program);
            payload_command
                .args(spawn_request.command.iter().skip(1))
                .current_dir(cwd)
                .env_clear()
                .envs(&spawn_request.env);
            let captured_rejentt_home = rejentt_home.to_path_buf();
            let captured_cwd = cwd.to_path_buf();
            let captured_sandbox_base = sandbox_base.clone();
            let captured_permissions = permissions.clone();
            let captured_env_map = env_map.clone();
            let captured_read_roots = read_roots_override.map(<[PathBuf]>::to_vec);
            let captured_read_roots_include_platform_defaults =
                read_roots_include_platform_defaults;
            let captured_write_roots = write_roots_override.map(<[PathBuf]>::to_vec);
            let captured_deny_read_paths = deny_read_paths_override.clone();
            let captured_deny_write_paths = deny_write_paths_override.clone();
            let captured_desktop_policy = desktop_policy.clone();
            let captured_null_device_sid = sid_for_null;
            let spawn_action: super::ElevatedSandboxSpawnAction = Box::new(move |_command| {
                // This machine-wide kernel-object ACL adjustment belongs after Rejentt has
                // authorized the exact payload and immediately before the runner launch.
                unsafe { allow_null_device(captured_null_device_sid.as_ptr()) };
                let logs_base_dir: Option<&Path> = Some(captured_sandbox_base.as_path());
                retry_runner_spawn_once(
                    sandbox_creds,
                    &spawn_request.command,
                    |sandbox_creds| {
                        spawn_runner_transport(
                            &captured_rejentt_home,
                            &captured_cwd,
                            &sandbox_creds,
                            logs_base_dir,
                            spawn_request.clone(),
                            Some(&captured_desktop_policy),
                        )
                    },
                    || {
                        refresh_logon_sandbox_creds(
                            &captured_permissions,
                            &captured_cwd,
                            &captured_env_map,
                            &captured_rejentt_home,
                            captured_read_roots.as_deref(),
                            captured_read_roots_include_platform_defaults,
                            captured_write_roots.as_deref(),
                            &captured_deny_read_paths,
                            &captured_deny_write_paths,
                            proxy_enforced,
                            crate::WindowsSandboxProxySettingsMode::Reconcile,
                        )
                    },
                )
                .map_err(|error| match error
                    .downcast::<crate::runner_client::RunnerLaunchUncertain>(
                ) {
                    Ok(uncertain) => io::Error::other(uncertain),
                    Err(error) => io::Error::other(format!("{error:#}")),
                })
            });
            let transport = match spawn_gate(payload_command, spawn_action) {
                Ok(transport) => transport,
                Err(super::ElevatedSandboxSpawnGateError::Denied) => {
                    return Err(super::ElevatedSandboxCaptureError::Denied);
                }
                Err(super::ElevatedSandboxSpawnGateError::Spawn(error)) => {
                    if error.get_ref().is_some_and(|cause| {
                        cause.is::<crate::runner_client::RunnerLaunchUncertain>()
                    }) {
                        return Err(super::ElevatedSandboxCaptureError::OutcomeUnknown {
                            message: error.to_string(),
                            cleanup_confirmed: false,
                        });
                    }
                    return Err(super::ElevatedSandboxCaptureError::Failed(error.into()));
                }
            };
            let (pipe_write, mut pipe_read, runner_process) = transport.into_files();
            let stop_requested = Arc::new(AtomicBool::new(false));
            let stop_for_cancel = Arc::clone(&stop_requested);
            let user_cancellation = cancellation.clone();
            let cancellation_token = crate::WindowsSandboxCancellationToken::new(move || {
                stop_for_cancel.load(Ordering::SeqCst)
                    || user_cancellation
                        .as_ref()
                        .is_some_and(crate::WindowsSandboxCancellationToken::is_cancelled)
            });
            let (cancel_handle, done) = match spawn_cancel_writer(&pipe_write, cancellation_token) {
                Ok(writer) => writer,
                Err(error) => {
                    // SpawnReady has already arrived. A supervisor failure here can
                    // follow payload effects, so shut it down and preserve that uncertainty.
                    return Err(stop_failed_capture(
                        pipe_write,
                        pipe_read,
                        runner_process,
                        error.context("start Windows sandbox cancellation monitoring"),
                    ));
                }
            };

            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut retained_output_bytes = 0usize;
            let mut truncated = false;
            let mut observer_stopped = false;
            let mut observer_panicked = false;
            // `spawn_runner_transport` returns only after it has consumed the runner's
            // `SpawnReady` acknowledgement. The transport therefore proves the sandbox
            // payload has started; waiting for a second acknowledgement would misreport a
            // successful launch as a setup failure after receiving payload output.
            let sandbox_started = true;
            let result = loop {
                let msg = match read_frame(&mut pipe_read) {
                    Ok(Some(msg)) => msg,
                    Ok(None) => break Err(anyhow::anyhow!("runner pipe closed before exit")),
                    Err(err) => break Err(err),
                };
                match msg.message {
                    Message::SpawnReady { .. } => {}
                    Message::Output { payload } => match decode_bytes(&payload.data_b64) {
                        Ok(bytes) => {
                            let available =
                                output_limit_bytes.saturating_sub(retained_output_bytes);
                            let retained = bytes.len().min(available);
                            truncated |= retained < bytes.len();
                            if retained > 0 {
                                let capture_stream = match payload.stream {
                                    OutputStream::Stdout => {
                                        stdout.extend_from_slice(&bytes[..retained]);
                                        super::CaptureOutputStream::Stdout
                                    }
                                    OutputStream::Stderr => {
                                        stderr.extend_from_slice(&bytes[..retained]);
                                        super::CaptureOutputStream::Stderr
                                    }
                                };
                                retained_output_bytes += retained;
                                if let Some(observer) = output_observer.as_deref_mut() {
                                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                        || observer(capture_stream, &bytes[..retained]),
                                    )) {
                                        Ok(std::ops::ControlFlow::Continue(())) => {}
                                        Ok(std::ops::ControlFlow::Break(())) => {
                                            observer_stopped = true;
                                            output_observer = None;
                                            stop_requested.store(true, Ordering::SeqCst);
                                        }
                                        Err(_) => {
                                            observer_stopped = true;
                                            observer_panicked = true;
                                            output_observer = None;
                                            stop_requested.store(true, Ordering::SeqCst);
                                        }
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            break Err(err);
                        }
                    },
                    Message::Exit { payload } => {
                        break Ok((
                            payload.exit_code,
                            payload.timed_out,
                            payload.process_tree_stopped,
                        ));
                    }
                    Message::Error { payload } => {
                        break Err(anyhow::anyhow!("runner error: {}", payload.message));
                    }
                    other => {
                        break Err(anyhow::anyhow!(
                            "unexpected runner message during capture: {other:?}"
                        ));
                    }
                }
            };
            done.store(true, Ordering::SeqCst);
            cancel_handle.thread().unpark();
            let _ = cancel_handle.join();
            let (exit_code, timed_out, process_tree_stopped) = match result {
                Ok(result) => result,
                Err(error) => {
                    return Err(stop_failed_capture(
                        pipe_write,
                        pipe_read,
                        runner_process,
                        error,
                    ));
                }
            };
            drop(pipe_write);
            drop(pipe_read);
            let runner_stopped = crate::runner_client::stop_runner_process(&runner_process);
            drop(runner_process);
            let runner_stopped_gracefully = matches!(runner_stopped, Ok(true));

            if exit_code == 0 {
                log_success(&command, logs_base_dir);
            } else {
                log_failure(&command, &format!("exit code {exit_code}"), logs_base_dir);
            }

            Ok(ElevatedSandboxCaptureResult {
                sandbox_started,
                exit_code,
                stdout,
                stderr,
                timed_out,
                cancelled: cancellation
                    .as_ref()
                    .is_some_and(crate::WindowsSandboxCancellationToken::is_cancelled)
                    || observer_stopped,
                output_bytes: retained_output_bytes,
                output_limit_bytes,
                truncated,
                observer_stopped,
                observer_panicked,
                runner_stopped_gracefully,
                cleanup_confirmed: process_tree_stopped && runner_stopped_gracefully,
            })
        })()
    }
}

#[cfg(target_os = "windows")]
pub use windows_impl::run_windows_sandbox_capture_for_permission_profile;

#[cfg(not(target_os = "windows"))]
mod stub {
    use super::ElevatedSandboxCaptureError;
    use super::ElevatedSandboxCaptureResult;
    use super::ElevatedSandboxProfileCaptureRequest;

    /// Stub implementation for non-Windows targets; sandboxing only works on Windows.
    #[allow(clippy::too_many_arguments)]
    pub fn run_windows_sandbox_capture_for_permission_profile(
        _request: ElevatedSandboxProfileCaptureRequest<'_>,
    ) -> std::result::Result<ElevatedSandboxCaptureResult, ElevatedSandboxCaptureError> {
        Err(ElevatedSandboxCaptureError::Failed(anyhow::anyhow!(
            "Windows sandbox is only available on Windows"
        )))
    }
}

#[cfg(not(target_os = "windows"))]
pub use stub::run_windows_sandbox_capture_for_permission_profile;
