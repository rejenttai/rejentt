// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
use super::windows_common::finish_driver_spawn;
use super::windows_common::make_runner_resizer;
use super::windows_common::start_runner_pipe_writer;
use super::windows_common::start_runner_stdin_writer;
use super::windows_common::start_runner_stdout_reader_with_cleanup;
use crate::desktop::DesktopPolicy;
use crate::identity::refresh_logon_sandbox_creds;
use crate::identity::{SandboxAccountAdmission, SandboxCreds};
use crate::ipc_framed::EmptyPayload;
use crate::ipc_framed::FramedMessage;
use crate::ipc_framed::IPC_PROTOCOL_VERSION;
use crate::ipc_framed::Message;
use crate::ipc_framed::SpawnRequest;
use crate::resolved_permissions::ResolvedWindowsSandboxPermissions;
use crate::runner_client::RunnerTransport;
use crate::runner_client::retry_runner_spawn_once;
use crate::runner_client::spawn_runner_transport;
use crate::spawn_prep::prepare_elevated_spawn_context_for_permissions;
use anyhow::Result;
use rejentt_absolute_path::AbsolutePathBuf;
use rejentt_pty::ProcessDriver;
use rejentt_pty::SpawnedProcess;
use rejentt_sandbox_permissions::models::PermissionProfile;
use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;
use tokio::sync::broadcast;
use tokio::sync::mpsc;
use tokio::sync::oneshot;

struct RunnerTransportRequest {
    permissions: ResolvedWindowsSandboxPermissions,
    rejentt_home: PathBuf,
    cwd: PathBuf,
    env_map: HashMap<String, String>,
    logs_base_dir: Option<PathBuf>,
    spawn_request: SpawnRequest,
    read_roots_override: Option<Vec<PathBuf>>,
    read_roots_include_platform_defaults: bool,
    write_roots_override: Option<Vec<PathBuf>>,
    deny_read_paths_override: Vec<PathBuf>,
    deny_write_paths_override: Vec<PathBuf>,
    proxy_enforced: bool,
    proxy_settings_mode: crate::WindowsSandboxProxySettingsMode,
}

fn spawn_runner_transport_with_retry<T>(
    sandbox_creds: SandboxCreds,
    request: &RunnerTransportRequest,
    mut spawn: impl FnMut(&Path, &Path, &SandboxCreds, Option<&Path>, SpawnRequest) -> Result<T>,
    allow_credential_refresh: bool,
    refresh: impl FnOnce(
        &ResolvedWindowsSandboxPermissions,
        &Path,
        &HashMap<String, String>,
        &Path,
        Option<&[PathBuf]>,
        bool,
        Option<&[PathBuf]>,
        &[PathBuf],
        &[PathBuf],
        bool,
        crate::WindowsSandboxProxySettingsMode,
    ) -> Result<SandboxCreds>,
) -> Result<T> {
    retry_runner_spawn_once(
        sandbox_creds,
        &request.spawn_request.command,
        |sandbox_creds| {
            spawn(
                &request.rejentt_home,
                &request.cwd,
                &sandbox_creds,
                request.logs_base_dir.as_deref(),
                request.spawn_request.clone(),
            )
        },
        || {
            anyhow::ensure!(
                allow_credential_refresh,
                "preprovisioned managed runner credentials cannot be refreshed automatically"
            );
            refresh(
                &request.permissions,
                &request.cwd,
                &request.env_map,
                &request.rejentt_home,
                request.read_roots_override.as_deref(),
                request.read_roots_include_platform_defaults,
                request.write_roots_override.as_deref(),
                &request.deny_read_paths_override,
                &request.deny_write_paths_override,
                request.proxy_enforced,
                request.proxy_settings_mode,
            )
        },
    )
}

// Qualification-only composition of the existing preprovisioned admission and
// native runner retry path. It does not create or repair an account, provision
// firewall settings, or expose an alternate production launch API. The caller
// of a future native fixture must hold the actual managed proxy route and
// exclude concurrent provisioning; these checks do not establish either.
#[cfg(test)]
fn spawn_preprovisioned_managed_runner_for_qualification<T>(
    request: &RunnerTransportRequest,
    expected: &crate::setup::OfflineProxySettings,
    expected_sid: &str,
    read_local_user_flags: impl Fn(&str) -> Result<Option<u32>>,
    registration_required: impl Fn(&Path) -> bool,
    spawn: impl FnMut(&Path, &Path, &SandboxCreds, Option<&Path>, SpawnRequest) -> Result<T>,
) -> Result<T> {
    anyhow::ensure!(
        request
            .spawn_request
            .network_proxy_restricting_sid
            .as_deref()
            == Some(expected_sid)
            && !expected_sid.is_empty()
            && request.spawn_request.env == request.env_map
            && request.spawn_request.cwd == request.cwd
            && request.spawn_request.real_rejentt_home == request.rejentt_home,
        "managed runner launch differs from authorized route snapshot"
    );
    // Reuse the runner's native SID parser; a string is not evidence that a
    // route is live, owned by this execution, or authorized by the host.
    let _sid = crate::LocalSid::from_string(expected_sid)?;
    let creds = crate::identity::require_preprovisioned_managed_account_with_checks(
        &crate::setup::SandboxSetupRequest {
            permissions: &request.permissions,
            command_cwd: &request.cwd,
            env_map: &request.env_map,
            rejentt_home: &request.rejentt_home,
            proxy_enforced: request.proxy_enforced,
        },
        expected,
        read_local_user_flags,
        registration_required,
    )?;
    spawn_runner_transport_with_retry(
        creds,
        request,
        spawn,
        false,
        |_, _, _, _, _, _, _, _, _, _, _| {
            panic!("qualification must never call credential refresh")
        },
    )
}

async fn spawn_runner_transport_task(
    sandbox_creds: SandboxCreds,
    request: RunnerTransportRequest,
    allow_credential_refresh: bool,
) -> Result<RunnerTransport> {
    tokio::task::spawn_blocking(move || -> Result<_> {
        let desktop_policy = request
            .spawn_request
            .private_desktop_name
            .is_none()
            .then(|| {
                DesktopPolicy::elevated(
                    crate::setup::SandboxSetupRequest {
                        permissions: &request.permissions,
                        command_cwd: &request.cwd,
                        env_map: &request.env_map,
                        rejentt_home: &request.rejentt_home,
                        proxy_enforced: request.proxy_enforced,
                    },
                    crate::setup::SetupRootOverrides {
                        read_roots: request.read_roots_override.clone(),
                        read_roots_include_platform_defaults: request
                            .read_roots_include_platform_defaults,
                        write_roots: request.write_roots_override.clone(),
                        deny_read_paths: Some(request.deny_read_paths_override.clone()),
                        deny_write_paths: Some(request.deny_write_paths_override.clone()),
                    },
                    &request.spawn_request.cap_sids,
                    request
                        .spawn_request
                        .network_proxy_restricting_sid
                        .as_deref(),
                )
            })
            .transpose()?;
        spawn_runner_transport_with_retry(
            sandbox_creds,
            &request,
            |rejentt_home, cwd, sandbox_creds, log_dir, spawn_request| {
                spawn_runner_transport(
                    rejentt_home,
                    cwd,
                    sandbox_creds,
                    log_dir,
                    spawn_request,
                    desktop_policy.as_ref(),
                )
            },
            allow_credential_refresh,
            refresh_logon_sandbox_creds,
        )
    })
    .await
    .map_err(|err| anyhow::anyhow!("runner handshake task failed: {err}"))?
}

// Both public launch wrappers use automatic admission. A flag or SID
// supplied to either wrapper cannot authorize managed networking.
fn validate_managed_session_admission(
    admission: &SandboxAccountAdmission,
    proxy_enforced: bool,
    restricting_sid: Option<&str>,
) -> Result<()> {
    anyhow::ensure!(
        if admission.is_preprovisioned_managed() {
            proxy_enforced && restricting_sid.is_some_and(|sid| !sid.is_empty())
        } else {
            !proxy_enforced && restricting_sid.is_none()
        },
        "managed Windows launch requires the owned preprovisioned admission path"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_windows_sandbox_session_elevated_for_permission_profile(
    permission_profile: &PermissionProfile,
    workspace_roots: &[AbsolutePathBuf],
    rejentt_home: &Path,
    command: Vec<String>,
    cwd: &Path,
    mut env_map: HashMap<String, String>,
    proxy_enforced: bool,
    network_proxy_restricting_sid: Option<String>,
    admission: SandboxAccountAdmission,
    timeout_ms: Option<u64>,
    read_roots_override: Option<&[PathBuf]>,
    read_roots_include_platform_defaults: bool,
    write_roots_override: Option<&[PathBuf]>,
    deny_read_paths_override: &[AbsolutePathBuf],
    deny_write_paths_override: &[AbsolutePathBuf],
    tty: bool,
    stdin_open: bool,
    private_desktop_name: Option<String>,
) -> Result<SpawnedProcess> {
    validate_managed_session_admission(
        &admission,
        proxy_enforced,
        network_proxy_restricting_sid.as_deref(),
    )?;
    let deny_read_paths_override = deny_read_paths_override
        .iter()
        .map(AbsolutePathBuf::to_path_buf)
        .collect::<Vec<_>>();
    let deny_write_paths_override = deny_write_paths_override
        .iter()
        .map(AbsolutePathBuf::to_path_buf)
        .collect::<Vec<_>>();
    let permissions =
        ResolvedWindowsSandboxPermissions::try_from_permission_profile_for_workspace_roots(
            permission_profile,
            workspace_roots,
        )?;
    let proxy_settings_mode = admission.mode();
    let allow_credential_refresh = admission.allows_credential_refresh();
    let elevated = prepare_elevated_spawn_context_for_permissions(
        permissions.clone(),
        rejentt_home,
        cwd,
        &mut env_map,
        &command,
        read_roots_override,
        read_roots_include_platform_defaults,
        write_roots_override,
        &deny_read_paths_override,
        &deny_write_paths_override,
        proxy_enforced,
        admission,
    )?;

    let sandbox_creds = elevated.sandbox_creds;
    let request = RunnerTransportRequest {
        permissions,
        rejentt_home: rejentt_home.to_path_buf(),
        cwd: cwd.to_path_buf(),
        env_map: env_map.clone(),
        logs_base_dir: elevated.logs_base_dir,
        spawn_request: SpawnRequest {
            command,
            cwd: cwd.to_path_buf(),
            env: env_map,
            permission_profile: permission_profile.clone(),
            workspace_roots: workspace_roots.to_vec(),
            rejentt_home: elevated.sandbox_base,
            real_rejentt_home: rejentt_home.to_path_buf(),
            cap_sids: elevated.cap_sids,
            network_proxy_restricting_sid,
            timeout_ms,
            tty,
            stdin_open,
            terminate_descendants_on_exit: false,
            private_desktop_name,
        },
        read_roots_override: read_roots_override.map(<[PathBuf]>::to_vec),
        read_roots_include_platform_defaults,
        write_roots_override: write_roots_override.map(<[PathBuf]>::to_vec),
        deny_read_paths_override,
        deny_write_paths_override,
        proxy_enforced,
        proxy_settings_mode,
    };
    let transport =
        spawn_runner_transport_task(sandbox_creds, request, allow_credential_refresh).await?;
    let (pipe_write, pipe_read, runner_process) = transport.into_files();

    let (writer_tx, writer_rx) = mpsc::channel::<Vec<u8>>(128);
    let (stdout_tx, stdout_rx) = broadcast::channel::<Vec<u8>>(256);
    let stderr_rx = if tty {
        None
    } else {
        Some(broadcast::channel::<Vec<u8>>(256))
    };
    let (exit_tx, exit_rx) = oneshot::channel::<i32>();

    let outbound_tx = start_runner_pipe_writer(pipe_write);
    let writer_handle = start_runner_stdin_writer(writer_rx, outbound_tx.clone(), tty, stdin_open);
    let termination_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let terminator = {
        let outbound_tx = outbound_tx.clone();
        let termination_requested = std::sync::Arc::clone(&termination_requested);
        Some(Box::new(move || {
            termination_requested.store(true, std::sync::atomic::Ordering::Release);
            let _ = outbound_tx.send(FramedMessage {
                version: IPC_PROTOCOL_VERSION,
                message: Message::Terminate {
                    payload: EmptyPayload::default(),
                },
            });
        }) as Box<dyn FnMut() + Send + Sync>)
    };

    let cleanup_confirmed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    start_runner_stdout_reader_with_cleanup(
        pipe_read,
        stdout_tx,
        stderr_rx.as_ref().map(|(tx, _rx)| tx.clone()),
        exit_tx,
        Some(runner_process),
        std::sync::Arc::clone(&cleanup_confirmed),
        termination_requested,
    );

    let spawned = finish_driver_spawn(
        ProcessDriver {
            writer_tx,
            stdout_rx,
            stderr_rx: stderr_rx.map(|(_tx, rx)| rx),
            exit_rx,
            terminator,
            writer_handle: Some(writer_handle),
            resizer: if tty {
                Some(make_runner_resizer(outbound_tx))
            } else {
                None
            },
            tty,
        },
        stdin_open,
    );
    spawned.session.set_cleanup_confirmation(cleanup_confirmed);
    Ok(spawned)
}

#[cfg(test)]
#[path = "elevated_tests.rs"]
mod tests;
