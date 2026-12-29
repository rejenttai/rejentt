// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
//! Unified exec session spawner for Windows sandboxing.
//!
//! This module is the thin orchestration layer for Windows unified-exec sessions.
//! Backend-specific mechanics live in sibling modules:
//! - `backends::legacy` adapts the direct restricted-token spawn path into a live session.
//! - `backends::elevated` adapts the elevated command-runner IPC path into the same session API.
//! - `backends::windows_common` holds the small shared Windows backend helpers
//!   used by both.

mod backends;

use crate::identity::SandboxAccountAdmission;
use anyhow::Result;
use anyhow::bail;
use rejentt_absolute_path::AbsolutePathBuf;
use rejentt_pty::SpawnedProcess;
use rejentt_sandbox_permissions::config_types::WindowsSandboxLevel;
use rejentt_sandbox_permissions::models::PermissionProfile;
use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;

/// Fully resolved Windows sandbox session launch request.
///
/// Callers should parse their own input shape first, then use this request to
/// share the elevated-vs-legacy backend selection and session launch path.
// TODO(anp): Reconcile the Windows backend copy with the supplied sandbox
// context (TurnEnvironment::sandbox_context for turns), preserving this launch snapshot.
pub struct WindowsSandboxSessionRequest<'a> {
    pub permission_profile: &'a PermissionProfile,
    pub workspace_roots: &'a [AbsolutePathBuf],
    pub rejentt_home: &'a Path,
    pub command: Vec<String>,
    pub cwd: &'a Path,
    pub env_map: HashMap<String, String>,
    pub windows_sandbox_level: WindowsSandboxLevel,
    pub proxy_enforced: bool,
    pub network_proxy_restricting_sid: Option<String>,
    pub proxy_settings_mode: crate::WindowsSandboxProxySettingsMode,
    pub timeout_ms: Option<u64>,
    pub read_roots_override: Option<&'a [PathBuf]>,
    pub read_roots_include_platform_defaults: bool,
    pub write_roots_override: Option<&'a [PathBuf]>,
    pub deny_read_paths_override: &'a [AbsolutePathBuf],
    pub deny_write_paths_override: &'a [AbsolutePathBuf],
    pub tty: bool,
    pub stdin_open: bool,
    /// Optional host-owned, preconfigured non-breakaway Job for direct
    /// restricted-token creation. Never transmitted to the elevated IPC runner.
    pub required_job: Option<std::sync::Arc<rejentt_pty::JobObject>>,
}

pub async fn spawn_windows_sandbox_session_for_level(
    request: WindowsSandboxSessionRequest<'_>,
) -> Result<SpawnedProcess> {
    spawn_windows_sandbox_session_with_desktop(request, /*private_desktop_name*/ None).await
}

pub(crate) async fn spawn_windows_sandbox_session_with_desktop(
    request: WindowsSandboxSessionRequest<'_>,
    private_desktop_name: Option<String>,
) -> Result<SpawnedProcess> {
    if matches!(request.windows_sandbox_level, WindowsSandboxLevel::Elevated) {
        if request.required_job.is_some() {
            bail!("elevated Windows runner cannot enforce the supplied host Job");
        }
        backends::elevated::spawn_windows_sandbox_session_elevated_for_permission_profile(
            request.permission_profile,
            request.workspace_roots,
            request.rejentt_home,
            request.command,
            request.cwd,
            request.env_map,
            request.proxy_enforced,
            request.network_proxy_restricting_sid,
            SandboxAccountAdmission::automatic(request.proxy_settings_mode),
            request.timeout_ms,
            request.read_roots_override,
            request.read_roots_include_platform_defaults,
            request.write_roots_override,
            request.deny_read_paths_override,
            request.deny_write_paths_override,
            request.tty,
            request.stdin_open,
            private_desktop_name,
        )
        .await
    } else {
        if request.proxy_enforced {
            bail!("managed networking requires the elevated Windows sandbox backend");
        }
        if request.network_proxy_restricting_sid.is_some() {
            bail!("network proxy restricting SID requires the elevated Windows sandbox backend");
        }
        backends::legacy::spawn_windows_sandbox_session_legacy(
            request.permission_profile,
            request.workspace_roots,
            request.rejentt_home,
            request.command,
            request.cwd,
            request.env_map,
            request.timeout_ms,
            request.deny_read_paths_override,
            request.deny_write_paths_override,
            request.tty,
            request.stdin_open,
            private_desktop_name,
            request.required_job,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn spawn_windows_sandbox_session_legacy(
    permission_profile: &PermissionProfile,
    workspace_roots: &[AbsolutePathBuf],
    rejentt_home: &Path,
    command: Vec<String>,
    cwd: &Path,
    env_map: HashMap<String, String>,
    timeout_ms: Option<u64>,
    additional_deny_read_paths: &[AbsolutePathBuf],
    additional_deny_write_paths: &[AbsolutePathBuf],
    tty: bool,
    stdin_open: bool,
) -> Result<SpawnedProcess> {
    backends::legacy::spawn_windows_sandbox_session_legacy(
        permission_profile,
        workspace_roots,
        rejentt_home,
        command,
        cwd,
        env_map,
        timeout_ms,
        additional_deny_read_paths,
        additional_deny_write_paths,
        tty,
        stdin_open,
        /*private_desktop_name*/ None,
        /*required_job*/ None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn spawn_windows_sandbox_session_elevated_for_permission_profile(
    permission_profile: &PermissionProfile,
    workspace_roots: &[AbsolutePathBuf],
    rejentt_home: &Path,
    command: Vec<String>,
    cwd: &Path,
    env_map: HashMap<String, String>,
    proxy_enforced: bool,
    network_proxy_restricting_sid: Option<String>,
    timeout_ms: Option<u64>,
    read_roots_override: Option<&[PathBuf]>,
    read_roots_include_platform_defaults: bool,
    write_roots_override: Option<&[PathBuf]>,
    deny_read_paths_override: &[AbsolutePathBuf],
    deny_write_paths_override: &[AbsolutePathBuf],
    tty: bool,
    stdin_open: bool,
) -> Result<SpawnedProcess> {
    backends::elevated::spawn_windows_sandbox_session_elevated_for_permission_profile(
        permission_profile,
        workspace_roots,
        rejentt_home,
        command,
        cwd,
        env_map,
        proxy_enforced,
        network_proxy_restricting_sid,
        SandboxAccountAdmission::automatic(crate::WindowsSandboxProxySettingsMode::Reconcile),
        timeout_ms,
        read_roots_override,
        read_roots_include_platform_defaults,
        write_roots_override,
        deny_read_paths_override,
        deny_write_paths_override,
        tty,
        stdin_open,
        /*private_desktop_name*/ None,
    )
    .await
}

// Qualification-only entry points. No production caller or runtime mode can
// select these, and the fixture may never provision on a user-controlled host.
#[cfg(feature = "managed-proxy-host-fixture")]
fn managed_host_fixture_paths(home: &Path, cwd: &Path) -> Result<()> {
    anyhow::ensure!(
        std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
            && std::env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted")
            && std::env::var("REJENTT_REAL_SANDBOX").as_deref() == Ok("1")
            && std::env::var("REJENTT_WINDOWS_MANAGED_PROXY_FIXTURE").as_deref() == Ok("1")
            && crate::setup::is_elevated()?
            && !crate::registered_core_requested(),
        "managed proxy qualification requires the explicitly opted-in elevated disposable GitHub runner"
    );
    let runner_temp = PathBuf::from(
        std::env::var_os("RUNNER_TEMP")
            .ok_or_else(|| anyhow::anyhow!("missing runner temp directory"))?,
    );
    let fixture = runner_temp.join("rejentt-native-mxc-sandbox");
    let captured = runner_temp
        .join("rejentt-native-mxc-host-state")
        .join("wfp-policy-before.sha256");
    anyhow::ensure!(
        captured.is_file(),
        "managed proxy qualification requires captured host security state"
    );
    let root = dunce::canonicalize(runner_temp)?;
    let expected_root = root.join("rejentt-native-mxc-sandbox");
    let expected_home = expected_root.join("config").join("rejentt");
    let expected_cwd = expected_root.join("managed-proxy-native");
    anyhow::ensure!(
        dunce::canonicalize(&fixture)? == expected_root
            && dunce::canonicalize(home)? == expected_home
            && dunce::canonicalize(cwd)? == expected_cwd,
        "managed proxy qualification paths do not match the owned native fixture"
    );
    Ok(())
}

#[cfg(feature = "managed-proxy-host-fixture")]
fn managed_host_fixture_settings(
    env_map: &HashMap<String, String>,
    settings: &crate::WindowsSandboxProvisioningSettings,
) -> Result<crate::setup::OfflineProxySettings> {
    let expected = crate::setup::OfflineProxySettings {
        proxy_ports: settings.proxy_ports.clone(),
        allow_local_binding: settings.allow_local_binding,
    };
    anyhow::ensure!(
        !expected.allow_local_binding
            && expected.proxy_ports.len() == 2
            && expected.proxy_ports[0] != 0
            && expected.proxy_ports[0] < expected.proxy_ports[1]
            && crate::setup::offline_proxy_settings_from_env(
                env_map,
                crate::setup::SandboxNetworkIdentity::Offline
            ) == expected,
        "managed proxy qualification requires exact client-only HTTP and SOCKS ports"
    );
    Ok(expected)
}

/// Explicit one-time provisioning for the already-captured disposable CI fixture.
/// Never called implicitly by the managed launch, and not part of product builds.
#[cfg(feature = "managed-proxy-host-fixture")]
pub fn provision_managed_proxy_host_fixture(
    rejentt_home: &Path,
    cwd: &Path,
    env_map: &HashMap<String, String>,
    settings: &crate::WindowsSandboxProvisioningSettings,
) -> Result<()> {
    managed_host_fixture_paths(rejentt_home, cwd)?;
    let expected = managed_host_fixture_settings(env_map, settings)?;
    // Read the original captured policy inventory before explicit setup. Never
    // reconcile filters that already existed before this disposable fixture.
    let state_dir = PathBuf::from(
        std::env::var_os("RUNNER_TEMP").ok_or_else(|| anyhow::anyhow!("runner temp"))?,
    )
    .join("rejentt-native-mxc-host-state");
    let accounts: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(state_dir.join("accounts-before.json"))?)?;
    anyhow::ensure!(
        !accounts.iter().any(|item| item
            .get("Name")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|name| name.eq_ignore_ascii_case(crate::OFFLINE_USERNAME)
                || name.eq_ignore_ascii_case(crate::ONLINE_USERNAME))),
        "pre-existing captured sandbox account prevents disposable provisioning"
    );
    let baseline: Vec<serde_json::Value> = serde_json::from_slice(&std::fs::read(
        state_dir.join("wfp-policy-before.identities.json"),
    )?)?;
    anyhow::ensure!(
        !baseline
            .iter()
            .any(|item| item.get("Owner").and_then(serde_json::Value::as_str) == Some("rejentt")),
        "pre-existing Rejentt WFP state prevents disposable provisioning"
    );
    let rules: Vec<serde_json::Value> = serde_json::from_slice(&std::fs::read(
        state_dir.join("firewall-rules-before.json"),
    )?)?;
    anyhow::ensure!(
        !rules.iter().any(|item| item
            .get("Name")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|name| name.to_ascii_lowercase().starts_with("rejentt_sandbox_"))),
        "pre-existing Rejentt firewall state prevents disposable provisioning"
    );
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        NERR_GroupNotFound, NetApiBufferFree, NetLocalGroupGetInfo,
    };
    let group = crate::to_wide(crate::winutil::SANDBOX_USERS_GROUP);
    let mut group_info = std::ptr::null_mut();
    let group_status =
        unsafe { NetLocalGroupGetInfo(std::ptr::null(), group.as_ptr(), 0, &mut group_info) };
    if !group_info.is_null() {
        unsafe { NetApiBufferFree(group_info.cast()) };
    }
    anyhow::ensure!(
        group_status == NERR_GroupNotFound,
        "sandbox group already exists or its absence could not be confirmed"
    );
    for username in [crate::OFFLINE_USERNAME, crate::ONLINE_USERNAME] {
        anyhow::ensure!(
            crate::local_user_flags(username)?.is_none(),
            "refusing to provision over a pre-existing sandbox account"
        );
    }
    anyhow::ensure!(
        !crate::setup::setup_marker_path(rejentt_home).exists()
            && !crate::setup::sandbox_users_path(rejentt_home).exists(),
        "refusing to provision over pre-existing sandbox credentials"
    );
    let permissions = crate::ResolvedWindowsSandboxPermissions::try_from_permission_profile(
        &PermissionProfile::read_only(),
    )?;
    // Publish ownership of this explicit fixture attempt *before* setup runs:
    // even a partial setup failure requires cleanup, but a refusal above must
    // never authorize deletion of pre-existing machine state.
    use std::io::Write;
    let mut attempt = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(cwd.join(".owned-provisioning-attempt"))?;
    attempt.write_all(b"rejentt-managed-proxy-fixture-v1\n")?;
    attempt.sync_all()?;
    crate::setup::run_elevated_strict_managed_client_setup(
        crate::setup::SandboxSetupRequest {
            permissions: &permissions,
            command_cwd: cwd,
            env_map,
            rejentt_home,
            proxy_enforced: true,
        },
        &expected,
    )?;
    // Native proof: read the committed BFE policy, not just its setup marker.
    // The exact owned policy must pass; different account or port intent must
    // fail for the semantic mismatch without any write or cleanup side effect.
    let verify = crate::setup_provisioning::verify_managed_fixture_live_wfp;
    verify(crate::OFFLINE_USERNAME, &expected.proxy_ports)?;
    for result in [
        verify(crate::ONLINE_USERNAME, &expected.proxy_ports),
        verify(crate::OFFLINE_USERNAME, &[]),
    ] {
        let error = result.expect_err("live WFP readback accepted the wrong fixture policy");
        anyhow::ensure!(
            error.to_string().contains("live WFP conditions differ"),
            "wrong fixture policy did not reach semantic WFP mismatch: {error}"
        );
    }
    verify(crate::OFFLINE_USERNAME, &expected.proxy_ports)?;
    println!(
        "Committed WFP readback: 19 expected filter objects matched; wrong account and port complement denied."
    );
    Ok(())
}

/// Launch the qualification payload with the existing elevated runner but no
/// automatic account setup or repair. The host fixture owns the live proxy
/// route and exact settings, and retains them until confirmed child cleanup.
#[cfg(feature = "managed-proxy-host-fixture")]
pub async fn spawn_preprovisioned_managed_proxy_host_fixture(
    rejentt_home: &Path,
    cwd: &Path,
    command: Vec<String>,
    env_map: HashMap<String, String>,
    settings: &crate::WindowsSandboxProvisioningSettings,
    route_sid: &str,
) -> Result<SpawnedProcess> {
    managed_host_fixture_paths(rejentt_home, cwd)?;
    let expected = managed_host_fixture_settings(&env_map, settings)?;
    anyhow::ensure!(
        std::fs::read(cwd.join(".owned-provisioning-attempt"))?
            == b"rejentt-managed-proxy-fixture-v1\n",
        "qualification requires the owned explicit provisioning attempt"
    );
    let probe = cwd.join("offline-proxy-probe.exe");
    anyhow::ensure!(
        command.len() == 5
            && command[0]
                == probe
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("fixture executable path is not UTF-8"))?
            && command[1..]
                == [
                    "--exact",
                    "offline_managed_proxy::offline_child_payload",
                    "--nocapture",
                    "--test-threads=1"
                ]
            && probe.is_file(),
        "qualification runner accepts only its exact offline probe payload"
    );
    // Revalidate the live filters before each actual fixture launch. This is
    // an evidence snapshot, not a production lease across process lifetime.
    crate::setup_provisioning::verify_managed_fixture_live_wfp(
        crate::OFFLINE_USERNAME,
        &expected.proxy_ports,
    )?;
    // Validate the SID independently of the runner's own parsing. The fixture
    // needs deliberately unregistered SIDs for negative attribution probes.
    crate::LocalSid::from_string(route_sid)?;
    let root = AbsolutePathBuf::from_absolute_path(cwd)?;
    let read_roots = [cwd.to_path_buf()];
    backends::elevated::spawn_windows_sandbox_session_elevated_for_permission_profile(
        &PermissionProfile::read_only(),
        &[root],
        rejentt_home,
        command,
        cwd,
        env_map,
        /*proxy_enforced*/ true,
        Some(route_sid.to_owned()),
        SandboxAccountAdmission::preprovisioned_managed(expected),
        Some(30_000),
        Some(&read_roots),
        /*read_roots_include_platform_defaults*/ true,
        None,
        &[],
        &[],
        /*tty*/ false,
        /*stdin_open*/ false,
        None,
    )
    .await
}

#[cfg(test)]
pub(crate) use backends::windows_common::finish_driver_spawn;
#[cfg(test)]
pub(crate) use backends::windows_common::make_runner_resizer;
#[cfg(test)]
pub(crate) use backends::windows_common::start_runner_pipe_writer;
#[cfg(test)]
pub(crate) use backends::windows_common::start_runner_stdin_writer;

#[cfg(test)]
mod tests;
