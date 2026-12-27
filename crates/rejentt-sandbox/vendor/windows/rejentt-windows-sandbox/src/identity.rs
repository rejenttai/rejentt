// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
use crate::SandboxRuntimeAccount;
use crate::WindowsSandboxProvisioningOutcome;
use crate::WindowsSandboxProvisioningSettings;
use crate::WindowsSandboxProxyListeners;
use crate::dpapi;
use crate::logging::debug_log;
use crate::resolved_permissions::ResolvedWindowsSandboxPermissions;
use crate::setup::OFFLINE_USERNAME;
use crate::setup::ONLINE_USERNAME;
use crate::setup::OfflineProxySettings;
use crate::setup::SandboxNetworkIdentity;
use crate::setup::SandboxSetupRequest;
use crate::setup::SandboxUserRecord;
use crate::setup::SandboxUsersFile;
use crate::setup::SetupMarker;
use crate::setup::offline_proxy_settings_from_env;
use crate::setup::run_elevated_setup_with_proxy_settings;
use crate::setup::run_setup_refresh_inner;
use crate::setup::sandbox_users_path;
use crate::setup::setup_marker_path;
use crate::winutil::local_user_flags;
use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use anyhow::ensure;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::windows::io::FromRawHandle;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::ERROR_LOGON_FAILURE;
use windows_sys::Win32::Foundation::ERROR_PASSWORD_EXPIRED;
use windows_sys::Win32::Foundation::ERROR_PASSWORD_MUST_CHANGE;
use windows_sys::Win32::NetworkManagement::NetManagement::UF_ACCOUNTDISABLE;
use windows_sys::Win32::NetworkManagement::NetManagement::UF_PASSWORD_EXPIRED;
use windows_sys::Win32::Security::LOGON32_LOGON_INTERACTIVE;
use windows_sys::Win32::Security::LOGON32_PROVIDER_DEFAULT;
use windows_sys::Win32::Security::LogonUserW;

#[cfg(test)]
#[path = "identity_integration_tests.rs"]
mod integration_tests;

#[derive(Debug, Clone)]
struct SandboxIdentity {
    username: String,
    password: String,
}

#[derive(Debug, Clone)]
pub struct SandboxCreds {
    pub username: String,
    pub password: String,
}

/// Windows rejected the stored sandbox password; credential-file and policy errors are distinct.
#[derive(Debug)]
pub struct SandboxAccountCredentialMismatch;

impl std::fmt::Display for SandboxAccountCredentialMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Windows rejected the stored sandbox account password")
    }
}

impl std::error::Error for SandboxAccountCredentialMismatch {}

/// Returns true when the on-disk setup artifacts exist and match the current
/// setup version.
///
/// This is a coarse readiness check; `require_logon_sandbox_creds` performs the
/// additional runtime validation for offline firewall settings.
pub fn sandbox_setup_is_complete(rejentt_home: &Path) -> bool {
    let marker_ok =
        matches!(load_marker(rejentt_home), Ok(Some(marker)) if marker.version_matches());
    if !marker_ok {
        return false;
    }
    if crate::registered_core_requested()
        && !crate::app_package::registered_setup_is_ready(rejentt_home).unwrap_or(false)
    {
        return false;
    }
    matches!(load_users(rejentt_home), Ok(Some(users)) if users.version_matches())
}

/// Returns true when setup artifacts and provisioned network settings match.
pub fn sandbox_setup_is_complete_with_settings(
    rejentt_home: &Path,
    settings: &crate::WindowsSandboxProvisioningSettings,
) -> bool {
    let Ok(Some(mut marker)) = load_marker(rejentt_home) else {
        return false;
    };

    marker.proxy_ports.sort_unstable();
    let mut proxy_ports = settings.proxy_ports.clone();
    proxy_ports.sort_unstable();
    marker.version_matches()
        && !marker.strict_managed_client
        && marker.proxy_ports == proxy_ports
        && marker.allow_local_binding == settings.allow_local_binding
        && matches!(load_users(rejentt_home), Ok(Some(users)) if users.version_matches())
}

fn load_marker(rejentt_home: &Path) -> Result<Option<SetupMarker>> {
    let path = setup_marker_path(rejentt_home);
    let marker = match fs::read_to_string(&path) {
        Ok(contents) => match serde_json::from_str::<SetupMarker>(&contents) {
            Ok(m) => Some(m),
            Err(err) => {
                debug_log(
                    &format!("sandbox setup marker parse failed: {err}"),
                    Some(rejentt_home),
                );
                None
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            debug_log(
                &format!("sandbox setup marker read failed: {err}"),
                Some(rejentt_home),
            );
            None
        }
    };
    Ok(marker)
}

fn load_users(rejentt_home: &Path) -> Result<Option<SandboxUsersFile>> {
    let path = sandbox_users_path(rejentt_home);
    let file = match fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            debug_log(
                &format!("sandbox users read failed: {err}"),
                Some(rejentt_home),
            );
            return Ok(None);
        }
    };
    match serde_json::from_str::<SandboxUsersFile>(&file) {
        Ok(users) => Ok(Some(users)),
        Err(err) => {
            debug_log(
                &format!("sandbox users parse failed: {err}"),
                Some(rejentt_home),
            );
            Ok(None)
        }
    }
}

fn remove_sandbox_users_file(rejentt_home: &Path, reason: &str) -> Result<()> {
    let path = sandbox_users_path(rejentt_home);
    debug_log(
        &format!("{reason}; deleting {}", path.display()),
        Some(rejentt_home),
    );
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("delete {}", path.display())),
    }
}

fn decode_password(record: &SandboxUserRecord) -> Result<String> {
    let blob = BASE64_STANDARD
        .decode(record.password.as_bytes())
        .context("base64 decode password")?;
    let decrypted = dpapi::unprotect(&blob)?;
    let pwd = String::from_utf8(decrypted).context("sandbox password not utf-8")?;
    Ok(pwd)
}

/// Opens a token for one existing managed account without provisioning or changing it.
/// The caller must keep the authenticated credential directory pinned and verify
/// the token's recorded SID, group membership, and non-administrator status.
pub fn logon_existing_sandbox_account(
    rejentt_home: &Path,
    account: SandboxRuntimeAccount,
) -> Result<OwnedHandle> {
    // Unlike the ordinary app-side readers, this service recovery path must
    // never create diagnostic files beneath an owner-controlled directory.
    let marker: SetupMarker = serde_json::from_slice(
        &fs::read(setup_marker_path(rejentt_home)).context("read sandbox setup marker")?,
    )
    .context("parse sandbox setup marker")?;
    ensure!(
        marker.version_matches(),
        "sandbox setup marker is missing or incompatible"
    );
    let users: SandboxUsersFile = serde_json::from_slice(
        &fs::read(sandbox_users_path(rejentt_home)).context("read sandbox accounts")?,
    )
    .context("parse sandbox accounts")?;
    ensure!(users.version_matches(), "sandbox accounts are incompatible");
    let record = match account {
        SandboxRuntimeAccount::Offline => users.offline,
        SandboxRuntimeAccount::Online => users.online,
    };
    ensure!(
        record.username.eq_ignore_ascii_case(account.username()),
        "sandbox account record does not match the managed account"
    );
    let password = crate::to_wide(decode_password(&record)?);
    let mut token = std::ptr::null_mut();
    if unsafe {
        LogonUserW(
            crate::to_wide(account.username()).as_ptr(),
            crate::to_wide(".").as_ptr(),
            password.as_ptr(),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    } == 0
    {
        return Err(account_logon_error(io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(token as _) })
}

fn account_logon_error(error: io::Error) -> anyhow::Error {
    let bad_password = matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_LOGON_FAILURE | ERROR_PASSWORD_EXPIRED | ERROR_PASSWORD_MUST_CHANGE)
    );
    let error = anyhow::Error::new(error);
    if bad_password {
        error.context(SandboxAccountCredentialMismatch)
    } else {
        error.context("log on existing sandbox account")
    }
}

fn select_identity(
    network_identity: SandboxNetworkIdentity,
    rejentt_home: &Path,
) -> Result<Option<SandboxIdentity>> {
    let _marker = match load_marker(rejentt_home)? {
        Some(m) if m.version_matches() => m,
        _ => return Ok(None),
    };
    let users = match load_users(rejentt_home)? {
        Some(u) if u.version_matches() => u,
        _ => return Ok(None),
    };
    let chosen = match network_identity {
        SandboxNetworkIdentity::Offline => users.offline,
        SandboxNetworkIdentity::Online => users.online,
    };
    let password = decode_password(&chosen)?;
    Ok(Some(SandboxIdentity {
        username: chosen.username,
        password,
    }))
}

pub(crate) struct SandboxAccountAdmission {
    mode: crate::WindowsSandboxProxySettingsMode,
    #[cfg(feature = "managed-proxy-host-fixture")]
    preprovisioned: Option<OfflineProxySettings>,
}

impl SandboxAccountAdmission {
    pub(crate) fn automatic(mode: crate::WindowsSandboxProxySettingsMode) -> Self {
        Self {
            mode,
            #[cfg(feature = "managed-proxy-host-fixture")]
            preprovisioned: None,
        }
    }

    #[cfg(feature = "managed-proxy-host-fixture")]
    pub(crate) fn preprovisioned_managed(settings: OfflineProxySettings) -> Self {
        Self {
            mode: crate::WindowsSandboxProxySettingsMode::Preserve,
            preprovisioned: Some(settings),
        }
    }

    pub(crate) fn mode(&self) -> crate::WindowsSandboxProxySettingsMode {
        self.mode
    }

    pub(crate) fn is_preprovisioned_managed(&self) -> bool {
        #[cfg(feature = "managed-proxy-host-fixture")]
        {
            self.preprovisioned.is_some()
        }
        #[cfg(not(feature = "managed-proxy-host-fixture"))]
        {
            false
        }
    }

    pub(crate) fn allows_credential_refresh(&self) -> bool {
        !self.is_preprovisioned_managed()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn require_logon_sandbox_creds(
    permissions: &ResolvedWindowsSandboxPermissions,
    command_cwd: &Path,
    env_map: &HashMap<String, String>,
    rejentt_home: &Path,
    read_roots_override: Option<&[PathBuf]>,
    read_roots_include_platform_defaults: bool,
    write_roots_override: Option<&[PathBuf]>,
    deny_read_paths_override: &[PathBuf],
    deny_write_paths_override: &[PathBuf],
    proxy_enforced: bool,
    proxy_settings_mode: crate::WindowsSandboxProxySettingsMode,
) -> Result<SandboxCreds> {
    require_logon_sandbox_creds_with_admission(
        permissions,
        command_cwd,
        env_map,
        rejentt_home,
        read_roots_override,
        read_roots_include_platform_defaults,
        write_roots_override,
        deny_read_paths_override,
        deny_write_paths_override,
        proxy_enforced,
        SandboxAccountAdmission::automatic(proxy_settings_mode),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn require_logon_sandbox_creds_with_admission(
    permissions: &ResolvedWindowsSandboxPermissions,
    command_cwd: &Path,
    env_map: &HashMap<String, String>,
    rejentt_home: &Path,
    read_roots_override: Option<&[PathBuf]>,
    read_roots_include_platform_defaults: bool,
    write_roots_override: Option<&[PathBuf]>,
    deny_read_paths_override: &[PathBuf],
    deny_write_paths_override: &[PathBuf],
    proxy_enforced: bool,
    admission: SandboxAccountAdmission,
) -> Result<SandboxCreds> {
    ensure!(
        proxy_enforced == admission.is_preprovisioned_managed(),
        "managed Windows launch requires the owned preprovisioned admission path"
    );
    let runtime = crate::setup::current_setup_runtime();
    let request = SandboxSetupRequest {
        permissions,
        command_cwd,
        env_map,
        rejentt_home,
        proxy_enforced,
    };
    #[cfg(feature = "managed-proxy-host-fixture")]
    let (creds, offline_proxy_settings) = if let Some(settings) = admission.preprovisioned {
        let creds = require_preprovisioned_managed_account_with_checks(
            &request,
            &settings,
            local_user_flags,
            |home| {
                crate::registered_core_requested()
                    && !crate::app_package::registered_setup_is_ready(home).unwrap_or(false)
            },
        )?;
        (creds, settings)
    } else {
        require_sandbox_account(&request, admission.mode)?
    };
    #[cfg(not(feature = "managed-proxy-host-fixture"))]
    let (creds, offline_proxy_settings) = require_sandbox_account(&request, admission.mode)?;
    run_setup_refresh_inner(
        request,
        crate::setup::SetupRootOverrides {
            read_roots: read_roots_override.map(<[PathBuf]>::to_vec),
            read_roots_include_platform_defaults,
            write_roots: write_roots_override.map(<[PathBuf]>::to_vec),
            deny_read_paths: Some(deny_read_paths_override.to_vec()),
            deny_write_paths: Some(deny_write_paths_override.to_vec()),
        },
        read_roots_override.unwrap_or_default(),
        Some(&offline_proxy_settings),
        runtime,
    )?;
    Ok(creds)
}

/// Ensures the selected account is ready; launchers must refresh filesystem ACLs separately.
pub(crate) fn require_sandbox_account(
    request: &SandboxSetupRequest<'_>,
    proxy_settings_mode: crate::WindowsSandboxProxySettingsMode,
) -> Result<(SandboxCreds, OfflineProxySettings)> {
    require_sandbox_account_with_setup(
        request,
        proxy_settings_mode,
        run_automatic_setup,
        local_user_flags,
        |home| {
            crate::registered_core_requested()
                && !crate::app_package::registered_setup_is_ready(home).unwrap_or(false)
        },
    )
}

// Staged client-only managed ingress qualification for the existing token
// adapter. The pinned Codex Windows path uses the offline account, exact proxy
// ports and restricting SID. Rejentt also requires pre-existing exact setup:
// do not provision, repair, or broaden local binding to admit a managed route.
// Only tests call this stage until the host holds the route and provisioning
// exclusion through the actual native launch and cleanup.
#[cfg(any(test, feature = "managed-proxy-host-fixture"))]
pub(crate) fn require_preprovisioned_managed_account_with_checks(
    request: &SandboxSetupRequest<'_>,
    expected: &OfflineProxySettings,
    read_local_user_flags: impl Fn(&str) -> Result<Option<u32>>,
    registration_required: impl Fn(&Path) -> bool,
) -> Result<SandboxCreds> {
    ensure!(
        request.proxy_enforced
            && SandboxNetworkIdentity::from_permissions(
                request.permissions,
                request.proxy_enforced
            ) == SandboxNetworkIdentity::Offline,
        "managed proxy requires the offline sandbox identity"
    );
    // Typed host settings are the authority; environment-derived values are a
    // consistency check, never an additional grant. Require exact canonical,
    // client-only nonzero listener ports.
    ensure!(
        !expected.allow_local_binding
            && !expected.proxy_ports.is_empty()
            && expected.proxy_ports.iter().all(|port| *port != 0)
            && expected
                .proxy_ports
                .windows(2)
                .all(|ports| ports[0] < ports[1])
            && offline_proxy_settings_from_env(request.env_map, SandboxNetworkIdentity::Offline)
                == *expected,
        "managed proxy settings do not match the authorized client-only route"
    );
    // Read without setup, repair, logging, or creating any marker. This is a
    // snapshot check; production must also exclude concurrent provisioning.
    let marker: SetupMarker = serde_json::from_slice(
        &fs::read(setup_marker_path(request.rejentt_home)).context("read sandbox setup marker")?,
    )
    .context("parse sandbox setup marker")?;
    let users: SandboxUsersFile = serde_json::from_slice(
        &fs::read(sandbox_users_path(request.rejentt_home)).context("read sandbox accounts")?,
    )
    .context("parse sandbox accounts")?;
    ensure!(
        marker.version_matches()
            && users.version_matches()
            && marker.strict_managed_client
            && marker
                .offline_username
                .eq_ignore_ascii_case(OFFLINE_USERNAME)
            && marker.online_username.eq_ignore_ascii_case(ONLINE_USERNAME)
            && users
                .offline
                .username
                .eq_ignore_ascii_case(OFFLINE_USERNAME)
            && users.online.username.eq_ignore_ascii_case(ONLINE_USERNAME)
            && marker.offline_proxy_settings() == *expected,
        "managed proxy sandbox setup differs from authorized route"
    );
    ensure!(
        !registration_required(request.rejentt_home),
        "managed proxy requires current sandbox registration"
    );
    for username in [OFFLINE_USERNAME, ONLINE_USERNAME] {
        ensure!(
            read_local_user_flags(username)?
                .is_some_and(|flags| flags & (UF_ACCOUNTDISABLE | UF_PASSWORD_EXPIRED) == 0),
            "managed proxy requires existing ready sandbox accounts"
        );
    }
    Ok(SandboxCreds {
        username: users.offline.username.clone(),
        password: decode_password(&users.offline)?,
    })
}

fn require_sandbox_account_with_setup(
    request: &SandboxSetupRequest<'_>,
    proxy_settings_mode: crate::WindowsSandboxProxySettingsMode,
    run_full_setup: impl FnOnce(SandboxSetupRequest<'_>, &OfflineProxySettings) -> Result<()>,
    read_local_user_flags: impl Fn(&str) -> Result<Option<u32>>,
    registration_required: impl Fn(&Path) -> bool,
) -> Result<(SandboxCreds, OfflineProxySettings)> {
    let &SandboxSetupRequest {
        permissions,
        command_cwd,
        env_map,
        rejentt_home,
        proxy_enforced,
    } = request;
    let sandbox_dir = crate::setup::sandbox_dir(rejentt_home);
    let network_identity = SandboxNetworkIdentity::from_permissions(permissions, proxy_enforced);
    let marker = load_marker(rejentt_home)?;
    ensure!(
        !marker
            .as_ref()
            .is_some_and(|marker| marker.strict_managed_client),
        "managed client account is reserved for its host-owned preprovisioned route"
    );
    let desired_offline_proxy_settings = desired_offline_proxy_settings(
        marker.as_ref(),
        proxy_settings_mode,
        env_map,
        network_identity,
    );
    let mut setup_reason: Option<String> = None;

    let mut identity = match marker {
        Some(marker) if marker.version_matches() => {
            if let Some(reason) =
                marker.request_mismatch_reason(network_identity, &desired_offline_proxy_settings)
            {
                setup_reason = Some(reason);
                None
            } else {
                let selected = select_identity(network_identity, rejentt_home)?;
                if selected.is_none() {
                    setup_reason = Some(
                        "sandbox users missing or incompatible with marker version".to_string(),
                    );
                }
                selected
            }
        }
        _ => {
            setup_reason = Some("sandbox setup marker missing or incompatible".to_string());
            None
        }
    };

    if identity.is_some() {
        // Cleanup may also have removed the group, so repair missing or disabled accounts before ACL
        // refresh can fail. Expired passwords also require full setup, since an ACL refresh
        // cannot rotate the account passwords and update the stored DPAPI credentials.
        for username in [OFFLINE_USERNAME, ONLINE_USERNAME] {
            let needs_repair = match read_local_user_flags(username) {
                Ok(Some(flags)) => flags & (UF_ACCOUNTDISABLE | UF_PASSWORD_EXPIRED) != 0,
                Ok(None) => true,
                Err(_) => false,
            };
            if needs_repair {
                let reason = "sandbox account is missing, disabled, or password expired";
                // Older services trust these credentials as proof of completed setup.
                remove_sandbox_users_file(rejentt_home, reason)?;
                setup_reason = Some(reason.to_string());
                identity = None;
                break;
            }
        }
    }

    if identity.is_some() && registration_required(rejentt_home) {
        setup_reason = Some("protected Core registration is missing or out of date".to_string());
        identity = None;
    }

    if identity.is_none() {
        if let Some(reason) = &setup_reason {
            crate::logging::log_note(
                &format!("sandbox setup required: {reason}"),
                Some(&sandbox_dir),
            );
        } else {
            crate::logging::log_note("sandbox setup required", Some(&sandbox_dir));
        }
        run_full_setup(
            crate::setup::SandboxSetupRequest {
                permissions,
                command_cwd,
                env_map,
                rejentt_home,
                proxy_enforced,
            },
            &desired_offline_proxy_settings,
        )?;
        ensure!(
            !registration_required(rejentt_home),
            "protected Core setup did not publish ready runtime ownership"
        );
        for username in [OFFLINE_USERNAME, ONLINE_USERNAME] {
            if let Ok(Some(flags)) = read_local_user_flags(username) {
                anyhow::ensure!(
                    flags & UF_PASSWORD_EXPIRED == 0,
                    "Windows sandbox account password is still expired after setup"
                );
            }
        }
        identity = select_identity(network_identity, rejentt_home)?;
    }
    let identity = identity.ok_or_else(|| {
        anyhow!(
            "Windows sandbox setup is missing or out of date; rerun the sandbox setup with elevation"
        )
    })?;
    Ok((
        SandboxCreds {
            username: identity.username,
            password: identity.password,
        },
        desired_offline_proxy_settings,
    ))
}

// Automatic setup prefers an installed service regardless of the onboarding feature gate.
// Only an unavailable service may fall back to the UAC helper; service errors propagate.
fn run_automatic_setup(
    request: SandboxSetupRequest<'_>,
    settings: &OfflineProxySettings,
) -> Result<()> {
    let mut listeners = WindowsSandboxProxyListeners::from_proxy_environment(request.env_map);
    // Preserve-mode setup can use saved ports that differ from the current environment.
    listeners
        .http_ports
        .retain(|port| settings.proxy_ports.contains(port));
    listeners
        .socks_ports
        .retain(|port| settings.proxy_ports.contains(port));
    match crate::provision_windows_sandbox_via_service(
        request.rejentt_home,
        WindowsSandboxProvisioningSettings {
            proxy_ports: settings.proxy_ports.clone(),
            allow_local_binding: settings.allow_local_binding,
        },
        listeners,
    )? {
        WindowsSandboxProvisioningOutcome::Provisioned => Ok(()),
        WindowsSandboxProvisioningOutcome::Unavailable => {
            run_elevated_setup_with_proxy_settings(request, settings)
        }
    }
}

fn desired_offline_proxy_settings(
    marker: Option<&SetupMarker>,
    proxy_settings_mode: crate::WindowsSandboxProxySettingsMode,
    env_map: &HashMap<String, String>,
    network_identity: SandboxNetworkIdentity,
) -> crate::setup::OfflineProxySettings {
    match (marker, proxy_settings_mode) {
        (Some(marker), crate::WindowsSandboxProxySettingsMode::Preserve)
            if marker.version_matches() =>
        {
            marker.offline_proxy_settings()
        }
        _ => offline_proxy_settings_from_env(env_map, network_identity),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn refresh_logon_sandbox_creds(
    permissions: &ResolvedWindowsSandboxPermissions,
    command_cwd: &Path,
    env_map: &HashMap<String, String>,
    rejentt_home: &Path,
    read_roots_override: Option<&[PathBuf]>,
    read_roots_include_platform_defaults: bool,
    write_roots_override: Option<&[PathBuf]>,
    deny_read_paths_override: &[PathBuf],
    deny_write_paths_override: &[PathBuf],
    proxy_enforced: bool,
    proxy_settings_mode: crate::WindowsSandboxProxySettingsMode,
) -> Result<SandboxCreds> {
    remove_sandbox_users_file(rejentt_home, "sandbox user login failed")?;
    require_logon_sandbox_creds(
        permissions,
        command_cwd,
        env_map,
        rejentt_home,
        read_roots_override,
        read_roots_include_platform_defaults,
        write_roots_override,
        deny_read_paths_override,
        deny_write_paths_override,
        proxy_enforced,
        proxy_settings_mode,
    )
}

#[cfg(test)]
mod tests {
    use super::desired_offline_proxy_settings;
    use super::remove_sandbox_users_file;
    use crate::WindowsSandboxProxySettingsMode;
    use crate::setup::SandboxNetworkIdentity;
    use crate::setup::SetupMarker;
    use crate::setup::sandbox_users_path;
    use pretty_assertions::assert_eq;
    use std::collections::HashMap;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn remove_sandbox_users_file_deletes_existing_file() {
        let rejentt_home = TempDir::new().expect("tempdir");
        let users_path = sandbox_users_path(rejentt_home.path());
        fs::create_dir_all(users_path.parent().expect("sandbox secrets dir"))
            .expect("create sandbox secrets dir");
        fs::write(&users_path, "users").expect("write users");

        remove_sandbox_users_file(rejentt_home.path(), "stale creds").expect("remove users");
        assert!(!users_path.exists());
    }

    #[test]
    fn remove_sandbox_users_file_ignores_missing_file() {
        let rejentt_home = TempDir::new().expect("tempdir");
        let users_path = sandbox_users_path(rejentt_home.path());

        remove_sandbox_users_file(rejentt_home.path(), "stale creds").expect("remove users");
        assert!(!users_path.exists());
    }

    #[test]
    fn preserving_proxy_settings_uses_the_existing_marker() {
        let marker = SetupMarker {
            version: crate::setup::SETUP_VERSION,
            offline_username: "offline".to_string(),
            online_username: "online".to_string(),
            created_at: None,
            proxy_ports: vec![7890],
            allow_local_binding: true,
            strict_managed_client: false,
        };
        let env_map = HashMap::from([(
            "HTTP_PROXY".to_string(),
            "http://127.0.0.1:8080".to_string(),
        )]);

        assert_eq!(
            desired_offline_proxy_settings(
                Some(&marker),
                WindowsSandboxProxySettingsMode::Preserve,
                &env_map,
                SandboxNetworkIdentity::Offline,
            ),
            marker.offline_proxy_settings()
        );
        assert_eq!(
            desired_offline_proxy_settings(
                Some(&marker),
                WindowsSandboxProxySettingsMode::Reconcile,
                &env_map,
                SandboxNetworkIdentity::Offline,
            )
            .proxy_ports,
            vec![8080]
        );
    }

    #[test]
    fn guardian_preserve_mode_does_not_churn_marker_with_empty_proxy_ports() {
        let marker = SetupMarker {
            version: crate::setup::SETUP_VERSION,
            offline_username: "offline".to_string(),
            online_username: "online".to_string(),
            created_at: None,
            proxy_ports: vec![3128, 8081],
            allow_local_binding: true,
            strict_managed_client: false,
        };
        let env_map = HashMap::new();
        let reconciled = desired_offline_proxy_settings(
            Some(&marker),
            WindowsSandboxProxySettingsMode::Reconcile,
            &env_map,
            SandboxNetworkIdentity::Offline,
        );
        assert_eq!(reconciled.proxy_ports, Vec::<u16>::new());

        let desired = desired_offline_proxy_settings(
            Some(&marker),
            WindowsSandboxProxySettingsMode::Preserve,
            &env_map,
            SandboxNetworkIdentity::Offline,
        );
        assert_eq!(desired, marker.offline_proxy_settings());
        assert_eq!(
            marker.request_mismatch_reason(SandboxNetworkIdentity::Offline, &desired),
            None
        );
    }
}
