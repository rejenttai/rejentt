// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
use super::RunnerTransportRequest;
use super::spawn_preprovisioned_managed_runner_for_qualification;
use super::spawn_runner_transport_with_retry;
use crate::WindowsSandboxProxySettingsMode;
use crate::identity::SandboxCreds;
use crate::ipc_framed::ErrorPayload;
use crate::ipc_framed::ErrorStage;
use crate::ipc_framed::SpawnRequest;
use crate::resolved_permissions::ResolvedWindowsSandboxPermissions;
use crate::runner_client::RunnerLogonError;
use crate::runner_client::RunnerStartupError;
use crate::setup::{
    OFFLINE_USERNAME, ONLINE_USERNAME, OfflineProxySettings, SETUP_VERSION, SandboxUserRecord,
    SandboxUsersFile, SetupMarker, sandbox_users_path, setup_marker_path,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use pretty_assertions::assert_eq;
use rejentt_absolute_path::AbsolutePathBuf;
use rejentt_sandbox_permissions::models::PermissionProfile;
use serde_json::Value;
use std::cell::Cell;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use tempfile::tempdir;
use windows_sys::Win32::Foundation::ERROR_LOGON_FAILURE;
use windows_sys::Win32::Foundation::ERROR_NO_SUCH_LOGON_SESSION;
use windows_sys::Win32::Foundation::ERROR_SERVICE_ALREADY_RUNNING;
use windows_sys::Win32::NetworkManagement::NetManagement::UF_NORMAL_ACCOUNT;

#[derive(Debug, Clone, PartialEq, Eq)]
struct SpawnObservation {
    rejentt_home: PathBuf,
    cwd: PathBuf,
    username: String,
    password: String,
    logs_base_dir: Option<PathBuf>,
    spawn_request: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RefreshObservation {
    permissions: ResolvedWindowsSandboxPermissions,
    cwd: PathBuf,
    env_map: HashMap<String, String>,
    rejentt_home: PathBuf,
    read_roots_override: Option<Vec<PathBuf>>,
    read_roots_include_platform_defaults: bool,
    write_roots_override: Option<Vec<PathBuf>>,
    deny_read_paths_override: Vec<PathBuf>,
    deny_write_paths_override: Vec<PathBuf>,
    proxy_enforced: bool,
    proxy_settings_mode: WindowsSandboxProxySettingsMode,
}

fn runner_transport_request() -> RunnerTransportRequest {
    let workspace_root = AbsolutePathBuf::from_absolute_path(PathBuf::from(r"C:\workspace"))
        .expect("absolute workspace root");
    let permission_profile = PermissionProfile::workspace_write();
    let permissions =
        ResolvedWindowsSandboxPermissions::try_from_permission_profile_for_workspace_roots(
            &permission_profile,
            std::slice::from_ref(&workspace_root),
        )
        .expect("resolved permissions");
    let env_map = HashMap::from([
        ("Path".to_string(), r"C:\tools".to_string()),
        (
            "HTTPS_PROXY".to_string(),
            "http://localhost:1234".to_string(),
        ),
    ]);
    RunnerTransportRequest {
        permissions,
        rejentt_home: PathBuf::from(r"C:\Users\codex"),
        cwd: PathBuf::from(r"C:\workspace"),
        env_map: env_map.clone(),
        logs_base_dir: Some(PathBuf::from(r"C:\Users\codex\.sandbox")),
        spawn_request: SpawnRequest {
            command: vec!["pwsh.exe".to_string(), "-NoProfile".to_string()],
            cwd: PathBuf::from(r"C:\workspace"),
            env: env_map,
            permission_profile,
            workspace_roots: vec![workspace_root],
            rejentt_home: PathBuf::from(r"C:\Users\codex\.sandbox"),
            real_rejentt_home: PathBuf::from(r"C:\Users\codex"),
            cap_sids: vec!["S-1-15-3-1024-1".to_string()],
            network_proxy_restricting_sid: Some("S-1-5-21-100-200-300-400".to_string()),
            timeout_ms: Some(5_000),
            tty: true,
            stdin_open: true,
            terminate_descendants_on_exit: false,
            private_desktop_name: None,
        },
        read_roots_override: Some(vec![PathBuf::from(r"C:\workspace\read")]),
        read_roots_include_platform_defaults: true,
        write_roots_override: Some(vec![PathBuf::from(r"C:\workspace\write")]),
        deny_read_paths_override: vec![PathBuf::from(r"C:\secrets")],
        deny_write_paths_override: vec![PathBuf::from(r"C:\workspace\.codex")],
        proxy_enforced: true,
        proxy_settings_mode: WindowsSandboxProxySettingsMode::Preserve,
    }
}

#[test]
fn retry_uses_original_unified_exec_request_and_stops_after_second_failure() {
    let request = runner_transport_request();
    let expected_spawn_request =
        serde_json::to_value(&request.spawn_request).expect("serialize spawn request");
    let expected_refresh = RefreshObservation {
        permissions: request.permissions.clone(),
        cwd: request.cwd.clone(),
        env_map: request.env_map.clone(),
        rejentt_home: request.rejentt_home.clone(),
        read_roots_override: request.read_roots_override.clone(),
        read_roots_include_platform_defaults: true,
        write_roots_override: request.write_roots_override.clone(),
        deny_read_paths_override: request.deny_read_paths_override.clone(),
        deny_write_paths_override: request.deny_write_paths_override.clone(),
        proxy_enforced: true,
        proxy_settings_mode: WindowsSandboxProxySettingsMode::Preserve,
    };
    let spawn_observations = RefCell::new(Vec::new());
    let refresh_observations = RefCell::new(Vec::new());
    let spawn_attempts = Cell::new(0);

    let result = spawn_runner_transport_with_retry(
        SandboxCreds {
            username: "stale".to_string(),
            password: "old".to_string(),
        },
        &request,
        |rejentt_home, cwd, sandbox_creds, logs_base_dir, spawn_request| {
            spawn_observations.borrow_mut().push(SpawnObservation {
                rejentt_home: rejentt_home.to_path_buf(),
                cwd: cwd.to_path_buf(),
                username: sandbox_creds.username.clone(),
                password: sandbox_creds.password.clone(),
                logs_base_dir: logs_base_dir.map(Path::to_path_buf),
                spawn_request: serde_json::to_value(spawn_request)
                    .expect("serialize spawn request"),
            });
            spawn_attempts.set(spawn_attempts.get() + 1);
            Err::<(), _>(anyhow::Error::new(RunnerStartupError::new(ErrorPayload {
                message: format!("spawn attempt {} failed", spawn_attempts.get()),
                stage: ErrorStage::SpawnChild,
                windows_error_code: Some(ERROR_NO_SUCH_LOGON_SESSION),
            })))
        },
        true,
        |permissions,
         cwd,
         env_map,
         rejentt_home,
         read_roots_override,
         read_roots_include_platform_defaults,
         write_roots_override,
         deny_read_paths_override,
         deny_write_paths_override,
         proxy_enforced,
         proxy_settings_mode| {
            refresh_observations.borrow_mut().push(RefreshObservation {
                permissions: permissions.clone(),
                cwd: cwd.to_path_buf(),
                env_map: env_map.clone(),
                rejentt_home: rejentt_home.to_path_buf(),
                read_roots_override: read_roots_override.map(<[PathBuf]>::to_vec),
                read_roots_include_platform_defaults,
                write_roots_override: write_roots_override.map(<[PathBuf]>::to_vec),
                deny_read_paths_override: deny_read_paths_override.to_vec(),
                deny_write_paths_override: deny_write_paths_override.to_vec(),
                proxy_enforced,
                proxy_settings_mode,
            });
            Ok(SandboxCreds {
                username: "refreshed".to_string(),
                password: "new".to_string(),
            })
        },
    );

    let err = result.expect_err("second spawn should fail");
    assert_eq!(
        "runner failed during SpawnChild: spawn attempt 2 failed (Windows error 1312)",
        err.to_string()
    );
    assert_eq!(
        vec![
            SpawnObservation {
                rejentt_home: request.rejentt_home.clone(),
                cwd: request.cwd.clone(),
                username: "stale".to_string(),
                password: "old".to_string(),
                logs_base_dir: request.logs_base_dir.clone(),
                spawn_request: expected_spawn_request.clone(),
            },
            SpawnObservation {
                rejentt_home: request.rejentt_home.clone(),
                cwd: request.cwd.clone(),
                username: "refreshed".to_string(),
                password: "new".to_string(),
                logs_base_dir: request.logs_base_dir,
                spawn_request: expected_spawn_request,
            },
        ],
        *spawn_observations.borrow()
    );
    assert_eq!(vec![expected_refresh], *refresh_observations.borrow());
}

#[test]
fn unified_exec_logon_1056_retries_original_request_and_runs_command_once() {
    let workspace = tempdir().expect("temporary workspace");
    let mut request = runner_transport_request();
    request.cwd = workspace.path().to_path_buf();
    request.spawn_request.cwd = request.cwd.clone();
    request.spawn_request.command = vec![
        std::env::var("COMSPEC").expect("Windows command interpreter"),
        "/d".into(),
        "/c".into(),
        "echo launched>>command-launches.txt".into(),
    ];
    let expected = SpawnObservation {
        rejentt_home: request.rejentt_home.clone(),
        cwd: request.cwd.clone(),
        username: "sandbox".into(),
        password: "unchanged-test-password".into(),
        logs_base_dir: request.logs_base_dir.clone(),
        spawn_request: serde_json::to_value(&request.spawn_request).expect("serialize request"),
    };
    let mut attempts = Vec::new();
    let status = spawn_runner_transport_with_retry(
        SandboxCreds {
            username: expected.username.clone(),
            password: expected.password.clone(),
        },
        &request,
        |rejentt_home, cwd, creds, logs_base_dir, spawn_request| {
            attempts.push(SpawnObservation {
                rejentt_home: rejentt_home.to_path_buf(),
                cwd: cwd.to_path_buf(),
                username: creds.username.clone(),
                password: creds.password.clone(),
                logs_base_dir: logs_base_dir.map(Path::to_path_buf),
                spawn_request: serde_json::to_value(&spawn_request).expect("serialize request"),
            });
            if attempts.len() == 1 {
                return Err(RunnerLogonError {
                    code: ERROR_SERVICE_ALREADY_RUNNING,
                }
                .into());
            }
            Ok(Command::new(&spawn_request.command[0])
                .args(&spawn_request.command[1..])
                .current_dir(&spawn_request.cwd)
                .status()?)
        },
        true,
        |_, _, _, _, _, _, _, _, _, _, _| panic!("1056 must never refresh credentials"),
    )
    .expect("unified exec should recover from runner logon 1056");
    assert!(status.success());
    assert_eq!(attempts, vec![expected.clone(), expected]);
    assert_eq!(
        std::fs::read_to_string(workspace.path().join("command-launches.txt"))
            .expect("read command launch marker"),
        "launched\r\n"
    );
}

#[test]
fn preprovisioned_managed_retry_refuses_account_repair_and_route_drift() -> anyhow::Result<()> {
    let expected = OfflineProxySettings {
        proxy_ports: vec![1234],
        allow_local_binding: false,
    };
    let expected_sid = "S-1-5-21-100-200-300-400";
    for case in [
        "exact",
        "same-creds-retry",
        "logon-failed",
        "child-logon-failed",
        "wrong-sid",
        "missing-sid",
        "wrong-env",
        "broader-marker",
        "legacy-marker",
    ] {
        let home = tempdir()?;
        let mut request = runner_transport_request();
        request.rejentt_home = home.path().to_path_buf();
        request.spawn_request.real_rejentt_home = request.rejentt_home.clone();
        request.spawn_request.rejentt_home = home.path().join(".sandbox");
        let marker = SetupMarker {
            version: SETUP_VERSION,
            offline_username: OFFLINE_USERNAME.into(),
            online_username: ONLINE_USERNAME.into(),
            created_at: None,
            proxy_ports: if case == "broader-marker" {
                vec![1234, 1235]
            } else {
                expected.proxy_ports.clone()
            },
            allow_local_binding: false,
            strict_managed_client: case != "legacy-marker",
        };
        let users = SandboxUsersFile {
            version: SETUP_VERSION,
            offline: SandboxUserRecord {
                username: OFFLINE_USERNAME.into(),
                password: BASE64.encode(crate::dpapi::protect(b"offline-test-password")?),
            },
            online: SandboxUserRecord {
                username: ONLINE_USERNAME.into(),
                password: BASE64.encode(crate::dpapi::protect(b"online-test-password")?),
            },
        };
        let marker_path = setup_marker_path(home.path());
        let users_path = sandbox_users_path(home.path());
        for (path, bytes) in [
            (&marker_path, serde_json::to_vec(&marker)?),
            (&users_path, serde_json::to_vec(&users)?),
        ] {
            std::fs::create_dir_all(path.parent().unwrap())?;
            std::fs::write(path, bytes)?;
        }
        match case {
            "wrong-sid" => {
                request.spawn_request.network_proxy_restricting_sid =
                    Some("S-1-5-21-100-200-300-401".into())
            }
            "missing-sid" => request.spawn_request.network_proxy_restricting_sid = None,
            "wrong-env" => {
                request
                    .spawn_request
                    .env
                    .insert("HTTPS_PROXY".into(), "http://localhost:1235".into());
            }
            _ => {}
        }
        let before = (std::fs::read(&marker_path)?, std::fs::read(&users_path)?);
        let serialized = serde_json::to_value(&request.spawn_request)?;
        let attempts = Cell::new(0);
        let outcome = spawn_preprovisioned_managed_runner_for_qualification(
            &request,
            &expected,
            expected_sid,
            |_| Ok(Some(UF_NORMAL_ACCOUNT)),
            |_| false,
            |_, _, creds, _, spawn_request| {
                attempts.set(attempts.get() + 1);
                assert_eq!(creds.username, OFFLINE_USERNAME);
                assert_eq!(creds.password, "offline-test-password");
                assert_eq!(serde_json::to_value(spawn_request)?, serialized);
                match case {
                    "same-creds-retry" if attempts.get() == 1 => Err(RunnerLogonError {
                        code: ERROR_SERVICE_ALREADY_RUNNING,
                    }
                    .into()),
                    "logon-failed" => Err(RunnerLogonError {
                        code: ERROR_LOGON_FAILURE,
                    }
                    .into()),
                    "child-logon-failed" => Err(RunnerStartupError::new(ErrorPayload {
                        message: "synthetic credential error".into(),
                        stage: ErrorStage::SpawnChild,
                        windows_error_code: Some(ERROR_NO_SUCH_LOGON_SESSION),
                    })
                    .into()),
                    _ => Ok(()),
                }
            },
        );
        match case {
            "exact" => {
                outcome?;
                assert_eq!(attempts.get(), 1);
            }
            "same-creds-retry" => {
                outcome?;
                assert_eq!(attempts.get(), 2);
            }
            "logon-failed" | "child-logon-failed" => {
                assert_eq!(
                    outcome.unwrap_err().to_string(),
                    "preprovisioned managed runner credentials cannot be refreshed automatically"
                );
                assert_eq!(attempts.get(), 1);
            }
            _ => {
                assert!(outcome.is_err(), "unexpected admission for {case}");
                assert_eq!(attempts.get(), 0);
            }
        }
        assert_eq!(
            (std::fs::read(&marker_path)?, std::fs::read(&users_path)?),
            before,
            "qualification changed setup snapshot for {case}"
        );
    }
    Ok(())
}

#[test]
fn automatic_admission_preserves_the_ordinary_path_but_rejects_managed_flags() {
    for mode in [
        WindowsSandboxProxySettingsMode::Preserve,
        WindowsSandboxProxySettingsMode::Reconcile,
    ] {
        let admission = crate::identity::SandboxAccountAdmission::automatic(mode);
        assert!(admission.allows_credential_refresh());
        assert!(super::validate_managed_session_admission(&admission, false, None).is_ok());
        for (proxy_enforced, sid) in [
            (true, None),
            (false, Some("S-1-5-21-100-200-300-400")),
            (true, Some("S-1-5-21-100-200-300-400")),
        ] {
            assert!(
                super::validate_managed_session_admission(&admission, proxy_enforced, sid).is_err()
            );
        }
    }
}

#[cfg(feature = "managed-proxy-host-fixture")]
#[test]
fn fixture_admission_retains_native_negative_attribution_cases() {
    let admission =
        crate::identity::SandboxAccountAdmission::preprovisioned_managed(OfflineProxySettings {
            proxy_ports: vec![1234],
            allow_local_binding: false,
        });
    assert!(!admission.allows_credential_refresh());
    // Valid nonempty but deliberately unregistered SID remains admissible
    // to the *fixture* transport. Actual live ingress attribution decides.
    assert!(
        super::validate_managed_session_admission(
            &admission,
            true,
            Some("S-1-5-21-100-200-300-400"),
        )
        .is_ok()
    );
    for (proxy_enforced, sid) in [
        (true, None),
        (true, Some("")),
        (false, None),
        (false, Some("S-1-5-21-100-200-300-400")),
    ] {
        assert!(
            super::validate_managed_session_admission(&admission, proxy_enforced, sid).is_err()
        );
    }
}
