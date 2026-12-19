use super::super::config::{ModelDefaults, RoutingMode};
use super::super::model_catalog::{cache_path_for_user_settings, load_catalog, CatalogOrigin};
use super::super::model_routing::{ModelRoutingError, ModelRoutingService};
use super::super::provider_profiles::{load_provider_profiles, validate_profile};
#[cfg(target_os = "linux")]
use super::super::settings::load_offline_process_configuration;
use super::super::settings::{
    load_credentials_for_browse, load_permission_mode, user_settings_paths, CredentialStoreError,
    UserSettingsPaths,
};
use super::{has_config_override, provider_label};
use std::io::{self, Write};

pub(super) fn show_status(output: &mut dyn Write, json: bool) -> io::Result<i32> {
    show_status_with_readiness(
        output,
        json,
        ModelRoutingService::provider_readiness_for_default,
    )
}

fn shared_recovery_guidance(unix: bool) -> &'static str {
    if unix {
        "Run rejentt setup --recover-key openai to retry the shared store."
    } else {
        "Run rejentt setup in a terminal once the system credential vault is available."
    }
}

fn write_shared_credential_error(
    output: &mut dyn Write,
    json: bool,
    message: &CredentialStoreError,
) -> io::Result<i32> {
    if json {
        let (code, guidance) = match message {
            CredentialStoreError::TransactionInterrupted(_) => (
                "credential_recovery_required",
                shared_recovery_guidance(cfg!(unix)),
            ),
            CredentialStoreError::MissingBrowseLock(_)
            | CredentialStoreError::LegacyPlaintext(_) => (
                "credential_inspection_unavailable",
                "Run rejentt setup and approve migration if prompted.",
            ),
            _ => (
                "credential_inspection_unavailable",
                "Check the shared credential store and system vault before retrying.",
            ),
        };
        writeln!(
            output,
            "{}",
            serde_json::json!({
                "error": {"code": code, "store": "shared", "message": guidance}
            })
        )?;
    } else {
        writeln!(output, "rejentt setup: {message}")?;
    }
    Ok(2)
}

fn show_status_with_readiness(
    output: &mut dyn Write,
    json: bool,
    read_readiness: impl FnOnce(
        &ModelRoutingService,
        &ModelDefaults,
    )
        -> Result<Option<crate::routing::ProviderReadiness>, ModelRoutingError>,
) -> io::Result<i32> {
    let paths = match user_settings_paths() {
        Some(paths) => paths,
        None => {
            writeln!(output, "No per-user configuration directory is available.")?;
            writeln!(output, "Approval policy: on-request (default)")?;
            writeln!(
                output,
                "danger-full-access: supported on Linux, macOS, and Windows; requires explicit host selection"
            )?;
            return Ok(0);
        }
    };
    let model_routing = ModelRoutingService::for_user_settings(&paths);
    let defaults = match model_routing.load_user_defaults() {
        Ok(defaults) => defaults,
        Err(message) => {
            writeln!(output, "rejentt setup: {message}")?;
            return Ok(2);
        }
    };
    let credentials = match load_credentials_for_browse(&paths.credentials) {
        Ok(credentials) => credentials,
        Err(message) => return write_shared_credential_error(output, json, &message),
    };
    let isolated = load_credentials_for_browse(&paths.nvidia_nim_credentials());
    let isolated_unavailable = isolated.is_err();
    let shared_count = credentials.as_ref().map_or(0, |store| store.len());
    let isolated_count = isolated
        .ok()
        .flatten()
        .as_ref()
        .map_or(0, |store| store.len());
    let approval_policy = match load_permission_mode(&paths.permission_mode) {
        Ok(policy) => policy,
        Err(cause) => {
            writeln!(output, "rejentt setup: {cause}")?;
            return Ok(2);
        }
    };
    let profiles = match load_provider_profiles(&paths.provider_profiles) {
        Ok(profiles) => profiles,
        Err(message) => {
            writeln!(output, "rejentt setup: {message}")?;
            return Ok(2);
        }
    };
    let profile_count = profiles.len();
    let enabled_count = profiles.iter().filter(|p| p.enabled).count();
    #[cfg(target_os = "linux")]
    let offline_process_configured =
        match load_offline_process_configuration(&paths.offline_process) {
            Ok(configuration) => configuration.is_some(),
            Err(message) => {
                writeln!(output, "rejentt setup: {message}")?;
                return Ok(2);
            }
        };
    #[cfg(not(target_os = "linux"))]
    let offline_process_configured = false;

    let readiness = match defaults.as_ref() {
        Some(defaults) => match read_readiness(&model_routing, defaults) {
            Ok(readiness) => readiness,
            Err(ModelRoutingError::Credentials(message)) => {
                return write_shared_credential_error(output, json, &message);
            }
            Err(message) => {
                writeln!(output, "rejentt setup: {message}")?;
                return Ok(2);
            }
        },
        None => None,
    };
    let catalog = match load_catalog(Some(&cache_path_for_user_settings(&paths.model))) {
        Ok(catalog) => catalog,
        Err(message) => {
            writeln!(output, "rejentt setup: {message}")?;
            return Ok(2);
        }
    };
    let route = match defaults
        .as_ref()
        .map(|defaults| model_routing.configured_route(defaults))
    {
        Some(Err(ModelRoutingError::Credentials(message))) => {
            return write_shared_credential_error(output, json, &message);
        }
        route => route,
    };

    if json {
        let route_value = route.as_ref().map(|route| match route {
            Ok(route) => serde_json::json!({
                "provider": route.provider,
                "model": route.model,
                "reason": route.reason.as_str(),
            }),
            Err(message) => serde_json::json!({ "error": message.to_string() }),
        });
        let mut value = serde_json::json!({
            "provider": defaults.as_ref().and_then(|value| value.provider.as_deref()).unwrap_or("ollama"),
            "model": defaults.as_ref().map(|value| value.model.as_str()),
            "routing_mode": defaults.as_ref().map(|value| value.routing_mode.as_str()),
            "allow_cross_provider_data_transfer": defaults.as_ref().is_some_and(|value| value.allow_cross_provider_data_transfer),
            "fallback_budget_micro_usd": defaults.as_ref().and_then(|value| value.fallback_budget_micro_usd),
            "provider_readiness": readiness,
            "route": route_value,
            "catalog": {
                "origin": match catalog.origin { CatalogOrigin::Embedded => "embedded", CatalogOrigin::RefreshedCache => "refreshed_cache" },
                "stale": catalog.stale,
                "provenance": catalog.view.provenance,
            },
            "credential_count": shared_count + isolated_count,
            "provider_profile_count": profile_count,
            "provider_profiles": profiles.iter().map(|p| {
                let mut item = serde_json::json!({"id":p.id,"protocol":p.protocol,"enabled":p.enabled});
                if validate_profile(p).is_err() {
                    item["blocked_reason"] = serde_json::json!("https_required");
                }
                item
            }).collect::<Vec<_>>(),
            "approval_policy": approval_policy.setting_value(),
            "permission_mode": approval_policy.legacy_permission_mode(),
            "offline_process_profile": {
                "configured": offline_process_configured,
                "available": cfg!(target_os = "linux"),
                "settings_file": paths.offline_process,
                "roots_must_be_disjoint_from_private_settings_directory": true,
                "settings_file_must_be_outside_task_workspace": true,
            },
            "full_access_available": cfg!(any(target_os = "linux", target_os = "macos", target_os = "windows")),
            "full_access_explicit_host_selection_required": true,
            "config_override": has_config_override(),
        });
        if isolated_unavailable {
            value["nvidia_nim_credentials"] = serde_json::json!("unavailable");
        }
        serde_json::to_writer_pretty(&mut *output, &value)?;
        writeln!(output)?;
        return Ok(0);
    }

    write_status(
        output,
        defaults.as_ref(),
        [shared_count, isolated_count],
        profile_count,
        &paths,
        has_config_override(),
    )?;
    if profile_count != 0 {
        writeln!(
            output,
            "Provider profile flags: {enabled_count} enabled, {} disabled",
            profile_count - enabled_count
        )?;
        for p in &profiles {
            writeln!(
                output,
                "  {} ({:?}): {}",
                p.id,
                p.protocol,
                if !p.enabled {
                    "disabled"
                } else if validate_profile(p).is_err() {
                    "blocked: API-key profiles require HTTPS"
                } else {
                    "enabled"
                }
            )?;
        }
    }
    if isolated_unavailable {
        writeln!(output, "Saved NVIDIA NIM credentials: unavailable")?;
    }
    writeln!(
        output,
        "Approval policy: {}",
        approval_policy.setting_value()
    )?;
    writeln!(
        output,
        "Offline process profile: {}",
        if cfg!(target_os = "linux") {
            if offline_process_configured {
                "configured"
            } else {
                "not configured"
            }
        } else {
            "unavailable on this platform"
        }
    )?;
    writeln!(
        output,
        "Offline profile roots must be disjoint from each other and the private settings directory; each task also requires disjoint roots and the settings file outside its workspace."
    )?;
    writeln!(
        output,
        "danger-full-access: direct-argv and shell host process; requires explicit host selection"
    )?;
    match readiness {
        Some(readiness) => writeln!(
            output,
            "Provider readiness: discoverable={} executable={} configured={} verification={:?}",
            readiness.discoverable,
            readiness.executable,
            readiness.configured,
            readiness.verification
        )?,
        None => writeln!(
            output,
            "Provider readiness: unknown (no saved built-in provider/model)"
        )?,
    }
    match route {
        Some(Ok(route)) => writeln!(
            output,
            "Selected route: {}/{} ({})",
            route.provider.as_deref().unwrap_or("unknown"),
            route.model,
            route.reason.as_str()
        )?,
        Some(Err(message)) => writeln!(output, "Selected route: unavailable ({message})")?,
        None => writeln!(output, "Selected route: not configured")?,
    }
    writeln!(
        output,
        "Catalog: {}{} ({} source(s))",
        match catalog.origin {
            CatalogOrigin::Embedded => "embedded",
            CatalogOrigin::RefreshedCache => "refreshed cache",
        },
        if catalog.stale { "; stale" } else { "" },
        catalog.view.provenance.len()
    )?;
    Ok(0)
}

pub(super) fn write_status(
    output: &mut dyn Write,
    defaults: Option<&ModelDefaults>,
    [shared_count, isolated_count]: [usize; 2],
    profile_count: usize,
    paths: &UserSettingsPaths,
    config_override: bool,
) -> io::Result<()> {
    match defaults {
        Some(defaults) => {
            let provider = defaults.provider.as_deref().unwrap_or("ollama");
            writeln!(
                output,
                "Provider: {} ({provider})\nModel: {}\nDefaults file: {}",
                provider_label(provider),
                defaults.model,
                paths.model.display()
            )?;
            writeln!(output, "Routing: {}", defaults.routing_mode.as_str())?;
            if defaults.routing_mode == RoutingMode::Automatic {
                writeln!(
                    output,
                    "Cross-provider task data transfer: {}",
                    if defaults.allow_cross_provider_data_transfer {
                        "allowed"
                    } else {
                        "blocked"
                    }
                )?;
                match defaults.fallback_budget_micro_usd {
                    Some(budget) => writeln!(
                        output,
                        "Bounded fallback: enabled (aggregate estimate ceiling ${:.6})",
                        budget as f64 / 1_000_000.0
                    )?,
                    None => writeln!(output, "Bounded fallback: disabled")?,
                }
            }
        }
        None => writeln!(output, "No saved provider/model defaults.")?,
    }
    let credential_count = shared_count + isolated_count;
    if credential_count == 0 {
        writeln!(output, "Stored credentials: none")?;
    } else {
        writeln!(
            output,
            "Stored credentials: present ({credential_count} field(s); values hidden)"
        )?;
        if shared_count != 0 {
            writeln!(
                output,
                "Encrypted credential file: {}",
                paths.credentials.display()
            )?;
        }
        if isolated_count != 0 {
            writeln!(
                output,
                "Encrypted NVIDIA NIM credential file: {}",
                paths.nvidia_nim_credentials().display()
            )?;
        }
    }
    if config_override {
        writeln!(
            output,
            "REJENTT_CONFIG is set and overrides these saved model defaults for task runs."
        )?;
    }
    if profile_count == 0 {
        writeln!(output, "Provider profiles: none")?;
    } else {
        writeln!(
            output,
            "Provider profiles: {profile_count} stored ({})",
            paths.provider_profiles.display()
        )?;
    }
    writeln!(
        output,
        "Environment values override saved credentials. Use `rejentt setup --reset` to remove these per-user settings."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::settings::write_private_file;
    use crate::test_support::{lock_environment, RestoreEnvironmentVariable as Env, TempDir};

    #[test]
    fn shared_recovery_guidance_uses_a_supported_command_on_each_platform() {
        assert!(shared_recovery_guidance(true).contains("rejentt setup --recover-key openai"));
        let non_unix = shared_recovery_guidance(false);
        assert!(non_unix.contains("rejentt setup in a terminal"));
        assert!(non_unix.contains("credential vault is available"));
        assert!(!non_unix.contains("--recover-key"));
    }

    #[test]
    fn status_formats_credential_contention_at_readiness_like_the_first_browse() {
        use crate::cli::settings::SettingsIoAction;

        let _lock = lock_environment();
        let home = TempDir::new();
        let _home = Env::set("XDG_CONFIG_HOME", home.path());
        let _override = Env::remove("REJENTT_CONFIG");
        let paths = user_settings_paths().unwrap();
        let defaults = b"provider = \"openai\"\nmodel = \"fixture\"\n";
        write_private_file(&paths.model, defaults, "test defaults").unwrap();
        let private_path = paths
            .credentials
            .with_file_name("synthetic-private-browse-lock");
        let journal = paths.credentials.with_file_name("credentials.json.pending");

        for json in [false, true] {
            let mut output = Vec::new();
            let mut readiness_called = false;
            let code = show_status_with_readiness(&mut output, json, |_, _| {
                readiness_called = true;
                Err(ModelRoutingError::Credentials(CredentialStoreError::Io {
                    action: SettingsIoAction::Inspect,
                    path: private_path.clone(),
                    kind: io::ErrorKind::WouldBlock,
                }))
            })
            .unwrap();
            assert!(readiness_called, "the first real browse must succeed");
            assert_eq!(code, 2);
            let output = String::from_utf8(output).unwrap();
            if json {
                let result: serde_json::Value = serde_json::from_str(&output).unwrap();
                assert_eq!(result["error"]["code"], "credential_inspection_unavailable");
                assert_eq!(result["error"]["store"], "shared");
                assert!(!output.contains("synthetic-private-browse-lock"));
                assert!(!output.contains("rejentt setup:"));
            } else {
                assert!(output.starts_with("rejentt setup: "));
                assert!(output.contains("synthetic-private-browse-lock"));
            }
            assert!(!paths.credentials.exists());
            assert!(!paths
                .credentials
                .with_file_name("credentials.json.lock")
                .exists());
            assert!(!journal.exists());
            assert_eq!(std::fs::read(&paths.model).unwrap(), defaults);
        }
    }

    #[test]
    fn stored_profile_flags_do_not_imply_configured_credentials() {
        let _lock = lock_environment();
        let home = TempDir::new();
        let _home = Env::set("XDG_CONFIG_HOME", home.path());
        let _override = Env::remove("REJENTT_CONFIG");
        let _missing = Env::remove("REJENTT_PROVIDER_ENABLED_API_KEY");
        let _disabled = Env::set("REJENTT_PROVIDER_DISABLED_API_KEY", "synthetic-hidden-key");
        let paths = user_settings_paths().unwrap();
        assert!(paths.model.starts_with(home.path()));
        let profiles = ["enabled", "disabled"].map(|id| {
            serde_json::json!({
                "id": id,
                "enabled": id == "enabled",
                "label": "private-label",
                "protocol": "openai-compatible-chat",
                "endpoint": "https://example.invalid/private-path",
                "credential_ref": format!("profile:{id}:api-key")
            })
        });
        let document =
            serde_json::to_vec(&serde_json::json!({"version":1, "profiles":profiles})).unwrap();
        write_private_file(&paths.provider_profiles, &document, "test profiles").unwrap();

        for id in ["enabled", "disabled"] {
            let defaults = format!("provider = {id:?}\nmodel = \"fixture\"\n");
            write_private_file(&paths.model, defaults.as_bytes(), "test defaults").unwrap();
            for json in [false, true] {
                let mut out = Vec::new();
                assert_eq!(show_status(&mut out, json).unwrap(), 0);
                let output = String::from_utf8(out).unwrap();
                for hidden in [
                    "private-label",
                    "example.invalid",
                    "private-path",
                    "synthetic-hidden-key",
                    "profile:disabled:api-key",
                ] {
                    assert!(!output.contains(hidden));
                }
                if json {
                    let status: serde_json::Value = serde_json::from_str(&output).unwrap();
                    assert_eq!(status["provider_profile_count"], 2);
                    assert_eq!(
                        status["provider_profiles"],
                        serde_json::json!([
                            {"id":"disabled","protocol":"openai-compatible-chat","enabled":false},
                            {"id":"enabled","protocol":"openai-compatible-chat","enabled":true}
                        ])
                    );
                    assert_eq!(status["provider_readiness"]["configured"], false);
                } else {
                    assert!(output.contains("Provider profiles: 2 stored"));
                    assert!(output.contains("Provider profile flags: 1 enabled, 1 disabled"));
                    assert!(output.contains("configured=false"));
                }
            }
            for value in ["synthetic-hidden-key", "invalid\nsynthetic-hidden-key"] {
                let _key = Env::set("REJENTT_PROVIDER_ENABLED_API_KEY", value);
                let mut out = Vec::new();
                assert_eq!(show_status(&mut out, true).unwrap(), 0);
                assert!(!String::from_utf8_lossy(&out).contains("synthetic-hidden-key"));
                let status: serde_json::Value = serde_json::from_slice(&out).unwrap();
                assert_eq!(
                    status["provider_readiness"]["configured"],
                    id == "enabled" && value == "synthetic-hidden-key"
                );
                assert_eq!(status["provider_readiness"]["verification"], "unknown");
            }
            assert_eq!(std::fs::read_to_string(&paths.model).unwrap(), defaults);
        }
        assert_eq!(std::fs::read(&paths.provider_profiles).unwrap(), document);
        assert!(!paths.credentials.exists());
    }

    #[test]
    fn automatic_status_redacts_a_shared_journal_that_appears_after_readiness() {
        let _lock = lock_environment();
        let home = TempDir::new();
        let _home = Env::set("XDG_CONFIG_HOME", home.path());
        let _override = Env::remove("REJENTT_CONFIG");
        let paths = user_settings_paths().unwrap();
        let defaults =
            b"provider = \"openai\"\nmodel = \"fixture\"\nrouting_mode = \"automatic\"\n";
        write_private_file(&paths.model, defaults, "test defaults").unwrap();
        let pending = br#"{"version":1,"old_key_reference":null,"new_key_reference":null}"#;
        let journal = paths.credentials.with_file_name("credentials.json.pending");
        let lock = paths.credentials.with_file_name("credentials.json.lock");

        // Ordinary automatic route diagnostics remain nested and nonfatal.
        let mut without_journal = Vec::new();
        assert_eq!(show_status(&mut without_journal, true).unwrap(), 0);
        let baseline: serde_json::Value = serde_json::from_slice(&without_journal).unwrap();
        assert!(baseline["route"]["error"].is_string());
        assert!(baseline.get("error").is_none());
        assert!(!journal.exists());
        assert!(!lock.exists());

        for json in [false, true] {
            let mut output = Vec::new();
            let code = show_status_with_readiness(&mut output, json, |service, defaults| {
                let readiness = service.provider_readiness_for_default(defaults)?;
                // Deliver benign fixture state after both preceding reads.
                write_private_file(&lock, b"", "test lock").unwrap();
                write_private_file(&journal, pending, "test pending").unwrap();
                Ok(readiness)
            })
            .unwrap();
            assert_eq!(code, 2);
            let output = String::from_utf8(output).unwrap();
            if json {
                let result: serde_json::Value = serde_json::from_str(&output).unwrap();
                assert_eq!(result["error"]["code"], "credential_recovery_required");
                assert_eq!(result["error"]["store"], "shared");
                assert_eq!(
                    result["error"]["message"],
                    shared_recovery_guidance(cfg!(unix))
                );
                assert!(result.get("route").is_none());
                assert!(!output.contains("credentials.json"));
                assert!(!output.contains(&paths.model.display().to_string()));
            } else {
                assert!(output.starts_with("rejentt setup: "));
                assert!(output.contains("interrupted update"));
                assert!(!output.contains("Selected route:"));
            }
            assert_eq!(std::fs::read(&journal).unwrap(), pending);
            assert_eq!(std::fs::read(&lock).unwrap(), b"");
            assert!(!paths.credentials.exists());
            assert_eq!(std::fs::read(&paths.model).unwrap(), defaults);
            std::fs::remove_file(&journal).unwrap();
            std::fs::remove_file(&lock).unwrap();
        }
    }

    #[test]
    fn status_never_recovers_shared_or_isolated_pending_transactions() {
        let _lock = lock_environment();
        let home = TempDir::new();
        let _home = Env::set("XDG_CONFIG_HOME", home.path());
        let _override = Env::remove("REJENTT_CONFIG");
        let paths = user_settings_paths().unwrap();
        let pending = br#"{"version":1,"old_key_reference":null,"new_key_reference":null}"#;
        for path in [paths.nvidia_nim_credentials(), paths.credentials.clone()] {
            let journal = path.with_file_name("credentials.json.pending");
            let lock = path.with_file_name("credentials.json.lock");
            write_private_file(&lock, b"", "test lock").unwrap();
            write_private_file(&journal, pending, "test pending").unwrap();
            for routing in ["manual", "automatic"] {
                let config=format!("provider = \"nvidia_nim\"\nmodel = \"fixture\"\nrouting_mode = \"{routing}\"\n");
                write_private_file(&paths.model, config.as_bytes(), "test defaults").unwrap();
                for json in [false, true] {
                    let mut output = Vec::new();
                    let code = show_status(&mut output, json).unwrap();
                    assert_eq!(std::fs::read(&journal).unwrap(), pending);
                    assert!(!path.exists());
                    if path == paths.credentials {
                        assert_eq!(code, 2);
                        if json {
                            let result: serde_json::Value =
                                serde_json::from_slice(&output).unwrap();
                            assert_eq!(result["error"]["code"], "credential_recovery_required");
                            assert_eq!(result["error"]["store"], "shared");
                            assert_eq!(
                                result["error"]["message"],
                                shared_recovery_guidance(cfg!(unix))
                            );
                            assert!(!String::from_utf8_lossy(&output).contains("credentials.json"));
                        } else {
                            assert!(String::from_utf8_lossy(&output).contains("interrupted update"));
                        }
                    } else {
                        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&output));
                        assert!(String::from_utf8(output).unwrap().contains("unavailable"));
                    }
                }
            }
        }
    }
}
