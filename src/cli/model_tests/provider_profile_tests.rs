use super::super::model_selection::{
    configured_model_selection, prepare_model_source_for_selection, ProviderSelection,
};
use super::super::provider_profiles::{
    add_profile, replace_profile, ProfileProtocol, ProviderProfile,
};
use super::super::settings::{save_credentials, CredentialStore};
use super::super::task::run_task_with_options;
use super::{
    read_request, request_header, request_json, task_args, MockResponse,
    RestoreEnvironmentVariable, TempDir,
};
use crate::agent_loop::WorkspaceAction;
use crate::http_tls::test_fixtures::{fixture_response, serve_https, trust_loopback_fixture};
use crate::test_support::lock_environment;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::fs;
use std::io::Cursor;
use std::net::SocketAddr;

fn https_mock(responses: Vec<MockResponse>) -> (SocketAddr, std::thread::JoinHandle<Vec<Vec<u8>>>) {
    serve_https(
        responses
            .into_iter()
            .map(|response| {
                fixture_response(
                    response.status,
                    "Content-Type: application/json\r\n",
                    &response.body,
                )
            })
            .collect(),
    )
}

fn profile_tool_response(name: &str, arguments: Value) -> String {
    json!({
        "choices": [{
            "finish_reason": "tool_calls",
            "message": {
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_profile_test",
                    "type": "function",
                    "function": { "name": name, "arguments": arguments.to_string() }
                }]
            }
        }]
    })
    .to_string()
}

#[test]
fn task_cli_uses_per_user_profiles_env_precedence_and_no_config_selection() {
    let _lock = crate::test_support::lock_current_dir();
    let config_home = TempDir::new();
    let config_home_value = config_home.path().to_string_lossy().into_owned();
    let _restore_config_home =
        RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", &config_home_value);
    let _restore_api_key = RestoreEnvironmentVariable::remove("REJENTT_PROVIDER_MOCK_API_KEY");
    let _restore_config = RestoreEnvironmentVariable::remove("REJENTT_CONFIG");

    let _trust = trust_loopback_fixture();
    let (endpoint, server) = https_mock(vec![
        MockResponse {
            status: 200,
            body: profile_tool_response("complete_task", json!({"result":"profile complete"})),
        },
        MockResponse {
            status: 200,
            body: profile_tool_response("complete_task", json!({"result":"profile complete"})),
        },
    ]);
    let profile_path = config_home.path().join("rejentt/provider-profiles.json");
    add_profile(
        &profile_path,
        ProviderProfile {
            id: "mock".to_owned(),
            label: "Mock compatible server".to_owned(),
            enabled: true,
            protocol: ProfileProtocol::OpenAiCompatibleChat,
            endpoint: format!("https://{endpoint}/v1/chat/completions"),
            catalog_provider_id: None,
            credential_ref: Some("profile:mock:api-key".to_owned()),
        },
    )
    .expect("write trusted per-user profile");
    let mut credentials = CredentialStore::empty();
    credentials.insert(
        "REJENTT_PROVIDER_MOCK_API_KEY",
        "saved-profile-key".to_owned(),
    );
    save_credentials(
        &config_home.path().join("rejentt/credentials.json"),
        &mut credentials,
    )
    .expect("save profile credential fixture");

    let workspace = TempDir::new();
    let mut args = task_args("1");
    args.extend([OsString::from("--provider"), OsString::from("mock")]);
    let _restore_environment_api_key =
        RestoreEnvironmentVariable::set("REJENTT_PROVIDER_MOCK_API_KEY", "environment-profile-key");
    let (code, output, error) =
        crate::test_support::with_current_dir_under_lock(workspace.path(), || {
            let mut input = Cursor::new(Vec::<u8>::new());
            let mut output = Vec::new();
            let mut error = Vec::new();
            let code = run_task_with_options(
                &args,
                &mut input,
                &mut output,
                &mut error,
                SocketAddr::from(([127, 0, 0, 1], 0)),
                true,
            )
            .expect("run task through per-user provider profile");
            (code, output, error)
        });
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&error));
    assert!(String::from_utf8_lossy(&output).contains("Task outcome: succeeded"));
    assert!(!String::from_utf8_lossy(&output).contains("environment-profile-key"));
    assert!(!String::from_utf8_lossy(&error).contains("environment-profile-key"));
    let first_request_args = args.clone();
    let mut no_config_args = first_request_args;
    no_config_args.push(OsString::from("--no-config"));
    let (no_config_code, no_config_output, no_config_error) =
        crate::test_support::with_current_dir_under_lock(workspace.path(), || {
            let mut input = Cursor::new(Vec::<u8>::new());
            let mut output = Vec::new();
            let mut error = Vec::new();
            let code = run_task_with_options(
                &no_config_args,
                &mut input,
                &mut output,
                &mut error,
                SocketAddr::from(([127, 0, 0, 1], 0)),
                true,
            )
            .expect("explicit profile remains usable with --no-config");
            (code, output, error)
        });
    assert_eq!(
        no_config_code,
        0,
        "{}",
        String::from_utf8_lossy(&no_config_error)
    );
    assert!(String::from_utf8_lossy(&no_config_output).contains("Task outcome: succeeded"));
    let requests = server.join().expect("join profile server");
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert!(String::from_utf8_lossy(request).starts_with("POST /v1/chat/completions HTTP/1.1"));
        assert_eq!(
            request_header(request, "Authorization").as_deref(),
            Some("Bearer environment-profile-key")
        );
        assert_eq!(request_json(request)["model"], "mock-model");
        assert_eq!(request_json(request)["tool_choice"], "required");
    }

    let _remove_environment_api_key =
        RestoreEnvironmentVariable::remove("REJENTT_PROVIDER_MOCK_API_KEY");
    assert!(prepare_model_source_for_selection(
        Some("mock-model".to_owned()),
        Some(ProviderSelection::Profile("mock".to_owned())),
        1,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        true,
    )
    .is_ok());
    assert!(matches!(
        prepare_model_source_for_selection(
            Some("mock-model".to_owned()),
            Some(ProviderSelection::Profile("mock".to_owned())),
            1,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            false,
        ),
        Err("provider profile API key must be set and nonempty")
    ));
}

#[test]
fn profile_uses_only_its_own_override_or_explicitly_enabled_saved_credentials() {
    let _lock = lock_environment();
    let home = TempDir::new();
    let _xdg = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", home.path());
    let _config = RestoreEnvironmentVariable::remove("REJENTT_CONFIG");
    let current = "REJENTT_PROVIDER_TEST_WORKER_API_KEY";
    let _current = RestoreEnvironmentVariable::remove(current);
    let settings = home.path().join("rejentt");
    add_profile(
        &settings.join("provider-profiles.json"),
        ProviderProfile {
            id: "test-worker".to_owned(),
            label: "Test worker".to_owned(),
            enabled: true,
            protocol: ProfileProtocol::OpenAiCompatibleChat,
            endpoint: "https://example.invalid/v1/chat/completions".to_owned(),
            catalog_provider_id: None,
            credential_ref: Some("profile:test-worker:api-key".to_owned()),
        },
    )
    .unwrap();
    let mut saved = CredentialStore::empty();
    saved.insert(current, "fixture-saved".to_owned());
    save_credentials(&settings.join("credentials.json"), &mut saved).unwrap();
    // Only prepare a source. No request is sent.
    let prepare = |use_saved| {
        prepare_model_source_for_selection(
            Some("fixture-model".to_owned()),
            Some(ProviderSelection::Profile("test-worker".to_owned())),
            1,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            use_saved,
        )
    };
    let _other = RestoreEnvironmentVariable::set("REJENTT_PROVIDER_OTHER_API_KEY", "fixture");
    assert!(prepare(true).is_ok());
    assert!(prepare(false).is_err());
    let _new = RestoreEnvironmentVariable::set(current, "fixture-current");
    assert!(prepare(false).is_ok());
    assert!(prepare(true).is_ok());
}

#[test]
fn custom_profile_defaults_are_rejected_from_rejentt_config_overrides() {
    let _lock = lock_environment();
    let config_home = TempDir::new();
    let _restore_config_home =
        RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", config_home.path().to_str().unwrap());
    let _restore_config = RestoreEnvironmentVariable::remove("REJENTT_CONFIG");

    let user_config_path = config_home.path().join("rejentt/config.toml");
    fs::create_dir_all(user_config_path.parent().unwrap()).expect("create user config directory");
    fs::write(
        &user_config_path,
        "provider = \"my-profile\"\nmodel = \"model-x\"\n",
    )
    .expect("write per-user profile default");
    let user_selection = configured_model_selection(&mut Vec::new())
        .expect("allow profile defaults from per-user config");
    assert_eq!(
        user_selection,
        Some(("model-x".to_owned(), Some("my-profile".to_owned())))
    );

    let workspace_config = TempDir::new();
    let workspace_config_path = workspace_config.path().join("config.toml");
    fs::write(
        &workspace_config_path,
        "provider = \"my-profile\"\nmodel = \"model-x\"\n",
    )
    .expect("write workspace override");
    let workspace_config_path = workspace_config_path.to_str().unwrap();
    let _restore_override =
        RestoreEnvironmentVariable::set("REJENTT_CONFIG", workspace_config_path);
    let mut error = Vec::new();
    let failure =
        configured_model_selection(&mut error).expect_err("reject workspace profile default");
    assert!(matches!(
        failure,
        crate::cli::model_selection::ConfiguredModelSelectionError::ProfileFromOverride
    ));
    assert!(failure.to_string().contains("not from REJENTT_CONFIG"));
    assert!(error.is_empty());

    fs::write(
        workspace_config_path,
        "provider = \"openai\"\nmodel = \"gpt-4.1\"\n",
    )
    .expect("write built-in provider override");
    assert_eq!(
        configured_model_selection(&mut Vec::new()).expect("keep built-in overrides working"),
        Some(("gpt-4.1".to_owned(), Some("openai".to_owned())))
    );
    fs::write(workspace_config_path, "model = invalid\n").expect("write malformed override");
    let failure = configured_model_selection(&mut Vec::new()).expect_err("reject invalid TOML");
    assert!(matches!(
        failure,
        crate::cli::model_selection::ConfiguredModelSelectionError::Config(_)
    ));
    assert!(std::error::Error::source(&failure)
        .unwrap()
        .is::<crate::cli::config::ConfigLoadError>());
}

#[cfg(feature = "interactive-host")]
#[test]
fn broken_custom_profile_store_leaves_builtin_session_routes_available() {
    let _lock = lock_environment();
    let home = TempDir::new();
    let _xdg = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", home.path());
    let _key = RestoreEnvironmentVariable::set("OPENAI_API_KEY", "offline-fixture");
    let profiles = home.path().join("rejentt/provider-profiles.json");
    fs::create_dir_all(profiles.parent().unwrap()).unwrap();
    fs::write(&profiles, b"malformed custom profile document").unwrap();
    let groups = crate::cli::configured_session_model_groups_for_current_user().unwrap();
    assert!(groups.iter().any(|group| group.provider_id == "openai"));
    assert!(groups
        .iter()
        .all(|group| group.connection_binding.is_none()));
    assert_eq!(
        fs::read(profiles).unwrap(),
        b"malformed custom profile document"
    );
}

#[cfg(feature = "interactive-host")]
#[test]
fn unavailable_saved_custom_route_leaves_native_selection_unconfigured() {
    let _lock = lock_environment();
    let home = TempDir::new();
    let _xdg = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", home.path());
    let _override = RestoreEnvironmentVariable::remove("REJENTT_CONFIG");
    let config = home.path().join("rejentt/config.toml");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(
        config,
        r#"provider = "missing-fixture"
model = "fixture-model"
"#,
    )
    .unwrap();
    assert_eq!(
        crate::cli::session_model_default().unwrap(),
        crate::frontend::session_model::SessionModelDefault::Unconfigured
    );
}

#[cfg(all(feature = "interactive-host", unix))]
#[test]
fn new_native_catalog_profiles_get_distinct_reviewed_credential_names() {
    use crate::cli::PendingCatalogProfile;
    let _lock = lock_environment();
    let home = TempDir::new();
    let _xdg = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", home.path());
    let _old =
        RestoreEnvironmentVariable::set("REJENTT_PROVIDER_CEREBRAS_API_KEY", "offline-stale");
    let first = PendingCatalogProfile::prepare_fresh("cerebras", None).unwrap();
    assert_ne!(first.credential_name(), "REJENTT_PROVIDER_CEREBRAS_API_KEY");
    assert!(first.confirm().unwrap());
    let second = PendingCatalogProfile::prepare_fresh("cerebras", None).unwrap();
    assert_eq!(second.endpoint(), first.endpoint());
    assert_ne!(second.profile_id(), first.profile_id());
    assert_ne!(second.credential_name(), first.credential_name());
    assert!(second.confirm().unwrap());
}

#[cfg(all(
    feature = "interactive-host",
    any(target_os = "linux", target_os = "macos")
))]
#[test]
fn native_session_filters_image_models_and_runs_the_selected_text_route() {
    use crate::cli::provider_profiles::catalog_profile_label;
    use crate::cli::{run_tui_session_message_turn, LocalReadCancellation, LocalReadWorkspace};
    use crate::frontend::session_model::SessionModelRoute;
    let _lock = lock_environment();
    let home = TempDir::new();
    let _xdg = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", home.path());
    let _key = RestoreEnvironmentVariable::set("REJENTT_PROVIDER_FIXTURE_API_KEY", "fixture-only");
    let _trust = trust_loopback_fixture();
    let (endpoint, server) = https_mock(vec![MockResponse {
        status: 200,
        body: profile_tool_response("complete_task", json!({"result":"offline answer"})),
    }]);
    let profile = ProviderProfile {
        id: "fixture".into(),
        label: catalog_profile_label("digitalocean"),
        enabled: true,
        protocol: ProfileProtocol::OpenAiCompatibleChat,
        endpoint: format!("https://{endpoint}/v1/chat/completions"),
        catalog_provider_id: Some("digitalocean".into()),
        credential_ref: Some("profile:fixture:api-key".into()),
    };
    add_profile(&home.path().join("rejentt/provider-profiles.json"), profile).unwrap();
    std::fs::create_dir_all(home.path().join("rejentt/credentials.json")).unwrap();
    let groups = crate::cli::configured_session_model_groups_for_current_user().unwrap();
    let group = groups
        .iter()
        .find(|group| group.provider_id == "fixture")
        .unwrap();
    assert!(!group.models.iter().any(|row| row.id == "fal-ai/fast-sdxl"));
    let root = TempDir::new();
    let workspace = LocalReadWorkspace::capture(root.path()).unwrap();
    let run = |model: &str| {
        run_tui_session_message_turn(
            &workspace,
            &SessionModelRoute {
                provider: "fixture".into(),
                model: model.into(),
                connection_binding: group.connection_binding,
            },
            "offline test",
            &mut Vec::new(),
            &LocalReadCancellation::default(),
        )
    };
    assert!(
        matches!(run("fal-ai/fast-sdxl"), Err(e) if e.kind() == std::io::ErrorKind::InvalidInput)
    );
    let text = &group.models.first().unwrap().id;
    {
        let _invalid =
            RestoreEnvironmentVariable::set("REJENTT_PROVIDER_FIXTURE_API_KEY", "x".repeat(8193));
        assert!(run(text).is_err());
    }
    let turn = run(text).unwrap();
    assert_eq!(turn.exit_code, 0);
    assert_eq!(turn.final_message.unwrap().text, "offline answer");
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        request_json(&requests[0])["model"].as_str(),
        Some(text.as_str())
    );
}

#[cfg(all(feature = "interactive-host", unix))]
#[test]
fn native_catalog_admission_pins_the_credential_and_vertex_wire_model() {
    use crate::agent_loop::BoundedDecisionSource;
    use crate::cli::model_selection::prepare_session_profile_source;
    use crate::cli::provider_profiles::catalog_profile_label;
    use crate::cli::settings::{lock_provider_settings, user_settings_paths};

    let _lock = lock_environment();
    let home = TempDir::new();
    let _xdg = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", home.path());
    let _key = RestoreEnvironmentVariable::set("REJENTT_PROVIDER_FIXTURE_API_KEY", "fixture-first");
    let paths = user_settings_paths().unwrap();
    let _trust = trust_loopback_fixture();
    let (endpoint, server) = https_mock(vec![MockResponse {
        status: 200,
        body: profile_tool_response("complete_task", json!({"result":"complete"})),
    }]);
    let profile = ProviderProfile {
        id: "fixture".into(),
        label: catalog_profile_label("google-vertex"),
        enabled: true,
        protocol: ProfileProtocol::OpenAiCompatibleChat,
        endpoint: format!("https://{endpoint}/v1/chat/completions"),
        catalog_provider_id: Some("google-vertex".into()),
        credential_ref: Some("profile:fixture:api-key".into()),
    };
    add_profile(&paths.provider_profiles, profile.clone()).unwrap();
    let model = "gemini-3.5-flash";
    let groups = crate::cli::configured_session_model_groups_for_current_user().unwrap();
    let group = groups
        .iter()
        .find(|group| group.provider_id == "fixture")
        .unwrap();
    assert!(group.models.iter().any(|row| row.id == model));
    assert!(!group
        .models
        .iter()
        .any(|row| row.id == "gemini-2.5-flash-tts"));
    assert!(prepare_session_profile_source(
        "fixture",
        "gemini-2.5-flash-tts",
        1,
        group.connection_binding
    )
    .is_err());
    assert!(prepare_session_profile_source(
        "fixture",
        "not-in-catalog",
        1,
        group.connection_binding
    )
    .is_err());
    {
        let _busy = lock_provider_settings(&paths).unwrap();
        assert!(
            matches!(prepare_session_profile_source("fixture", model, 1, group.connection_binding), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
        );
    }
    let mut source =
        prepare_session_profile_source("fixture", model, 1, group.connection_binding).unwrap();
    let replacement = ProviderProfile {
        endpoint: "https://replacement.invalid/v1/chat/completions".into(),
        ..profile
    };
    let _changed =
        RestoreEnvironmentVariable::set("REJENTT_PROVIDER_FIXTURE_API_KEY", "fixture-next");
    // The broader mutation fence changes during key and profile updates.
    // An in-memory route to the same approved connection remains valid.
    crate::cli::settings::advance_provider_profile_epoch(&paths).unwrap();
    assert!(prepare_session_profile_source("fixture", model, 1, group.connection_binding).is_ok());
    replace_profile(&paths.provider_profiles, replacement).unwrap();
    assert!(prepare_session_profile_source("fixture", model, 1, group.connection_binding).is_err());
    assert_eq!(
        source.choose_action("offline fixture", &[]),
        WorkspaceAction::Complete {
            result: "complete".into()
        }
    );
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        request_json(&requests[0])["model"],
        "google/gemini-3.5-flash"
    );
    assert_eq!(
        request_header(&requests[0], "Authorization").as_deref(),
        Some("Bearer fixture-first")
    );
}

#[cfg(all(
    feature = "interactive-host",
    any(target_os = "linux", target_os = "macos")
))]
#[test]
fn azure_deployment_confirmed_in_setup_is_pinned_and_used_on_wire() {
    use crate::agent_loop::BoundedDecisionSource;
    use crate::cli::settings::user_settings_paths;
    use crate::cli::{model_selection::prepare_session_profile_source, PendingCatalogProfile};
    let _lock = lock_environment();
    let home = TempDir::new();
    let _xdg = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", home.path());
    let _trust = trust_loopback_fixture();
    let (endpoint, server) = https_mock(vec![MockResponse {
        status: 200,
        body: profile_tool_response("complete_task", json!({"result":"complete"})),
    }]);
    let endpoint = format!("https://{endpoint}/openai/v1/chat/completions");
    let pending = PendingCatalogProfile::prepare_fresh("azure", Some(&endpoint))
        .unwrap()
        .with_azure_deployment("gpt-5-mini", "Production_Custom-01")
        .unwrap();
    assert_eq!(
        pending.azure_deployment(),
        Some(("gpt-5-mini", "Production_Custom-01"))
    );
    let profile = pending.profile_id().to_owned();
    assert!(pending.confirm().unwrap());
    let mut credentials = CredentialStore::empty();
    credentials.insert(&pending.credential_name(), "offline-fixture".to_owned());
    let paths = user_settings_paths().unwrap();
    save_credentials(&paths.credentials, &mut credentials).unwrap();
    let groups = crate::cli::configured_session_model_groups_for_current_user().unwrap();
    let group = groups
        .iter()
        .find(|group| group.provider_id == profile)
        .unwrap();
    let models: Vec<_> = group.models.iter().map(|row| row.id.as_str()).collect();
    assert_eq!(models, ["gpt-5-mini"]);
    let binding = group.connection_binding;
    assert!(prepare_session_profile_source(&profile, "gpt-5", 1, binding).is_err());
    let mut source = prepare_session_profile_source(&profile, "gpt-5-mini", 1, binding).unwrap();
    let path = user_settings_paths().unwrap().provider_profiles;
    let links = crate::cli::provider_profiles::catalog_links_path(&path);
    let mut record: Value = serde_json::from_slice(&fs::read(&links).unwrap()).unwrap();
    record[0][2]["name"] = "Other-Deployment".into();
    fs::write(&links, serde_json::to_vec(&record).unwrap()).unwrap();
    assert!(prepare_session_profile_source(&profile, "gpt-5-mini", 1, binding).is_err());
    assert_eq!(
        source.choose_action("offline fixture", &[]),
        WorkspaceAction::Complete {
            result: "complete".into()
        }
    );
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(request_json(&requests[0])["model"], "Production_Custom-01");
}

#[test]
fn replacing_a_profile_does_not_change_an_in_flight_source_snapshot() {
    use crate::agent_loop::BoundedDecisionSource;

    let _lock = lock_environment();
    let config_home = TempDir::new();
    let config_home_value = config_home.path().to_string_lossy().into_owned();
    let _restore_config_home =
        RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", &config_home_value);
    let _restore_api_key = RestoreEnvironmentVariable::set(
        "REJENTT_PROVIDER_SNAPSHOT_API_KEY",
        "snapshot-key-before-reload",
    );
    let _trust = trust_loopback_fixture();
    let (endpoint, server) = https_mock(vec![MockResponse {
        status: 200,
        body: profile_tool_response("complete_task", json!({"result":"snapshot complete"})),
    }]);
    let profile_path = config_home.path().join("rejentt/provider-profiles.json");
    let profile = ProviderProfile {
        id: "snapshot".to_owned(),
        label: "Snapshot test".to_owned(),
        enabled: true,
        protocol: ProfileProtocol::OpenAiCompatibleChat,
        endpoint: format!("https://{endpoint}/v1/chat/completions"),
        catalog_provider_id: None,
        credential_ref: Some("profile:snapshot:api-key".to_owned()),
    };
    add_profile(&profile_path, profile.clone()).expect("save initial profile");
    let mut source = prepare_model_source_for_selection(
        Some("snapshot-model".to_owned()),
        Some(ProviderSelection::Profile("snapshot".to_owned())),
        1,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        false,
    )
    .expect("resolve source snapshot")
    .expect("profile creates a source");

    let replacement = ProviderProfile {
        endpoint: "https://replacement.invalid/v1/chat/completions".to_owned(),
        ..profile
    };
    replace_profile(&profile_path, replacement).expect("replace stored profile");
    let _restore_reloaded_api_key = RestoreEnvironmentVariable::set(
        "REJENTT_PROVIDER_SNAPSHOT_API_KEY",
        "snapshot-key-after-reload",
    );
    assert_eq!(
        source.choose_action("continue the snapshot test", &[]),
        WorkspaceAction::Complete {
            result: "snapshot complete".to_owned()
        }
    );

    let request = server
        .join()
        .expect("join original profile endpoint")
        .pop()
        .expect("original endpoint received one request");
    assert!(String::from_utf8_lossy(&request).starts_with("POST /v1/chat/completions HTTP/1.1"));
    assert_eq!(
        request_header(&request, "Authorization").as_deref(),
        Some("Bearer snapshot-key-before-reload")
    );
}

#[test]
fn profile_credentials_are_not_forwarded_across_a_redirect() {
    use crate::agent_loop::BoundedDecisionSource;

    let _lock = lock_environment();
    let config_home = TempDir::new();
    let config_home_value = config_home.path().to_string_lossy().into_owned();
    let _restore_config_home =
        RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", &config_home_value);
    let _restore_api_key =
        RestoreEnvironmentVariable::set("REJENTT_PROVIDER_REDIRECT_API_KEY", "redirect-key");
    let _trust = trust_loopback_fixture();
    let redirect_target = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    redirect_target.set_nonblocking(true).unwrap();
    let location = format!(
        "Location: https://{}/capture\r\n",
        redirect_target.local_addr().unwrap()
    );
    let (endpoint_address, server) = serve_https(vec![fixture_response(302, &location, "")]);
    let profile_path = config_home.path().join("rejentt/provider-profiles.json");
    add_profile(
        &profile_path,
        ProviderProfile {
            id: "redirect".to_owned(),
            label: "Redirect test".to_owned(),
            enabled: true,
            protocol: ProfileProtocol::OpenAiCompatibleChat,
            endpoint: format!("https://{endpoint_address}/v1/chat/completions"),
            catalog_provider_id: None,
            credential_ref: Some("profile:redirect:api-key".to_owned()),
        },
    )
    .expect("save redirect fixture profile");
    let mut source = prepare_model_source_for_selection(
        Some("redirect-model".to_owned()),
        Some(ProviderSelection::Profile("redirect".to_owned())),
        1,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        false,
    )
    .expect("resolve redirect fixture source")
    .expect("profile creates a source");
    source.choose_action("do not leak the credential", &[]);

    let mut requests = server.join().expect("join redirect source server");
    assert_eq!(requests.len(), 1);
    let first_request = requests.remove(0);
    assert_eq!(
        request_header(&first_request, "Authorization").as_deref(),
        Some("Bearer redirect-key")
    );
    match redirect_target.accept() {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok((mut stream, _)) => {
            let forwarded_request = read_request(&mut stream);
            assert_eq!(request_header(&forwarded_request, "Authorization"), None);
            panic!("credential-bearing profile request followed a redirect");
        }
        Err(error) => panic!("inspect redirect target: {error}"),
    }
}
