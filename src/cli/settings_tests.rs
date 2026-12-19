use super::permission_mode::{PermissionModeSettingsError, MAX_PERMISSION_MODE_BYTES};
use super::*;
use crate::test_support::TempDir;
use crate::tools::permission_policy::{ApprovalPolicy, GranularApprovalPolicy};
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

#[derive(Default)]
struct TestKeyStore {
    keys: Mutex<HashMap<String, Vec<u8>>>,
    locked: bool,
}

impl TestKeyStore {
    fn key_count(&self) -> usize {
        self.keys.lock().unwrap().len()
    }
}

impl MasterKeyStore for TestKeyStore {
    fn store(&self, key_reference: &str, key: &[u8]) -> Result<(), VaultError> {
        if self.locked {
            return Err(VaultError::Unavailable);
        }
        self.keys
            .lock()
            .map_err(|_| VaultError::Unavailable)?
            .insert(key_reference.to_owned(), key.to_vec());
        Ok(())
    }

    fn retrieve(&self, key_reference: &str) -> Result<SecretBytes, VaultError> {
        if self.locked {
            return Err(VaultError::Unavailable);
        }
        self.keys
            .lock()
            .map_err(|_| VaultError::Unavailable)?
            .get(key_reference)
            .cloned()
            .map(SecretBytes::new)
            .ok_or(VaultError::MissingKey)
    }

    fn delete(&self, key_reference: &str) -> Result<(), VaultError> {
        if self.locked {
            return Err(VaultError::Unavailable);
        }
        if let Some(mut key) = self
            .keys
            .lock()
            .map_err(|_| VaultError::Unavailable)?
            .remove(key_reference)
        {
            key.zeroize();
        }
        Ok(())
    }
}

impl Drop for TestKeyStore {
    fn drop(&mut self) {
        if let Ok(keys) = self.keys.get_mut() {
            for key in keys.values_mut() {
                key.zeroize();
            }
        }
    }
}

struct FailBeforeCredentialReplace;

impl CredentialFileWriter for FailBeforeCredentialReplace {
    fn write_journal(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
        PrivateCredentialFileWriter.write_journal(path, bytes)
    }

    fn write_document(&self, _path: &Path, _bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
        Err(PrivateFileWriteError::before(
            "simulated interruption before replacement",
        ))
    }
}

struct CommitThenReportSyncFailure;

impl CredentialFileWriter for CommitThenReportSyncFailure {
    fn write_journal(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
        PrivateCredentialFileWriter.write_journal(path, bytes)
    }

    fn write_document(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
        persist_private_file(path, bytes, "credential store")?;
        Err(PrivateFileWriteError::AfterCommit {
            message: "simulated directory sync failure".to_owned(),
            source: None,
        })
    }
}

fn credentials_with_secret(secret: &str) -> CredentialStore {
    let mut credentials = CredentialStore::empty();
    credentials.insert("OPENAI_API_KEY", secret.to_owned());
    credentials
}

fn credential_error<T>(result: Result<T, CredentialStoreError>) -> CredentialStoreError {
    match result {
        Err(error) => error,
        Ok(_) => panic!("credential operation unexpectedly succeeded"),
    }
}

#[test]
fn model_configuration_write_errors_preserve_safe_diagnostics() {
    use std::error::Error;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("model.toml");
    let invalid = save_model_defaults(&path, "openai", "private-marker\n").unwrap_err();
    assert!(matches!(
        invalid,
        ModelConfigurationWriteError::InvalidModel
    ));
    assert_eq!(invalid.to_string(), "invalid model ID");
    assert!(!format!("{invalid:?}").contains("private-marker"));
    assert!(invalid.source().is_none());

    let budget = save_model_configuration(
        &path,
        "openai",
        "gpt-4.1",
        RoutingMode::Automatic,
        false,
        Some(0),
    )
    .unwrap_err();
    assert!(matches!(
        budget,
        ModelConfigurationWriteError::FallbackBudget
    ));
    assert_eq!(
        budget.to_string(),
        format!("fallback budget must be between 1 and {MAX_FALLBACK_BUDGET_MICRO_USD} micro-USD")
    );
    assert!(!path.exists());

    let routing = save_model_configuration(
        &path,
        "openai",
        "gpt-4.1",
        RoutingMode::Manual,
        true,
        Some(0),
    )
    .unwrap_err();
    assert!(matches!(routing, ModelConfigurationWriteError::Routing(_)));
    assert_eq!(
        routing.to_string(),
        "cross-provider routing and fallback require automatic routing"
    );

    let encode = ModelConfigurationWriteError::Encode;
    assert_eq!(encode.to_string(), "cannot serialize model configuration");
    assert_eq!(format!("{encode:?}"), "Encode");
    assert!(encode.source().is_none());

    fs::create_dir(&path).unwrap();
    let write = save_model_defaults(&path, "openai", "gpt-4.1").unwrap_err();
    assert!(matches!(
        write,
        ModelConfigurationWriteError::Write(PrivateFileWriteError::BeforeCommit { .. })
    ));
    assert!(write.source().unwrap().is::<PrivateFileWriteError>());
    assert!(path.is_dir());
}

#[test]
fn remove_settings_preserves_bulk_state_error_text_and_partial_progress() {
    let empty_directory = TempDir::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(empty_directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let empty_paths = UserSettingsPaths {
        model: empty_directory.path().join("config.toml"),
        credentials: empty_directory.path().join("credentials.json"),
        permission_mode: empty_directory.path().join(PERMISSION_MODE_FILE),
        provider_profiles: empty_directory.path().join(PROVIDER_PROFILES_FILE),
        model_evidence: empty_directory.path().join(MODEL_EVIDENCE_FILE),
        model_evidence_key: empty_directory.path().join(MODEL_EVIDENCE_KEY_FILE),
        offline_process: empty_directory.path().join(OFFLINE_PROCESS_FILE),
    };
    remove_settings(&empty_paths).unwrap();

    let directory = TempDir::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let paths = UserSettingsPaths {
        model: directory.path().join("config.toml"),
        credentials: directory.path().join("credentials.json"),
        permission_mode: directory.path().join(PERMISSION_MODE_FILE),
        provider_profiles: directory.path().join(PROVIDER_PROFILES_FILE),
        model_evidence: directory.path().join(MODEL_EVIDENCE_FILE),
        model_evidence_key: directory.path().join(MODEL_EVIDENCE_KEY_FILE),
        offline_process: directory.path().join(OFFLINE_PROCESS_FILE),
    };
    fs::write(&paths.model, b"provider = 'ollama'\n").unwrap();
    fs::write(&paths.provider_profiles, b"profiles").unwrap();
    let blocked_state = paths.model.with_file_name("task-routing-blocked.json");
    fs::create_dir(&blocked_state).unwrap();
    let expected_kind = fs::remove_file(&blocked_state).unwrap_err().kind();

    let error = remove_settings(&paths).unwrap_err();
    assert!(matches!(error, SettingsResetError::RoutingState(_)));
    assert_eq!(
        error.to_string(),
        format!(
            "cannot remove task routing state '{}': {expected_kind}",
            blocked_state.display()
        )
    );
    assert!(!paths.provider_profiles.exists());
    assert!(paths.model.exists());
    assert!(blocked_state.is_dir());
    fs::create_dir(&paths.provider_profiles).unwrap();
    let error = remove_settings(&paths).unwrap_err();
    let SettingsResetError::File(cause) = error else {
        panic!("expected provider profile removal failure");
    };
    assert_eq!(cause.path, paths.provider_profiles);
    assert!(std::error::Error::source(&cause).unwrap().is::<io::Error>());
    assert!(paths.model.exists());
}

#[test]
fn permission_mode_is_per_user_and_defaults_to_ask() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(PERMISSION_MODE_FILE);

    assert_eq!(
        load_permission_mode(&path).unwrap(),
        ApprovalPolicy::OnRequest
    );
    let granular = ApprovalPolicy::Granular(GranularApprovalPolicy::default());
    save_permission_mode(&path, granular).unwrap();
    assert_eq!(load_permission_mode(&path).unwrap(), granular);

    std::fs::write(&path, b"full-access\n").unwrap();
    assert!(matches!(
        load_permission_mode(&path),
        Err(PermissionModeSettingsError::InvalidValue { .. })
    ));
}

#[test]
fn saved_granular_approval_policy_round_trips_every_codex_category() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(PERMISSION_MODE_FILE);
    let policy = ApprovalPolicy::Granular(GranularApprovalPolicy {
        sandbox_approval: true,
        rules: false,
        skill_approval: true,
        request_permissions: false,
        mcp_elicitations: true,
    });

    save_permission_mode(&path, policy).unwrap();

    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "granular:mcp_elicitations,sandbox_approval,skill_approval\n"
    );
    assert_eq!(load_permission_mode(&path).unwrap(), policy);
}

#[test]
fn permission_mode_settings_accept_a_valid_file_at_the_size_limit() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(PERMISSION_MODE_FILE);
    let mut contents = b"risk-based".to_vec();
    contents.resize(MAX_PERMISSION_MODE_BYTES as usize, b' ');
    write_private_file(&path, &contents, "permission settings").unwrap();

    assert_eq!(load_permission_mode(&path).unwrap(), ApprovalPolicy::ALL[2]);
}

#[test]
fn permission_mode_settings_reject_oversized_files() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(PERMISSION_MODE_FILE);
    save_permission_mode(&path, ApprovalPolicy::OnRequest).unwrap();

    let oversized = vec![b'a'; MAX_PERMISSION_MODE_BYTES as usize + 1];
    write_private_file(&path, &oversized, "permission settings").unwrap();
    let error = load_permission_mode(&path).unwrap_err();
    assert!(matches!(
        &error,
        PermissionModeSettingsError::TooLarge(error_path) if error_path == &path
    ));
    assert_eq!(
        error.to_string(),
        format!(
            "permission settings '{}' are larger than {MAX_PERMISSION_MODE_BYTES} bytes",
            path.display()
        )
    );
}

#[test]
fn permission_mode_settings_reject_invalid_utf8() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(PERMISSION_MODE_FILE);
    write_private_file(&path, &[0xff], "permission settings").unwrap();

    let error = load_permission_mode(&path).unwrap_err();
    assert!(matches!(
        &error,
        PermissionModeSettingsError::InvalidUtf8(error_path) if error_path == &path
    ));
    assert_eq!(
        error.to_string(),
        format!(
            "permission settings '{}' are not valid UTF-8",
            path.display()
        )
    );
}

#[test]
fn permission_mode_settings_reject_unknown_values() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(PERMISSION_MODE_FILE);
    write_private_file(&path, b"unknown-mode\n", "permission settings").unwrap();
    let expected_reason = ApprovalPolicy::parse("unknown-mode").unwrap_err();

    let error = load_permission_mode(&path).unwrap_err();
    assert!(matches!(
        &error,
        PermissionModeSettingsError::InvalidValue {
            path: error_path,
            reason,
        }
            if error_path == &path && *reason == expected_reason
    ));
    assert_eq!(
        error.to_string(),
        format!(
            "invalid permission settings '{}': {expected_reason}",
            path.display()
        )
    );
}

#[cfg(unix)]
#[test]
fn permission_mode_settings_reject_insecure_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(PERMISSION_MODE_FILE);
    save_permission_mode(&path, ApprovalPolicy::OnRequest).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

    let error = load_permission_mode(&path).unwrap_err();
    assert!(matches!(
        &error,
        PermissionModeSettingsError::Permissions(PrivatePermissionsError::Message(message))
            if message.contains("accessible by other users")
    ));
    assert!(error
        .to_string()
        .contains("accessible by other users; restrict its permissions"));
}

#[test]
fn permission_mode_save_errors_have_a_write_category() {
    let directory = TempDir::new();
    let regular_file = directory.path().join("not-a-directory");
    fs::write(&regular_file, b"file").unwrap();
    let path = regular_file.join(PERMISSION_MODE_FILE);

    let error = save_permission_mode(
        &path,
        ApprovalPolicy::Granular(GranularApprovalPolicy::default()),
    )
    .unwrap_err();
    assert!(matches!(
        &error,
        PermissionModeSettingsError::Write(PrivateFileWriteError::BeforeCommit { .. })
    ));
    assert!(
        std::error::Error::source(std::error::Error::source(&error).unwrap())
            .unwrap()
            .downcast_ref::<io::Error>()
            .is_some()
    );
    assert!(!error.to_string().is_empty());
}

#[cfg(unix)]
#[test]
fn permission_mode_settings_reject_symlinks() {
    use std::os::unix::fs::symlink;

    let directory = TempDir::new();
    let settings_directory = directory.path().join("rejentt");
    fs::create_dir_all(&settings_directory).unwrap();
    let path = settings_directory.join(PERMISSION_MODE_FILE);
    let target = directory.path().join("target");
    fs::write(&target, b"risk-based\n").unwrap();
    symlink(&target, &path).unwrap();

    let error = load_permission_mode(&path).unwrap_err();
    assert!(matches!(
        &error,
        PermissionModeSettingsError::NotRegularFile(error_path) if error_path == &path
    ));
    assert_eq!(
        error.to_string(),
        format!(
            "permission settings '{}' are not a regular file",
            path.display()
        )
    );
}

#[cfg(unix)]
#[test]
fn offline_process_settings_errors_preserve_diagnostics_without_document_contents() {
    use std::error::Error;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(OFFLINE_PROCESS_FILE);
    assert!(load_offline_process_configuration(&path).unwrap().is_none());

    fs::create_dir(&path).unwrap();
    let error = load_offline_process_configuration(&path).err().unwrap();
    assert!(matches!(
        error,
        OfflineProcessSettingsError::NotRegularFile(_)
    ));
    assert_eq!(
        error.to_string(),
        format!(
            "offline process settings '{}' are not a regular file",
            path.display()
        )
    );
    fs::remove_dir(&path).unwrap();

    write_private_file(
        &path,
        br#"{"version":"private-marker"}"#,
        "offline process settings",
    )
    .unwrap();
    let error = load_offline_process_configuration(&path).err().unwrap();
    assert!(matches!(
        error,
        OfflineProcessSettingsError::InvalidFormat(_)
    ));
    assert!(!format!("{error:?} {error}").contains("private-marker"));
    assert!(error.source().is_none());

    let error = load_offline_process_configuration(&path.join("child"))
        .err()
        .unwrap();
    assert!(matches!(
        error,
        OfflineProcessSettingsError::FileIo("inspect", _, _)
    ));
    assert!(error.source().unwrap().is::<io::Error>());
}

#[cfg(target_os = "linux")]
fn offline_process_roots(directory: &Path) -> (PathBuf, PathBuf) {
    let toolchain = directory.join("toolchain");
    let bin = toolchain.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let executable = std::env::current_exe().unwrap();
    fs::copy(&executable, bin.join("cargo")).unwrap();
    fs::copy(&executable, bin.join("rustc")).unwrap();
    let registry = directory.join("registry");
    fs::create_dir_all(&registry).unwrap();
    (toolchain, registry)
}

#[cfg(target_os = "linux")]
#[test]
fn offline_process_settings_round_trip_canonical_roots_in_a_private_versioned_file() {
    let directory = TempDir::new();
    let (toolchain, registry) = offline_process_roots(directory.path());
    let settings_path = directory.path().join("config/offline-process.json");

    save_offline_process_configuration(&settings_path, &toolchain, &registry).unwrap();
    let loaded = load_offline_process_configuration(&settings_path)
        .unwrap()
        .unwrap();

    assert_eq!(loaded.toolchain_root, fs::canonicalize(toolchain).unwrap());
    assert_eq!(loaded.registry_root, fs::canonicalize(registry).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(settings_path).unwrap().permissions().mode() & 0o077,
            0
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn offline_process_settings_reject_unknown_duplicate_and_unsupported_fields() {
    let directory = TempDir::new();
    let (toolchain, registry) = offline_process_roots(directory.path());
    let settings_path = directory.path().join("config/offline-process.json");
    let toolchain = fs::canonicalize(toolchain).unwrap();
    let registry = fs::canonicalize(registry).unwrap();
    let toolchain = serde_json::to_string(&toolchain).unwrap();
    let registry = serde_json::to_string(&registry).unwrap();

    for contents in [
        format!(r#"{{"version":2,"toolchain_root":{toolchain},"registry_root":{registry}}}"#),
        format!(
            r#"{{"version":1,"toolchain_root":{toolchain},"registry_root":{registry},"network":true}}"#
        ),
        format!(
            r#"{{"version":1,"version":1,"toolchain_root":{toolchain},"registry_root":{registry}}}"#
        ),
    ] {
        write_private_file(
            &settings_path,
            contents.as_bytes(),
            "offline process settings",
        )
        .unwrap();
        assert!(load_offline_process_configuration(&settings_path).is_err());
        fs::remove_file(&settings_path).unwrap();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn offline_process_settings_reject_overlapping_roots_before_capture() {
    let directory = TempDir::new();
    let parent = directory.path().join("roots");
    let child = parent.join("registry");
    fs::create_dir_all(&child).unwrap();

    assert!(prepare_offline_process_configuration(&parent, &child, directory.path()).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn offline_process_settings_reject_roots_containing_home_settings_on_save_and_load() {
    let directory = TempDir::new();
    let home = directory.path().join("home");
    let settings_directory = home.join(".config/rejentt");
    let settings_path = settings_directory.join(OFFLINE_PROCESS_FILE);
    let registry = directory.path().join("registry");
    fs::create_dir_all(&settings_directory).unwrap();
    fs::create_dir_all(&registry).unwrap();

    assert!(save_offline_process_configuration(&settings_path, &home, &registry).is_err());
    let home_alias = directory.path().join("home-alias");
    std::os::unix::fs::symlink(&home, &home_alias).unwrap();
    assert!(save_offline_process_configuration(&settings_path, &home_alias, &registry).is_err());

    let raw = OfflineProcessSettings {
        version: OFFLINE_PROCESS_SETTINGS_VERSION,
        toolchain_root: home.clone(),
        registry_root: registry,
    };
    write_private_file(
        &settings_path,
        &serde_json::to_vec(&raw).unwrap(),
        "offline process settings",
    )
    .unwrap();
    assert!(load_offline_process_configuration(&settings_path).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn offline_process_settings_reject_roots_inside_private_config_on_save_and_load() {
    let directory = TempDir::new();
    let home = directory.path().join("home");
    let settings_directory = home.join(".config/rejentt");
    let settings_path = settings_directory.join(OFFLINE_PROCESS_FILE);
    let toolchain = settings_directory.join("toolchain");
    let registry = home.join("registry");
    fs::create_dir_all(&toolchain).unwrap();
    fs::create_dir_all(&settings_directory).unwrap();
    fs::create_dir_all(&registry).unwrap();

    assert!(save_offline_process_configuration(&settings_path, &toolchain, &registry).is_err());
    let toolchain_alias = home.join("toolchain-alias");
    std::os::unix::fs::symlink(&toolchain, &toolchain_alias).unwrap();
    assert!(
        save_offline_process_configuration(&settings_path, &toolchain_alias, &registry).is_err()
    );

    let raw = OfflineProcessSettings {
        version: OFFLINE_PROCESS_SETTINGS_VERSION,
        toolchain_root: toolchain.clone(),
        registry_root: registry,
    };
    write_private_file(
        &settings_path,
        &serde_json::to_vec(&raw).unwrap(),
        "offline process settings",
    )
    .unwrap();
    assert!(load_offline_process_configuration(&settings_path).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn offline_process_settings_resolve_symlinked_roots_and_allow_home_siblings() {
    use std::os::unix::fs::symlink;

    let directory = TempDir::new();
    let home = directory.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let (toolchain, registry) = offline_process_roots(&home);
    let settings_directory = home.join(".config/rejentt");
    fs::create_dir_all(&settings_directory).unwrap();
    let settings_path = settings_directory.join(OFFLINE_PROCESS_FILE);
    let toolchain_alias = home.join("toolchain-alias");
    symlink(&toolchain, &toolchain_alias).unwrap();

    save_offline_process_configuration(&settings_path, &toolchain_alias, &registry).unwrap();
    let loaded = load_offline_process_configuration(&settings_path)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.toolchain_root, fs::canonicalize(toolchain).unwrap());
    assert_eq!(loaded.registry_root, fs::canonicalize(registry).unwrap());

    let config_alias = directory.path().join("config-alias");
    symlink(home.join(".config"), &config_alias).unwrap();
    let aliased_settings_path = config_alias.join("rejentt").join(OFFLINE_PROCESS_FILE);
    assert!(save_offline_process_configuration(
        &aliased_settings_path,
        &home,
        &home.join("registry")
    )
    .is_err());
}

#[cfg(unix)]
#[test]
fn permission_mode_io_errors_preserve_the_source() {
    let directory = TempDir::new();
    let regular_file = directory.path().join("not-a-directory");
    fs::write(&regular_file, b"file").unwrap();
    let path = regular_file.join(PERMISSION_MODE_FILE);

    let error = load_permission_mode(&path).unwrap_err();
    assert!(matches!(
        &error,
        PermissionModeSettingsError::Io {
            action: SettingsIoAction::Inspect,
            path: error_path,
            source,
        } if error_path == &path && source.kind() == io::ErrorKind::NotADirectory
    ));
    assert!(std::error::Error::source(&error).is_some());
    assert_eq!(
        error.to_string(),
        format!(
            "cannot inspect permission settings '{}': {}",
            path.display(),
            io::ErrorKind::NotADirectory
        )
    );
}

#[cfg(unix)]
#[test]
fn permission_mode_parent_inspection_errors_preserve_the_source() {
    use std::os::unix::fs::symlink;

    let directory = TempDir::new();
    let actual_directory = directory.path().join("actual");
    fs::create_dir(&actual_directory).unwrap();
    let actual_path = actual_directory.join(PERMISSION_MODE_FILE);
    save_permission_mode(&actual_path, ApprovalPolicy::OnRequest).unwrap();
    let parent_alias = directory.path().join("alias");
    symlink(&actual_directory, &parent_alias).unwrap();
    let path = parent_alias.join(PERMISSION_MODE_FILE);

    let error = load_permission_mode(&path).unwrap_err();
    assert!(matches!(
        &error,
        PermissionModeSettingsError::Permissions(PrivatePermissionsError::Io {
            action: "cannot inspect user configuration directory",
            path: error_path,
            ..
        }) if error_path == &parent_alias
    ));
    let permission_source = std::error::Error::source(&error).unwrap();
    assert!(std::error::Error::source(permission_source)
        .unwrap()
        .downcast_ref::<io::Error>()
        .is_some());
}

#[test]
fn saved_credentials_round_trip_and_error_without_secret_disclosure() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(CREDENTIALS_FILE);
    let secret = "test-token-never-print";
    let mut credentials = CredentialStore::empty();
    credentials.insert("OPENAI_API_KEY", secret.to_owned());
    save_credentials(&path, &mut credentials).unwrap();

    let serialized = fs::read(&path).unwrap();
    assert!(!String::from_utf8_lossy(&serialized).contains(secret));
    assert!(CredentialsEnvelope::parse(&serialized).is_ok());
    let loaded = load_credentials(&path).unwrap().unwrap();
    assert_eq!(loaded.get("OPENAI_API_KEY"), Some(secret));
    fs::write(&path, b"not json").unwrap();
    let error = match load_credentials(&path) {
        Err(error) => error,
        Ok(_) => panic!("invalid credentials must fail to load"),
    };
    assert!(matches!(error, CredentialStoreError::InvalidJson(_)));
    assert!(!error.to_string().contains(secret));
    assert_eq!(
        error.to_string(),
        format!(
            "credential store '{}' is invalid JSON; run `rejentt setup` to replace it",
            path.display()
        )
    );
}

#[test]
fn plaintext_provider_credentials_keep_their_names_in_the_explicit_migration_view() {
    let directory = TempDir::new();
    let path = directory.path().join("credentials.json");
    let original = br#"{"REJENTT_PROVIDER_MY_WORKER_API_KEY":"profile-secret","OPENAI_API_KEY":"existing-secret"}"#;
    write_private_file(&path, original, "credential store").unwrap();

    let credentials = load_legacy_credentials(&path).unwrap();

    assert_eq!(credentials.get("OPENAI_API_KEY"), Some("existing-secret"));
    assert_eq!(
        credentials.get("REJENTT_PROVIDER_MY_WORKER_API_KEY"),
        Some("profile-secret")
    );
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn unknown_and_current_provider_names_fail_without_replacing_the_document() {
    let directory = TempDir::new();
    let path = directory.path().join("credentials.json");
    let original = br#"{"UNKNOWN_PROVIDER_MY_WORKER_API_KEY":"old-secret","REJENTT_PROVIDER_MY_WORKER_API_KEY":"new-secret"}"#;
    write_private_file(&path, original, "credential store").unwrap();

    let error = credential_error(load_legacy_credentials(&path));

    assert!(matches!(error, CredentialStoreError::InvalidValue(_)));
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn unrecognized_encrypted_provider_name_preserves_the_previous_envelope_and_key() {
    let directory = TempDir::new();
    let path = directory.path().join(CREDENTIALS_FILE);
    let key_store = TestKeyStore::default();
    let key_reference = uuid::Uuid::new_v4().to_string();
    let key = [62_u8; 32];
    key_store.store(&key_reference, &key).unwrap();
    let values = BTreeMap::from([
        (
            "UNKNOWN_PROVIDER_MY_WORKER_API_KEY".to_owned(),
            "old-secret".to_owned(),
        ),
        (
            "REJENTT_PROVIDER_MY_WORKER_API_KEY".to_owned(),
            "new-secret".to_owned(),
        ),
    ]);
    let envelope = credential_vault::encrypt(
        &key,
        &key_reference,
        credential_vault::create_nonce().unwrap().as_slice(),
        SecretBytes::new(serde_json::to_vec(&values).unwrap()),
    )
    .unwrap();
    let original = credential_vault::serialize_envelope(&envelope).unwrap();
    write_private_file(&path, &original, "credential store").unwrap();

    let error = credential_error(load_credentials_using(
        &path,
        &key_store,
        open_private_file,
        &PrivateCredentialFileWriter,
    ));

    assert!(matches!(error, CredentialStoreError::InvalidValue(_)));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(key_store.retrieve(&key_reference).unwrap().as_slice(), key);
}

#[test]
fn combined_nvidia_migration_rejects_empty_input_and_reports_partial_commit() {
    let directory = TempDir::new();
    let root = directory.path().join("rejentt");
    let paths = UserSettingsPaths {
        model: root.join("config.toml"),
        credentials: root.join(CREDENTIALS_FILE),
        permission_mode: root.join(PERMISSION_MODE_FILE),
        provider_profiles: root.join(PROVIDER_PROFILES_FILE),
        model_evidence: root.join(MODEL_EVIDENCE_FILE),
        model_evidence_key: root.join(MODEL_EVIDENCE_KEY_FILE),
        offline_process: root.join(OFFLINE_PROCESS_FILE),
    };
    let plaintext = br#"{"OPENAI_API_KEY":"synthetic-shared"}"#;
    write_private_file(&paths.credentials, plaintext, "credential store").unwrap();
    let mut shared = load_legacy_credentials(&paths.credentials).unwrap();
    let mut isolated = CredentialStore::empty();
    let lock = lock_provider_settings(&paths).unwrap();
    assert!(save_nvidia_with_approved_migration(&paths, &mut shared, &mut isolated).is_err());
    assert!(fs::read(&paths.credentials).unwrap() == plaintext);

    isolated.insert(NVIDIA_NIM_API_KEY, "synthetic-nvidia".to_owned());
    let error = save_nvidia_migration_using(
        &paths,
        &mut shared,
        &mut isolated,
        &FailBeforeCredentialReplace,
    )
    .unwrap_err();
    assert!(error.contains("Shared credential migration completed"));
    assert!(!error.contains("synthetic"));
    assert!(!paths.nvidia_nim_credentials().try_exists().unwrap());
    assert!(!credential_journal_path(&paths.nvidia_nim_credentials())
        .try_exists()
        .unwrap());
    assert_eq!(
        load_credentials(&paths.credentials)
            .unwrap()
            .unwrap()
            .get("OPENAI_API_KEY"),
        Some("synthetic-shared")
    );
    drop(lock);
    remove_settings(&paths).unwrap();
}

#[test]
fn rotation_preflight_preserves_shared_credentials_until_vault_recovers() {
    struct NoWrites;
    impl CredentialFileWriter for NoWrites {
        fn write_journal(&self, _: &Path, _: &[u8]) -> Result<(), PrivateFileWriteError> {
            panic!("rotation must stop before journaling");
        }
        fn write_document(&self, _: &Path, _: &[u8]) -> Result<(), PrivateFileWriteError> {
            panic!("rotation must not replace the document");
        }
    }

    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(CREDENTIALS_FILE);
    let mut keys = TestKeyStore::default();
    let writer = PrivateCredentialFileWriter;
    let mut original = credentials_with_secret("first-key");
    original.insert("ANTHROPIC_API_KEY", "other-key".to_owned());
    save_credentials_using(&path, &mut original, &keys, &writer, false).unwrap();
    let old = original.key_reference.clone().unwrap();
    let committed = fs::read(&path).unwrap();

    let read = |keys: &TestKeyStore| {
        load_credentials_using(&path, keys, open_private_file, &NoWrites)
            .unwrap()
            .unwrap()
    };
    let mut pending = read(&keys);
    pending.insert("OPENAI_API_KEY", "updated-key".to_owned());
    keys.locked = true;
    assert!(matches!(
        save_credentials_using(&path, &mut pending, &keys, &NoWrites, false),
        Err(CredentialStoreError::VaultUnavailable)
    ));
    assert_eq!(pending.key_reference.as_ref(), Some(&old));
    assert_eq!(keys.key_count(), 1);
    assert_eq!(fs::read(&path).unwrap(), committed);
    assert!(!credential_journal_path(&path).try_exists().unwrap());
    keys.locked = false;
    let unchanged = read(&keys);
    assert_eq!(unchanged.get("OPENAI_API_KEY"), Some("first-key"));
    assert_eq!(unchanged.get("ANTHROPIC_API_KEY"), Some("other-key"));

    let mut fresh = read(&keys);
    fresh.insert("OPENAI_API_KEY", "updated-key".to_owned());
    save_credentials_using(&path, &mut fresh, &keys, &writer, false).unwrap();
    assert_ne!(fresh.key_reference.as_ref(), Some(&old));
    assert!(matches!(keys.retrieve(&old), Err(VaultError::MissingKey)));
    assert_eq!(keys.key_count(), 1);
    assert!(!credential_journal_path(&path).try_exists().unwrap());
    let updated = read(&keys);
    assert_eq!(updated.get("OPENAI_API_KEY"), Some("updated-key"));
    assert_eq!(updated.get("ANTHROPIC_API_KEY"), Some("other-key"));
}

#[test]
fn updates_rotate_the_key_and_removal_revokes_it() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(CREDENTIALS_FILE);
    let key_store = TestKeyStore::default();
    let writer = PrivateCredentialFileWriter;
    let mut credentials = credentials_with_secret("first-key");

    save_credentials_using(&path, &mut credentials, &key_store, &writer, false).unwrap();
    let first_reference = credentials.key_reference.clone().unwrap();
    assert_eq!(key_store.key_count(), 1);

    credentials.insert("OPENAI_API_KEY", "rotated-key".to_owned());
    save_credentials_using(&path, &mut credentials, &key_store, &writer, false).unwrap();
    let second_reference = credentials.key_reference.clone().unwrap();
    assert_ne!(first_reference, second_reference);
    assert_eq!(key_store.key_count(), 1);
    assert_eq!(
        load_credentials_using(&path, &key_store, open_private_file, &writer)
            .unwrap()
            .unwrap()
            .get("OPENAI_API_KEY"),
        Some("rotated-key")
    );

    remove_credentials_unlocked(&path, Some(second_reference), &key_store, &writer).unwrap();
    assert!(!path.exists());
    assert_eq!(key_store.key_count(), 0);
}

#[test]
fn unavailable_or_missing_vault_key_never_falls_back_to_plaintext() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(CREDENTIALS_FILE);
    let key_store = TestKeyStore::default();
    let writer = PrivateCredentialFileWriter;
    let mut credentials = credentials_with_secret("saved-secret");
    save_credentials_using(&path, &mut credentials, &key_store, &writer, false).unwrap();
    let serialized = fs::read(&path).unwrap();

    let locked_store = TestKeyStore {
        keys: Mutex::new(HashMap::new()),
        locked: true,
    };
    let locked = credential_error(load_credentials_using(
        &path,
        &locked_store,
        open_private_file,
        &writer,
    ));
    assert!(matches!(locked, CredentialStoreError::VaultUnavailable));
    assert_eq!(fs::read(&path).unwrap(), serialized);

    let reference = credentials.key_reference.as_deref().unwrap();
    key_store.delete(reference).unwrap();
    let missing = credential_error(load_credentials_using(
        &path,
        &key_store,
        open_private_file,
        &writer,
    ));
    assert!(matches!(missing, CredentialStoreError::MissingVaultKey(_)));
    assert_eq!(fs::read(&path).unwrap(), serialized);
}

#[test]
fn encrypted_references_are_scoped_to_the_key_that_created_them() {
    let directory = TempDir::new();
    let first_path = directory.path().join("first/credentials.json");
    let second_path = directory.path().join("second/credentials.json");
    let key_store = TestKeyStore::default();
    let writer = PrivateCredentialFileWriter;
    let mut first = credentials_with_secret("first-vault-secret");
    let mut second = credentials_with_secret("second-vault-secret");
    save_credentials_using(&first_path, &mut first, &key_store, &writer, false).unwrap();
    save_credentials_using(&second_path, &mut second, &key_store, &writer, false).unwrap();
    assert_ne!(
        first.key_reference.as_deref(),
        second.key_reference.as_deref()
    );
    assert_eq!(key_store.key_count(), 2);

    let mut first_envelope: serde_json::Value =
        serde_json::from_slice(&fs::read(&first_path).unwrap()).unwrap();
    first_envelope["key_reference"] = second.key_reference.clone().unwrap().into();
    write_private_file(
        &first_path,
        &serde_json::to_vec(&first_envelope).unwrap(),
        "credential store",
    )
    .unwrap();
    let error = credential_error(load_credentials_using(
        &first_path,
        &key_store,
        open_private_file,
        &writer,
    ));
    assert!(matches!(
        error,
        CredentialStoreError::AuthenticationFailed(_)
    ));
}

#[test]
fn tampered_ciphertext_is_rejected_without_secret_disclosure() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(CREDENTIALS_FILE);
    let key_store = TestKeyStore::default();
    let writer = PrivateCredentialFileWriter;
    let mut credentials = credentials_with_secret("tamper-test-secret");
    save_credentials_using(&path, &mut credentials, &key_store, &writer, false).unwrap();

    let mut envelope: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).unwrap()).expect("encrypted envelope is JSON");
    let ciphertext = envelope["ciphertext"]
        .as_str()
        .expect("ciphertext field is a string")
        .to_owned();
    let replacement = if ciphertext.starts_with('A') {
        'B'
    } else {
        'A'
    };
    envelope["ciphertext"] = format!("{replacement}{}", &ciphertext[1..]).into();
    write_private_file(
        &path,
        &serde_json::to_vec(&envelope).unwrap(),
        "credential store",
    )
    .unwrap();

    let error = credential_error(load_credentials_using(
        &path,
        &key_store,
        open_private_file,
        &writer,
    ));
    assert!(matches!(
        error,
        CredentialStoreError::AuthenticationFailed(_)
    ));
    assert!(!error.to_string().contains("tamper-test-secret"));
}

#[test]
fn interrupted_migration_before_replacement_preserves_plaintext_and_cleans_new_key() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(CREDENTIALS_FILE);
    let mut legacy = BTreeMap::new();
    legacy.insert("OPENAI_API_KEY".to_owned(), "legacy-secret".to_owned());
    let original = serde_json::to_vec(&legacy).unwrap();
    write_private_file(&path, &original, "credential store").unwrap();
    let mut credentials = CredentialStore {
        values: legacy,
        key_reference: None,
    };
    let key_store = TestKeyStore::default();

    let error = save_credentials_using(
        &path,
        &mut credentials,
        &key_store,
        &FailBeforeCredentialReplace,
        true,
    )
    .unwrap_err();

    assert!(matches!(
        error,
        CredentialStoreError::TransactionInterrupted(_)
    ));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(key_store.key_count(), 0);
    assert!(!credential_journal_path(&path).exists());
}

#[test]
fn next_load_recovers_a_committed_file_after_sync_uncertainty() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(CREDENTIALS_FILE);
    let key_store = TestKeyStore::default();
    let private_writer = PrivateCredentialFileWriter;
    let mut credentials = credentials_with_secret("interrupted-rotation");

    let error = save_credentials_using(
        &path,
        &mut credentials,
        &key_store,
        &CommitThenReportSyncFailure,
        false,
    )
    .unwrap_err();

    assert!(matches!(
        error,
        CredentialStoreError::TransactionInterrupted(_)
    ));
    assert_written_journal_version(&path);
    let loaded = load_credentials_using(&path, &key_store, open_private_file, &private_writer)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.get("OPENAI_API_KEY"), Some("interrupted-rotation"));
    assert!(!credential_journal_path(&path).exists());
    assert_eq!(key_store.key_count(), 1);
}

#[test]
fn credential_recovery_retains_keys_until_directory_sync_succeeds() {
    struct UnavailableDirectorySync;
    impl CredentialFileWriter for UnavailableDirectorySync {
        fn write_journal(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
            PrivateCredentialFileWriter.write_journal(path, bytes)
        }
        fn write_document(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
            PrivateCredentialFileWriter.write_document(path, bytes)
        }
        fn sync_document_directory(&self, _path: &Path) -> io::Result<()> {
            Err(io::Error::other("synthetic sync failure"))
        }
    }

    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(CREDENTIALS_FILE);
    let keys = TestKeyStore::default();
    let writer = PrivateCredentialFileWriter;
    let mut store = credentials_with_secret("first-fixture-token");
    store.insert("ANTHROPIC_API_KEY", "untouched-fixture-token".to_owned());
    save_credentials_using(&path, &mut store, &keys, &writer, false).unwrap();
    store.remove("OPENAI_API_KEY");
    assert!(save_credentials_using(
        &path,
        &mut store,
        &keys,
        &CommitThenReportSyncFailure,
        false
    )
    .is_err());
    assert_eq!(keys.key_count(), 2);
    let result =
        recover_credential_transaction(&path, &keys, open_private_file, &UnavailableDirectorySync);
    assert!(matches!(
        result,
        Err(CredentialStoreError::TransactionInterrupted(_))
    ));
    assert_eq!(keys.key_count(), 2);
    assert!(credential_journal_path(&path).exists());

    let loaded = load_credentials_using(&path, &keys, open_private_file, &writer)
        .unwrap()
        .unwrap();
    assert_eq!(
        loaded.get("ANTHROPIC_API_KEY"),
        Some("untouched-fixture-token")
    );
    assert!(loaded.get("OPENAI_API_KEY").is_none());
    assert_eq!(keys.key_count(), 1);
    assert!(!credential_journal_path(&path).exists());
}

#[test]
fn credential_recovery_does_not_report_success_before_journal_removal_sync() {
    struct FailRemovalSync(std::cell::Cell<usize>);
    impl CredentialFileWriter for FailRemovalSync {
        fn write_journal(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
            PrivateCredentialFileWriter.write_journal(path, bytes)
        }

        fn write_document(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
            PrivateCredentialFileWriter.write_document(path, bytes)
        }

        fn sync_document_directory(&self, path: &Path) -> io::Result<()> {
            let count = self.0.get() + 1;
            self.0.set(count);
            assert_eq!(credential_journal_path(path).exists(), count == 1);
            if count == 2 {
                return Err(io::Error::other("synthetic journal removal sync failure"));
            }
            PrivateCredentialFileWriter.sync_document_directory(path)
        }
    }

    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(CREDENTIALS_FILE);
    let keys = TestKeyStore::default();
    let writer = PrivateCredentialFileWriter;
    let mut store = credentials_with_secret("old-fixture-token");
    save_credentials_using(&path, &mut store, &keys, &writer, false).unwrap();
    store.insert("OPENAI_API_KEY", "new-fixture-token".to_owned());
    assert!(save_credentials_using(
        &path,
        &mut store,
        &keys,
        &CommitThenReportSyncFailure,
        false
    )
    .is_err());

    let sync = FailRemovalSync(std::cell::Cell::new(0));
    let result = recover_credential_transaction(&path, &keys, open_private_file, &sync);
    assert!(matches!(
        result,
        Err(CredentialStoreError::TransactionInterrupted(_))
    ));
    assert_eq!(sync.0.get(), 2);
    assert!(!credential_journal_path(&path).exists());
    #[cfg(unix)]
    {
        // The journal is no longer visible, but a recovery-only retry must
        // still verify the cleanup. A failure does not rewrite the store.
        let before = fs::read(&path).unwrap();
        let retry = FailRemovalSync(std::cell::Cell::new(1));
        assert!(matches!(
            load_credentials_for_setup_using(&path, &keys, &retry, || Ok(true)),
            Err(CredentialStoreError::TransactionInterrupted(_))
        ));
        assert_eq!(retry.0.get(), 2);
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(
            load_credentials_for_setup_using(&path, &keys, &writer, || Ok(true))
                .unwrap()
                .unwrap()
                .get("OPENAI_API_KEY"),
            Some("new-fixture-token")
        );
        assert_eq!(fs::read(&path).unwrap(), before);

        // An absent document after removal still retries if the lock remains.
        let absent = directory.path().join("absent").join(CREDENTIALS_FILE);
        let never_used = FailRemovalSync(std::cell::Cell::new(1));
        assert!(
            load_credentials_for_setup_using(&absent, &keys, &never_used, || Ok(true))
                .unwrap()
                .is_none()
        );
        assert_eq!(never_used.0.get(), 1);
        assert!(!absent.parent().unwrap().exists());
        drop(CredentialFileLock::acquire(&absent).unwrap());
        assert!(matches!(
            load_credentials_for_setup_using(&absent, &keys, &never_used, || Ok(true)),
            Err(CredentialStoreError::TransactionInterrupted(_))
        ));
        assert_eq!(never_used.0.get(), 2);
        assert!(
            load_credentials_for_setup_using(&absent, &keys, &writer, || Ok(true))
                .unwrap()
                .is_none()
        );
        assert!(!absent.exists());
    }
    assert_eq!(keys.key_count(), 1);
    assert_eq!(
        load_credentials_using(&path, &keys, open_private_file, &writer)
            .unwrap()
            .unwrap()
            .get("OPENAI_API_KEY"),
        Some("new-fixture-token")
    );
}

#[cfg(unix)]
#[test]
fn reset_retries_sync_of_an_already_absent_isolated_store_under_its_lock() {
    struct RetrySync {
        calls: std::cell::Cell<usize>,
        fail: bool,
    }
    impl CredentialFileWriter for RetrySync {
        fn write_document(&self, _path: &Path, _bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
            panic!("reset must not write an absent credential document")
        }
        fn write_journal(&self, _path: &Path, _bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
            panic!("reset must not write a journal for an already absent credential document")
        }
        fn sync_document_directory(&self, path: &Path) -> io::Result<()> {
            let lock = open_private_file(&path.with_file_name(CREDENTIAL_LOCK_FILE))?;
            let error = FileExt::try_lock_exclusive(&lock).unwrap_err();
            assert_eq!(
                error.raw_os_error(),
                fs2::lock_contended_error().raw_os_error()
            );
            self.calls.set(self.calls.get() + 1);
            if self.fail {
                return Err(io::Error::other("synthetic reset cleanup sync failure"));
            }
            PrivateCredentialFileWriter.sync_document_directory(path)
        }
    }
    let dir = TempDir::new();
    let isolated = dir.path().join("nvidia-nim").join(CREDENTIALS_FILE);
    drop(CredentialFileLock::acquire(&isolated).unwrap());
    let keys = TestKeyStore::default();
    let mut sync = RetrySync {
        calls: std::cell::Cell::new(0),
        fail: true,
    };
    assert!(matches!(
        remove_credentials_using(&isolated, &keys, &sync),
        Err(CredentialStoreError::TransactionInterrupted(path)) if path == isolated
    ));
    assert_eq!(sync.calls.get(), 1);
    sync.fail = false;
    remove_credentials_using(&isolated, &keys, &sync).unwrap();
    assert_eq!(sync.calls.get(), 2);
    assert!(!isolated.exists());
    assert!(!credential_journal_path(&isolated).exists());
    assert_eq!(keys.key_count(), 0);
}

#[cfg(unix)]
#[test]
fn saved_credentials_and_parent_directory_have_private_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(CREDENTIALS_FILE);
    let mut credentials = CredentialStore::empty();
    credentials.insert("OPENAI_API_KEY", "test-token".to_owned());
    save_credentials(&path, &mut credentials).unwrap();

    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

#[test]
fn model_defaults_are_written_without_secrets() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join("config.toml");
    save_model_defaults(&path, "openai", "gpt-4.1").unwrap();
    let contents = fs::read_to_string(path).unwrap();
    assert_eq!(contents, "provider = \"openai\"\nmodel = \"gpt-4.1\"\n");
    assert!(!contents.contains("API_KEY"));
}

#[test]
fn routing_model_configuration_round_trips_optional_settings() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join("config.toml");

    save_model_configuration(
        &path,
        "openai",
        "gpt-4.1",
        RoutingMode::Automatic,
        true,
        Some(25_000),
    )
    .unwrap();

    let defaults = super::super::config::load_model_defaults(&path)
        .unwrap()
        .expect("saved routing defaults");
    assert_eq!(defaults.provider.as_deref(), Some("openai"));
    assert_eq!(defaults.model, "gpt-4.1");
    assert_eq!(defaults.routing_mode, RoutingMode::Automatic);
    assert!(defaults.allow_cross_provider_data_transfer);
    assert_eq!(defaults.fallback_budget_micro_usd, Some(25_000));
}

#[test]
fn model_defaults_round_trip_quotes_and_backslashes() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join("config.toml");
    let model = r#"model "quoted" \\ path"#;

    save_model_defaults(&path, "openai", model).unwrap();

    let defaults = super::super::config::load_model_defaults(&path)
        .unwrap()
        .expect("saved model defaults");
    assert_eq!(defaults.model, model);
}

#[cfg(unix)]
#[test]
fn rejects_private_file_metadata_owned_by_another_user() {
    use std::os::unix::fs::MetadataExt;

    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(CREDENTIALS_FILE);
    let mut credentials = CredentialStore::empty();
    credentials.insert("OPENAI_API_KEY", "test-token".to_owned());
    save_credentials(&path, &mut credentials).unwrap();
    let opened = open_private_file(&path).unwrap();
    let metadata = opened.metadata().unwrap();
    let another_uid = metadata.uid().wrapping_add(1);

    let error = ensure_private_metadata_for_user(&path, &metadata, another_uid, "credential store")
        .unwrap_err();

    assert!(error.to_string().contains("not owned by the current user"));
}

#[cfg(unix)]
#[test]
fn opening_a_fifo_does_not_block_before_descriptor_validation() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let directory = TempDir::new();
    let path = directory.path().join("credential-store");
    let encoded_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `encoded_path` is NUL-terminated and `mkfifo` does not retain it.
    let result = unsafe { libc::mkfifo(encoded_path.as_ptr(), 0o600) };
    assert_eq!(result, 0, "create FIFO fixture");

    let opened = open_private_file(&path).expect("nonblocking FIFO open");

    assert!(!opened.metadata().unwrap().is_file());
}

#[cfg(unix)]
#[test]
fn credential_permissions_are_checked_on_the_opened_file() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join(CREDENTIALS_FILE);
    let mut credentials = CredentialStore::empty();
    credentials.insert("OPENAI_API_KEY", "test-token".to_owned());
    save_credentials(&path, &mut credentials).unwrap();

    let result = super::load_credentials_with_open_file(&path, |path| {
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        open_private_file(path)
    });

    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("opened credential file with unsafe permissions must be rejected"),
    };
    assert!(std::error::Error::source(&error)
        .unwrap()
        .is::<PrivatePermissionsError>());
    assert!(error.to_string().contains("accessible by other users"));
}

#[test]
fn journal_write_failure_retains_the_private_write_outcome() {
    let directory = TempDir::new();
    let path = directory.path().join("credentials.json");
    fs::create_dir(credential_journal_path(&path)).unwrap();
    let journal = CredentialTransaction {
        version: CREDENTIAL_TRANSACTION_VERSION,
        old_key_reference: None,
        new_key_reference: None,
    };
    let error =
        write_credential_journal(&path, &journal, &PrivateCredentialFileWriter).unwrap_err();
    assert_eq!(
        error.to_string(),
        CredentialStoreError::TransactionInterrupted(path.clone()).to_string()
    );
    assert!(matches!(
        std::error::Error::source(&error)
            .and_then(|cause| cause.downcast_ref::<PrivateFileWriteError>()),
        Some(PrivateFileWriteError::BeforeCommit { .. })
    ));
    assert!(!path.exists());
}

#[test]
fn reports_a_directory_sync_failure_after_the_file_was_saved() {
    let directory = TempDir::new();
    let path = directory.path().join("rejentt").join("config.toml");
    let mut sync_calls = 0;

    let error = write_private_file_with_outcome(
        &path,
        b"saved contents",
        "model configuration",
        |parent| {
            sync_calls += 1;
            assert_eq!(parent, path.parent().unwrap());
            assert_eq!(fs::read(&path).unwrap(), b"saved contents");
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        },
    )
    .unwrap_err();

    assert_eq!(sync_calls, 1);
    assert!(matches!(error, PrivateFileWriteError::AfterCommit { .. }));
    assert!(error.to_string().contains("saved"));
    assert!(error.to_string().contains("sync"));
    assert_eq!(fs::read(path).unwrap(), b"saved contents");
}

#[test]
fn nvidia_interrupted_save_never_replays_against_shared_credentials() {
    for shared_exists in [false, true] {
        let directory = TempDir::new();
        let root = directory.path().join("rejentt");
        let paths = UserSettingsPaths {
            model: root.join("config.toml"),
            credentials: root.join(CREDENTIALS_FILE),
            permission_mode: root.join(PERMISSION_MODE_FILE),
            provider_profiles: root.join(PROVIDER_PROFILES_FILE),
            model_evidence: root.join(MODEL_EVIDENCE_FILE),
            model_evidence_key: root.join(MODEL_EVIDENCE_KEY_FILE),
            offline_process: root.join(OFFLINE_PROCESS_FILE),
        };
        let key_store = TestKeyStore::default();
        let writer = PrivateCredentialFileWriter;
        if shared_exists {
            save_credentials_using(
                &paths.credentials,
                &mut credentials_with_secret("synthetic-existing"),
                &key_store,
                &writer,
                false,
            )
            .unwrap();
        }
        let shared_before = fs::read(&paths.credentials).ok();
        let nvidia = paths.nvidia_nim_credentials();
        let mut credential = CredentialStore::empty();
        credential.insert(
            NVIDIA_NIM_API_KEY,
            "synthetic-interrupted-nvidia".to_owned(),
        );
        let result = save_credentials_using(
            &nvidia,
            &mut credential,
            &key_store,
            &CommitThenReportSyncFailure,
            false,
        );
        assert!(matches!(
            result,
            Err(CredentialStoreError::TransactionInterrupted(_))
        ));
        assert!(credential_journal_path(&nvidia).exists());

        let shared =
            load_credentials_using(&paths.credentials, &key_store, open_private_file, &writer)
                .expect("shared reader must not see NVIDIA journal");
        assert_eq!(shared.is_some(), shared_exists);
        assert_eq!(fs::read(&paths.credentials).ok(), shared_before);
        assert!(
            credential_journal_path(&nvidia).exists(),
            "only the NVIDIA reader can recover its journal"
        );
        let recovered = load_credentials_using(&nvidia, &key_store, open_private_file, &writer)
            .unwrap()
            .unwrap();
        assert!(recovered.get(NVIDIA_NIM_API_KEY) == Some("synthetic-interrupted-nvidia"));
        assert!(!credential_journal_path(&nvidia).exists());
        assert_eq!(key_store.key_count(), 1 + usize::from(shared_exists));
    }
}

#[test]
fn nvidia_reset_error_does_not_prevent_unrelated_security_cleanup() {
    let directory = TempDir::new();
    let root = directory.path().join("rejentt");
    let paths = UserSettingsPaths {
        model: root.join("config.toml"),
        credentials: root.join(CREDENTIALS_FILE),
        permission_mode: root.join(PERMISSION_MODE_FILE),
        provider_profiles: root.join(PROVIDER_PROFILES_FILE),
        model_evidence: root.join(MODEL_EVIDENCE_FILE),
        model_evidence_key: root.join(MODEL_EVIDENCE_KEY_FILE),
        offline_process: root.join(OFFLINE_PROCESS_FILE),
    };
    save_credentials(
        &paths.credentials,
        &mut credentials_with_secret("synthetic-reset-key"),
    )
    .unwrap();
    for file in [
        &paths.model,
        &paths.provider_profiles,
        &paths.model_evidence,
        &paths.model_evidence_key,
        &paths.offline_process,
        &paths.permission_mode,
    ] {
        fs::write(file, b"synthetic-settings").unwrap();
    }
    let broken_store = paths.nvidia_nim_credentials();
    fs::create_dir_all(&broken_store).unwrap();

    let error = remove_settings(&paths).unwrap_err();
    assert!(
        matches!(error, SettingsResetError::Credentials(CredentialStoreError::NotRegularFile(ref path)) if path == &broken_store)
    );
    for file in [
        &paths.credentials,
        &paths.model,
        &paths.provider_profiles,
        &paths.model_evidence,
        &paths.model_evidence_key,
        &paths.offline_process,
        &paths.permission_mode,
    ] {
        assert!(
            !file.exists(),
            "unrelated settings should be removed: {}",
            file.display()
        );
    }
    assert!(
        broken_store.is_dir(),
        "do not silently remove or ignore the unsupported store"
    );
}

#[test]
fn nvidia_reset_clears_both_vaults_before_removing_permission_settings() {
    let directory = TempDir::new();
    let root = directory.path().join("rejentt");
    let paths = UserSettingsPaths {
        model: root.join("config.toml"),
        credentials: root.join(CREDENTIALS_FILE),
        permission_mode: root.join(PERMISSION_MODE_FILE),
        provider_profiles: root.join(PROVIDER_PROFILES_FILE),
        model_evidence: root.join(MODEL_EVIDENCE_FILE),
        model_evidence_key: root.join(MODEL_EVIDENCE_KEY_FILE),
        offline_process: root.join(OFFLINE_PROCESS_FILE),
    };
    save_credentials(
        &paths.credentials,
        &mut credentials_with_secret("synthetic-shared-reset"),
    )
    .unwrap();
    let nvidia = paths.nvidia_nim_credentials();
    let mut values = CredentialStore::empty();
    values.insert(NVIDIA_NIM_API_KEY, "synthetic-isolated-reset".to_owned());
    save_credentials(&nvidia, &mut values).unwrap();
    fs::create_dir(&paths.permission_mode).unwrap();

    let error = remove_settings(&paths).unwrap_err();
    assert!(matches!(error, SettingsResetError::File(_)));
    assert!(error.to_string().contains("permission settings"));
    assert!(paths.permission_mode.is_dir());
    assert!(load_credentials(&paths.credentials).unwrap().is_none());
    assert!(load_credentials(&nvidia).unwrap().is_none());
}

#[test]
fn nvidia_reset_reports_vault_and_settings_cleanup_errors_together() {
    let directory = TempDir::new();
    let root = directory.path().join("rejentt");
    let paths = UserSettingsPaths {
        model: root.join("config.toml"),
        credentials: root.join(CREDENTIALS_FILE),
        permission_mode: root.join(PERMISSION_MODE_FILE),
        provider_profiles: root.join(PROVIDER_PROFILES_FILE),
        model_evidence: root.join(MODEL_EVIDENCE_FILE),
        model_evidence_key: root.join(MODEL_EVIDENCE_KEY_FILE),
        offline_process: root.join(OFFLINE_PROCESS_FILE),
    };
    save_credentials(
        &paths.credentials,
        &mut credentials_with_secret("synthetic-shared-reset"),
    )
    .unwrap();
    let broken_store = paths.nvidia_nim_credentials();
    fs::create_dir_all(&broken_store).unwrap();
    fs::create_dir(&paths.permission_mode).unwrap();
    let links = crate::cli::provider_profiles::catalog_links_path(&paths.provider_profiles);
    fs::create_dir(&links).unwrap();
    fs::write(&paths.model_evidence, b"fixture evidence").unwrap();

    let diagnostic = remove_settings(&paths).unwrap_err().to_string();
    assert!(
        diagnostic.contains("provider catalog links"),
        "{diagnostic}"
    );
    assert!(!paths.model_evidence.exists());
    assert!(links.is_dir());
    assert!(
        diagnostic.contains(&broken_store.display().to_string()),
        "{diagnostic}"
    );
    assert!(diagnostic.contains("permission settings"), "{diagnostic}");
    assert!(load_credentials(&paths.credentials).unwrap().is_none());
    assert!(broken_store.is_dir());
}

#[test]
fn nvidia_reset_reports_unusable_serialization_lock_without_changes() {
    let directory = TempDir::new();
    let root = directory.path().join("rejentt");
    let paths = UserSettingsPaths {
        model: root.join("config.toml"),
        credentials: root.join(CREDENTIALS_FILE),
        permission_mode: root.join(PERMISSION_MODE_FILE),
        provider_profiles: root.join(PROVIDER_PROFILES_FILE),
        model_evidence: root.join(MODEL_EVIDENCE_FILE),
        model_evidence_key: root.join(MODEL_EVIDENCE_KEY_FILE),
        offline_process: root.join(OFFLINE_PROCESS_FILE),
    };
    save_credentials(
        &paths.credentials,
        &mut credentials_with_secret("synthetic-guarded-reset"),
    )
    .unwrap();
    fs::write(&paths.model, b"synthetic-defaults").unwrap();
    let lock = root.join("provider-settings.lock");
    fs::create_dir(&lock).unwrap();

    let error = remove_settings(&paths).unwrap_err();
    assert!(matches!(error, SettingsResetError::Credentials(_)));
    assert!(error.to_string().contains("provider-settings.lock"));
    assert!(paths.credentials.is_file());
    assert_eq!(fs::read(&paths.model).unwrap(), b"synthetic-defaults");
    assert!(lock.is_dir());
}

#[test]
fn reset_stops_before_removing_settings_if_confirmation_generation_cannot_advance() {
    let directory = TempDir::new();
    let root = directory.path().join("rejentt");
    let paths = UserSettingsPaths {
        model: root.join("config.toml"),
        credentials: root.join(CREDENTIALS_FILE),
        permission_mode: root.join(PERMISSION_MODE_FILE),
        provider_profiles: root.join(PROVIDER_PROFILES_FILE),
        model_evidence: root.join(MODEL_EVIDENCE_FILE),
        model_evidence_key: root.join(MODEL_EVIDENCE_KEY_FILE),
        offline_process: root.join(OFFLINE_PROCESS_FILE),
    };
    save_credentials(
        &paths.credentials,
        &mut credentials_with_secret("synthetic-guarded-reset"),
    )
    .unwrap();
    let isolated = paths.nvidia_nim_credentials();
    let mut isolated_values = CredentialStore::empty();
    isolated_values.insert(NVIDIA_NIM_API_KEY, "synthetic-isolated-reset".to_owned());
    save_credentials(&isolated, &mut isolated_values).unwrap();
    fs::write(&paths.model, b"synthetic-defaults").unwrap();
    let marker = root.join(PROVIDER_PROFILE_EPOCH_FILE);
    fs::create_dir(&marker).unwrap();
    let recovery_marker = root.join(PROVIDER_PROFILE_RECOVERY_EPOCH_FILE);
    fs::create_dir(&recovery_marker).unwrap();

    let error = remove_settings(&paths).unwrap_err();
    assert!(matches!(error, SettingsResetError::Multiple(_, _)));
    assert!(error.to_string().contains("reset stopped before deleting"));
    assert!(load_credentials(&paths.credentials).unwrap().is_some());
    assert!(load_credentials(&isolated).unwrap().is_some());
    assert_eq!(fs::read(&paths.model).unwrap(), b"synthetic-defaults");

    fs::remove_dir(&recovery_marker).unwrap();
    fs::create_dir(&paths.provider_profiles).unwrap();
    let cleanup = remove_settings(&paths).unwrap_err();
    assert!(matches!(cleanup, SettingsResetError::File(_)));
    assert!(!paths.credentials.exists());
    assert!(!isolated.exists());
    let first_recovery = provider_profile_epoch(&paths).unwrap().unwrap();
    assert!(paths.model.exists());

    fs::remove_dir(&paths.provider_profiles).unwrap();
    remove_settings(&paths).unwrap();
    assert!(!paths.model.exists());
    assert!(marker.is_dir());
    assert_ne!(
        provider_profile_epoch(&paths).unwrap(),
        Some(first_recovery)
    );
}

#[test]
fn nvidia_reset_waits_for_the_first_credential_writer() {
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
    use std::thread;
    use std::time::{Duration, Instant};

    struct PauseBeforeJournal {
        entered: Sender<()>,
        resume: Receiver<()>,
        model: PathBuf,
    }

    impl CredentialFileWriter for PauseBeforeJournal {
        fn write_journal(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
            self.entered.send(()).unwrap();
            self.resume.recv_timeout(Duration::from_secs(10)).unwrap();
            PrivateCredentialFileWriter.write_journal(path, bytes)
        }

        fn write_document(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
            PrivateCredentialFileWriter.write_document(path, bytes)?;
            save_model_configuration(
                &self.model,
                "nvidia_nim",
                "nvidia/test-model",
                super::super::config::RoutingMode::Manual,
                false,
                None,
            )
            .expect("publish synthetic model defaults while the writer holds its lock");
            Ok(())
        }
    }

    let directory = TempDir::new();
    let root = directory.path().join("rejentt");
    let paths = UserSettingsPaths {
        model: root.join("config.toml"),
        credentials: root.join(CREDENTIALS_FILE),
        permission_mode: root.join(PERMISSION_MODE_FILE),
        provider_profiles: root.join(PROVIDER_PROFILES_FILE),
        model_evidence: root.join(MODEL_EVIDENCE_FILE),
        model_evidence_key: root.join(MODEL_EVIDENCE_KEY_FILE),
        offline_process: root.join(OFFLINE_PROCESS_FILE),
    };
    save_credentials(
        &paths.credentials,
        &mut credentials_with_secret("synthetic-existing"),
    )
    .unwrap();
    fs::write(&paths.model, b"synthetic-settings").unwrap();
    fs::write(&paths.permission_mode, b"synthetic-permission").unwrap();
    let nvidia = paths.nvidia_nim_credentials();
    let (entered, writing) = mpsc::channel();
    let (resume, waiting) = mpsc::channel();
    let (finished, exiting) = mpsc::channel();

    thread::scope(|scope| {
        let dest = &nvidia;
        let model = paths.model.clone();
        let writer = scope.spawn(move || {
            let mut values = CredentialStore::empty();
            values.insert(NVIDIA_NIM_API_KEY, "synthetic-concurrent-nvidia".to_owned());
            save_credentials_using(
                dest,
                &mut values,
                &*credential_vault::default_master_key_store(),
                &PauseBeforeJournal {
                    entered,
                    resume: waiting,
                    model,
                },
                false,
            )
        });
        writing.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!nvidia.exists());
        assert!(!credential_journal_path(&nvidia).exists());

        let paths = &paths;
        let reset = scope.spawn(move || finished.send(remove_settings(paths)).unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        while paths.credentials.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let shared_reset_complete = !paths.credentials.exists();
        let unrelated_settings_untouched = paths.permission_mode.exists();
        let early = exiting.recv_timeout(Duration::from_millis(500));

        resume.send(()).unwrap();
        writer.join().unwrap().unwrap();
        reset.join().unwrap();
        assert!(
            shared_reset_complete,
            "shared vault reset should finish before waiting on NVIDIA"
        );
        assert!(
            unrelated_settings_untouched,
            "unrelated settings deletion must wait for both vaults"
        );
        assert!(
            matches!(early, Err(RecvTimeoutError::Timeout)),
            "reset finished before the first NVIDIA writer could commit"
        );
        exiting
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert!(!nvidia.exists(), "reset left a usable NVIDIA credential");
        assert!(
            !paths.model.exists(),
            "reset left concurrent NVIDIA model defaults behind"
        );
        assert!(!credential_journal_path(&nvidia).exists());
    });
}

#[test]
fn nvidia_reset_serializes_with_the_complete_provider_settings_commit() {
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread;
    use std::time::Duration;

    let directory = TempDir::new();
    let root = directory.path().join("rejentt");
    let paths = UserSettingsPaths {
        model: root.join("config.toml"),
        credentials: root.join(CREDENTIALS_FILE),
        permission_mode: root.join(PERMISSION_MODE_FILE),
        provider_profiles: root.join(PROVIDER_PROFILES_FILE),
        model_evidence: root.join(MODEL_EVIDENCE_FILE),
        model_evidence_key: root.join(MODEL_EVIDENCE_KEY_FILE),
        offline_process: root.join(OFFLINE_PROCESS_FILE),
    };
    let settings = lock_provider_settings(&paths).unwrap();
    let nvidia = paths.nvidia_nim_credentials();
    let mut values = CredentialStore::empty();
    values.insert(
        NVIDIA_NIM_API_KEY,
        "synthetic-paired-settings-key".to_owned(),
    );
    save_credentials(&nvidia, &mut values).unwrap();
    fs::write(&paths.permission_mode, b"synthetic-existing-permissions").unwrap();

    let (entered, entering) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    thread::scope(|scope| {
        let paths = &paths;
        let reset = scope.spawn(move || {
            entered.send(()).unwrap();
            done.send(remove_settings(paths)).unwrap();
        });
        entering.recv_timeout(Duration::from_secs(5)).unwrap();
        let early = finished.recv_timeout(Duration::from_millis(500));
        let settings_unchanged = paths.permission_mode.exists() && nvidia.exists();
        save_model_configuration(
            &paths.model,
            "nvidia_nim",
            "nvidia/test-model",
            super::super::config::RoutingMode::Manual,
            false,
            None,
        )
        .unwrap();
        drop(settings);
        reset.join().unwrap();
        assert!(matches!(early, Err(RecvTimeoutError::Timeout)));
        assert!(
            settings_unchanged,
            "reset modified settings before provider commit"
        );
        finished
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert!(!paths.model.exists());
        assert!(!nvidia.exists());
        assert!(!paths.permission_mode.exists());
    });
}

#[test]
fn credential_browse_does_not_create_settings_or_recover_an_interrupted_write() {
    let dir = TempDir::new();
    let path = dir.path().join("rejentt").join(CREDENTIALS_FILE);
    let key_store = TestKeyStore::default();
    assert!(load_credentials_for_browse_using(&path, &key_store)
        .unwrap()
        .is_none());
    assert!(!path.parent().unwrap().exists());

    let mut credentials = credentials_with_secret("synthetic-browse-test");
    assert!(matches!(
        save_credentials_using(
            &path,
            &mut credentials,
            &key_store,
            &CommitThenReportSyncFailure,
            false,
        ),
        Err(CredentialStoreError::TransactionInterrupted(_))
    ));
    let journal = credential_journal_path(&path);
    let journal_bytes = fs::read(&journal).unwrap();
    let original_document = fs::read(&path).unwrap();
    let key_count = key_store.key_count();

    assert!(matches!(
        load_credentials_for_browse_using(&path, &key_store),
        Err(CredentialStoreError::TransactionInterrupted(_))
    ));
    assert_eq!(fs::read(&journal).unwrap(), journal_bytes);
    assert_eq!(fs::read(&path).unwrap(), original_document);
    assert_eq!(key_store.key_count(), key_count);

    {
        let _writer_lock = CredentialFileLock::acquire(&path).unwrap();
        assert!(matches!(
            load_credentials_for_browse_using(&path, &key_store),
            Err(CredentialStoreError::Io { .. })
        ));
    }
    assert_eq!(fs::read(&journal).unwrap(), journal_bytes);
    // Normal setup/task loading still owns recovery.
    load_credentials_using(
        &path,
        &key_store,
        open_private_file,
        &PrivateCredentialFileWriter,
    )
    .unwrap();
    assert!(!journal.exists());
    let saved = load_credentials_for_browse_using(&path, &key_store)
        .unwrap()
        .unwrap();
    assert_eq!(saved.get("OPENAI_API_KEY"), Some("synthetic-browse-test"));
    assert_eq!(fs::read(&path).unwrap(), original_document);
}

#[cfg(unix)]
#[test]
fn settings_directory_sync_retries_visible_nested_ancestors_after_a_parent_failure() {
    let root = TempDir::new();
    let config_root = root.path().join("fresh-home").join(".config");
    let directory = config_root.join("rejentt");
    let paths = UserSettingsPaths {
        model: directory.join("config.toml"),
        credentials: directory.join("credentials.json"),
        permission_mode: directory.join("permission-mode"),
        provider_profiles: directory.join("provider-profiles.json"),
        model_evidence: directory.join("model-evidence.json"),
        model_evidence_key: directory.join("model-evidence.key"),
        offline_process: directory.join("offline-process.json"),
    };
    assert!(!config_root.parent().unwrap().exists());
    let lock = lock_provider_settings(&paths).unwrap();
    let resolved = directory.canonicalize().unwrap();
    let expected: Vec<_> = resolved.ancestors().skip(1).map(Path::to_owned).collect();
    assert!(expected[0].ends_with(".config"));
    assert!(expected[1].ends_with("fresh-home"));
    let mut attempted = Vec::new();
    let error = sync_provider_settings_entry_using(&paths, |parent| {
        attempted.push(parent.to_owned());
        if parent == expected[1] {
            return Err(io::Error::other("synthetic home sync failure"));
        }
        Ok(())
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(attempted, expected[..2]);

    use std::os::unix::fs::PermissionsExt;
    let original_mode = fs::metadata(&expected[1]).unwrap().permissions();
    fs::set_permissions(&expected[1], fs::Permissions::from_mode(0o500)).unwrap();
    attempted.clear();
    let retry = sync_provider_settings_entry_using(&paths, |parent| {
        attempted.push(parent.to_owned());
        if parent == expected[1] {
            sync_parent_directory(parent)?;
        }
        Ok(())
    });
    fs::set_permissions(&expected[1], original_mode).unwrap();
    retry.unwrap();
    assert_eq!(attempted, expected);
    assert!(!paths.model.exists());
    assert!(!paths.credentials.exists());
    assert!(!paths.provider_profiles.exists());
    drop(lock);
}

#[cfg(unix)]
#[test]
fn settings_sync_fails_closed_at_an_unreadable_search_only_ancestor() {
    use std::os::unix::fs::PermissionsExt;
    // An elevated runner cannot exercise this denial.
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let root = TempDir::new();
    let boundary = root.path().join("traverse");
    let directory = boundary.join("config").join("rejentt");
    fs::create_dir_all(&directory).unwrap();
    let paths = UserSettingsPaths {
        model: directory.join("config.toml"),
        credentials: directory.join("credentials.json"),
        permission_mode: directory.join("permission-mode"),
        provider_profiles: directory.join("provider-profiles.json"),
        model_evidence: directory.join("model-evidence.json"),
        model_evidence_key: directory.join("model-evidence.key"),
        offline_process: directory.join("offline-process.json"),
    };
    fs::set_permissions(&boundary, fs::Permissions::from_mode(0o111)).unwrap();
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            File::open(&boundary).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let _guard = lock_provider_settings(&paths)?;
        let error = sync_provider_settings_entry(&paths).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error
            .to_string()
            .contains("ancestor durability could not be verified"));
        assert!(!paths.model.exists());
        Ok(())
    })();
    fs::set_permissions(&boundary, fs::Permissions::from_mode(0o700)).unwrap();
    result.unwrap();
}

#[cfg(unix)]
#[test]
fn reset_cleanup_retries_settings_sync_after_unlinks_are_visible() {
    let root = TempDir::new();
    let model = root.path().join("config.toml");
    let paths = UserSettingsPaths {
        credentials: model.with_file_name("credentials.json"),
        permission_mode: model.with_file_name("permission-mode"),
        provider_profiles: model.with_file_name("provider-profiles.json"),
        model_evidence: model.with_file_name("model-evidence.json"),
        model_evidence_key: model.with_file_name("model-evidence.key"),
        offline_process: model.with_file_name("offline-process.json"),
        model,
    };
    let _guard = lock_provider_settings(&paths).unwrap();
    advance_provider_profile_epoch(&paths).unwrap();
    let epoch = provider_profile_epoch(&paths).unwrap();
    fs::write(&paths.model, b"test defaults").unwrap();
    fs::write(&paths.provider_profiles, b"test profiles").unwrap();
    let links = crate::cli::provider_profiles::catalog_links_path(&paths.provider_profiles);
    fs::write(&links, b"test links").unwrap();
    let mut attempts = 0;
    for fail in [true, false] {
        let outcome = remove_noncredential_settings(&paths, |file| {
            attempts += 1;
            assert_eq!(file, paths.model);
            assert!(!paths.model.exists() && !paths.provider_profiles.exists());
            assert!(!links.exists());
            assert_eq!(provider_profile_epoch(&paths).unwrap(), epoch);
            if fail {
                return Err(io::Error::other(
                    "synthetic post-removal directory sync failure",
                ));
            }
            sync_provider_profile_directory(file)
        });
        if fail {
            assert!(matches!(outcome, Err(SettingsResetError::CleanupSync(_))));
        } else {
            outcome.unwrap();
        }
    }
    assert_eq!(attempts, 2);
}

fn assert_written_journal_version(path: &Path) {
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(credential_journal_path(path)).unwrap()).unwrap();
    assert_eq!(journal["version"], if cfg!(unix) { 2 } else { 1 });
}

#[cfg(unix)]
#[test]
fn confirmed_recovery_does_not_apply_a_different_pending_transaction() {
    let root = TempDir::new();
    let path = root.path().join("config").join(CREDENTIALS_FILE);
    let write_fixture = |old: Option<&str>| {
        let journal =
            serde_json::json!({"version":2,"old_key_reference":old,"new_key_reference":null});
        write_private_file(
            &credential_journal_path(&path),
            &serde_json::to_vec(&journal).unwrap(),
            "fixture journal",
        )
        .unwrap();
    };
    drop(CredentialFileLock::acquire(&path).unwrap());
    write_fixture(None);
    let approved = credential_recovery_checkpoint(&path).unwrap();
    write_fixture(Some("11111111-1111-4111-8111-111111111111"));
    let journal_path = credential_journal_path(&path);
    let other = fs::read(&journal_path).unwrap();
    assert!(matches!(
        recover_confirmed_credentials(&path, approved, false),
        Err(CredentialStoreError::StaleStore(_))
    ));
    assert_eq!(fs::read(&journal_path).unwrap(), other);
    assert!(!path.exists());
}

#[cfg(unix)]
#[test]
fn last_key_removal_and_reset_write_the_durable_journal_version() {
    struct UnsyncedDirectory;
    impl CredentialFileWriter for UnsyncedDirectory {
        fn write_journal(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
            PrivateCredentialFileWriter.write_journal(path, bytes)
        }
        fn write_document(&self, _path: &Path, _bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
            panic!("last-key removal must not write a replacement document")
        }
        fn sync_document_directory(&self, _: &Path) -> io::Result<()> {
            Err(io::Error::other("synthetic durability failure"))
        }
    }
    let root = TempDir::new();
    let model = root.path().join("config.toml");
    let paths = UserSettingsPaths {
        credentials: model.with_file_name(CREDENTIALS_FILE),
        permission_mode: model.with_file_name(PERMISSION_MODE_FILE),
        provider_profiles: model.with_file_name(PROVIDER_PROFILES_FILE),
        model_evidence: model.with_file_name(MODEL_EVIDENCE_FILE),
        model_evidence_key: model.with_file_name(MODEL_EVIDENCE_KEY_FILE),
        offline_process: model.with_file_name(OFFLINE_PROCESS_FILE),
        model,
    };
    let keys = TestKeyStore::default();
    let writer = PrivateCredentialFileWriter;
    let path = &paths.credentials;
    for reset in [false, true] {
        let mut store = credentials_with_secret("fixture-last-key");
        save_credentials_using(path, &mut store, &keys, &writer, false).unwrap();
        if reset {
            assert!(matches!(
                remove_settings_using(&paths, |candidate| {
                    let writer: &dyn CredentialFileWriter = if candidate == path {
                        &UnsyncedDirectory
                    } else {
                        &writer
                    };
                    remove_credentials_using(candidate, &keys, writer)
                }),
                Err(SettingsResetError::Credentials(
                    CredentialStoreError::TransactionInterrupted(_)
                ))
            ));
        } else {
            store.remove("OPENAI_API_KEY");
            assert!(matches!(
                save_credentials_using(path, &mut store, &keys, &UnsyncedDirectory, false),
                Err(CredentialStoreError::TransactionInterrupted(_))
            ));
        }
        assert_written_journal_version(path);
        assert!(
            load_credentials_using(path, &keys, open_private_file, &writer)
                .unwrap()
                .is_none()
        );
        assert_eq!(keys.key_count(), 0);
    }
}

#[cfg(unix)]
#[test]
fn recovery_confirmation_rejects_a_replaced_identical_journal() {
    let root = TempDir::new();
    let path = root.path().join(CREDENTIALS_FILE);
    let pending = credential_journal_path(&path);
    let bytes = br#"{"version":2,"old_key_reference":null,"new_key_reference":null}"#;
    write_private_file(&pending, bytes, "fixture journal").unwrap();
    let expected = credential_recovery_checkpoint(&path).unwrap();
    write_private_file(&pending, bytes, "replacement fixture journal").unwrap();
    assert!(matches!(
        recover_confirmed_credentials(&path, expected, false),
        Err(CredentialStoreError::StaleStore(_))
    ));
    assert_eq!(fs::read(pending).unwrap(), bytes);
}

#[cfg(unix)]
#[test]
fn confirmed_key_write_does_not_recover_a_later_pending_change() {
    let root = TempDir::new();
    let path = root.path().join(CREDENTIALS_FILE);
    let mut store = credentials_with_secret("synthetic-confirmed");
    let keys = TestKeyStore::default();
    let writer = PrivateCredentialFileWriter;
    save_credentials_using(&path, &mut store, &keys, &writer, false).unwrap();
    let mut later = load_credentials_using(&path, &keys, open_private_file, &writer)
        .unwrap()
        .unwrap();
    later.insert("ANTHROPIC_API_KEY", "synthetic-later".into());
    assert!(save_credentials_using(
        &path,
        &mut later,
        &keys,
        &CommitThenReportSyncFailure,
        false
    )
    .is_err());
    let pending = credential_journal_path(&path);
    let journal = fs::read(&pending).unwrap();
    let document = fs::read(&path).unwrap();
    for remove in [false, true] {
        if remove {
            store.remove("OPENAI_API_KEY");
        } else {
            store.insert("OPENAI_API_KEY", "synthetic-replacement".into());
        }
        assert!(matches!(
            save_credentials_with_precommit(
                &path,
                &mut store,
                &keys,
                &writer,
                CredentialWriteMode::Direct,
                || panic!("a newly pending transaction cannot authorize a new write"),
            ),
            Err(CredentialStoreError::TransactionInterrupted(_))
        ));
        assert_eq!(keys.key_count(), 2);
        assert_eq!(fs::read(&pending).unwrap(), journal);
        assert_eq!(fs::read(&path).unwrap(), document);
    }
}

#[test]
fn key_store_failure_distinguishes_rolled_back_and_interrupted_writes() {
    struct RejectStore;
    impl MasterKeyStore for RejectStore {
        fn store(&self, _: &str, _: &[u8]) -> Result<(), VaultError> {
            Err(VaultError::Unavailable)
        }
        fn retrieve(&self, _: &str) -> Result<SecretBytes, VaultError> {
            Err(VaultError::MissingKey)
        }
        fn delete(&self, _: &str) -> Result<(), VaultError> {
            Ok(())
        }
    }

    struct RollbackWriter {
        fail_sync: bool,
    }
    impl CredentialFileWriter for RollbackWriter {
        fn write_journal(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
            PrivateCredentialFileWriter.write_journal(path, bytes)
        }
        fn write_document(&self, _: &Path, _: &[u8]) -> Result<(), PrivateFileWriteError> {
            panic!("a failed vault store must not publish the document")
        }
        fn sync_document_directory(&self, path: &Path) -> io::Result<()> {
            if self.fail_sync {
                Err(io::Error::other("synthetic rollback sync failure"))
            } else {
                PrivateCredentialFileWriter.sync_document_directory(path)
            }
        }
    }

    let root = TempDir::new();
    for fail_sync in [false, true] {
        let path = root
            .path()
            .join(if fail_sync {
                "interrupted"
            } else {
                "rolled-back"
            })
            .join(CREDENTIALS_FILE);
        let mut store = credentials_with_secret("synthetic-key");
        let result = save_credentials_with_precommit(
            &path,
            &mut store,
            &RejectStore,
            &RollbackWriter { fail_sync },
            CredentialWriteMode::Direct,
            || Ok(()),
        );
        if fail_sync {
            let error = result.unwrap_err();
            assert!(matches!(
                error,
                CredentialStoreError::RollbackInterrupted {
                    phase: "vault key write",
                    initiating: "credential vault unavailable",
                    rollback: "document directory sync",
                }
            ));
            let _lock = CredentialFileLock::acquire(&path).unwrap();
            for (phase, initiating) in [
                (
                    "credential encryption",
                    CredentialStoreError::InvalidEnvelope(path.clone()),
                ),
                (
                    "envelope serialization",
                    CredentialStoreError::InvalidValue(path.clone()),
                ),
            ] {
                let error = credential_error_after_rollback(
                    &path,
                    &RejectStore,
                    &RollbackWriter { fail_sync: true },
                    phase,
                    initiating,
                );
                assert!(matches!(
                    error,
                    CredentialStoreError::RollbackInterrupted {
                        phase: actual,
                        initiating: "invalid or unsupported credential data",
                        rollback: "document directory sync",
                    } if actual == phase
                ));
            }
            let diagnostic = error.to_string();
            assert!(diagnostic.contains("interrupted update"));
            assert!(diagnostic.contains("rollback failed (document directory sync)"));
            for form in [diagnostic, format!("{error:?}")] {
                assert!(!form.contains(path.to_str().unwrap()));
                assert!(!form.contains("synthetic-key"));
                assert!(!form.contains("synthetic rollback sync failure"));
            }
        } else {
            assert!(matches!(
                result,
                Err(CredentialStoreError::VaultUnavailable)
            ));
        }
        assert_eq!(credential_journal_path(&path).exists(), fail_sync);
        assert!(!path.exists());
    }
}

#[cfg(unix)]
#[test]
fn plaintext_reset_syncs_the_isolated_directory_under_lock_and_retries_absence() {
    struct SyncProbe<'a> {
        expected: &'a Path,
        fail: bool,
        calls: std::cell::Cell<usize>,
    }
    impl CredentialFileWriter for SyncProbe<'_> {
        fn write_journal(&self, _: &Path, _: &[u8]) -> Result<(), PrivateFileWriteError> {
            panic!("legacy cleanup must not write a credential journal");
        }
        fn write_document(&self, _: &Path, _: &[u8]) -> Result<(), PrivateFileWriteError> {
            panic!("legacy cleanup must not write a credential document");
        }
        fn sync_document_directory(&self, path: &Path) -> io::Result<()> {
            self.calls.set(self.calls.get() + 1);
            assert_eq!(path, self.expected);
            assert!(!path.exists());
            let lock_path = path.with_file_name(CREDENTIAL_LOCK_FILE);
            let held = File::open(lock_path).unwrap();
            assert_eq!(
                FileExt::try_lock_exclusive(&held)
                    .unwrap_err()
                    .raw_os_error(),
                fs2::lock_contended_error().raw_os_error()
            );
            if self.fail {
                Err(io::Error::other(
                    "synthetic isolated directory sync failure",
                ))
            } else {
                PrivateCredentialFileWriter.sync_document_directory(path)
            }
        }
    }

    let root = TempDir::new();
    let path = root.path().join("nvidia-nim").join(CREDENTIALS_FILE);
    write_private_file(
        &path,
        br#"{"NVIDIA_API_KEY":"synthetic-legacy-key"}"#,
        "fixture legacy credentials",
    )
    .unwrap();
    let keys = TestKeyStore::default();
    for fail in [true, false] {
        let writer = SyncProbe {
            expected: &path,
            fail,
            calls: std::cell::Cell::new(0),
        };
        let result = remove_credentials_using(&path, &keys, &writer);
        if fail {
            assert!(matches!(
                result,
                Err(CredentialStoreError::TransactionInterrupted(_))
            ));
        } else {
            result.unwrap();
        }
        assert_eq!(writer.calls.get(), 1);
        assert!(!path.exists());
        assert!(!credential_journal_path(&path).exists());
    }
}

#[cfg(unix)]
#[test]
fn settings_recovery_syncs_only_until_the_credential_result_is_durable() {
    struct BoundedSync {
        successful_calls: usize,
        calls: std::cell::Cell<usize>,
    }

    impl CredentialFileWriter for BoundedSync {
        fn write_journal(&self, _: &Path, _: &[u8]) -> Result<(), PrivateFileWriteError> {
            panic!("recovery must not write another journal")
        }

        fn write_document(&self, _: &Path, _: &[u8]) -> Result<(), PrivateFileWriteError> {
            panic!("recovery must not rewrite the active credential document")
        }

        fn sync_document_directory(&self, path: &Path) -> io::Result<()> {
            let calls = self.calls.get() + 1;
            self.calls.set(calls);
            if calls > self.successful_calls {
                return Err(io::Error::other("synthetic directory sync failure"));
            }
            PrivateCredentialFileWriter.sync_document_directory(path)
        }
    }

    let root = TempDir::new();
    let keys = TestKeyStore::default();
    let path = root.path().join(CREDENTIALS_FILE);
    let journal = credential_journal_path(&path);
    let legacy = br#"{"OPENAI_API_KEY":"synthetic-legacy-key"}"#;
    write_private_file(&path, legacy, "fixture legacy document").unwrap();
    write_private_file(
        &journal,
        br#"{"version":2,"old_key_reference":null,"new_key_reference":"11111111-1111-4111-8111-111111111111"}"#,
        "fixture recovery journal",
    )
    .unwrap();

    {
        let _lock = CredentialFileLock::acquire(&path).unwrap();
        let rollback = BoundedSync {
            successful_calls: 2,
            calls: std::cell::Cell::new(0),
        };
        assert!(matches!(
            recover_settings_credential(&path, &keys, &rollback),
            Ok(CredentialRecoveryOutcome::LegacyMigrationRolledBack)
        ));
        assert_eq!(rollback.calls.get(), 2);
        assert!(!journal.exists());
        assert_eq!(fs::read(&path).unwrap(), legacy);

        let retry = BoundedSync {
            successful_calls: 0,
            calls: std::cell::Cell::new(0),
        };
        assert!(matches!(
            recover_settings_credential(&path, &keys, &retry),
            Err(CredentialStoreError::TransactionInterrupted(failed)) if failed == path
        ));
        assert_eq!(retry.calls.get(), 1);
    }

    fs::remove_file(&path).unwrap();
    write_private_file(
        &journal,
        br#"{"version":2,"old_key_reference":null,"new_key_reference":null}"#,
        "fixture removal journal",
    )
    .unwrap();
    let reset = BoundedSync {
        successful_calls: 2,
        calls: std::cell::Cell::new(0),
    };
    remove_credentials_using(&path, &keys, &reset).unwrap();
    assert_eq!(reset.calls.get(), 2);
    assert!(!journal.exists() && !path.exists());
}

#[cfg(unix)]
#[test]
fn completed_recovery_remains_reportable_when_the_vault_locks_on_reload() {
    struct LockOnReload {
        inner: TestKeyStore,
        reads: Mutex<usize>,
    }

    impl MasterKeyStore for LockOnReload {
        fn store(&self, reference: &str, key: &[u8]) -> Result<(), VaultError> {
            self.inner.store(reference, key)
        }

        fn retrieve(&self, reference: &str) -> Result<SecretBytes, VaultError> {
            let mut reads = self.reads.lock().unwrap();
            *reads += 1;
            if *reads == 2 {
                Err(VaultError::Unavailable)
            } else {
                self.inner.retrieve(reference)
            }
        }

        fn delete(&self, reference: &str) -> Result<(), VaultError> {
            self.inner.delete(reference)
        }
    }

    let root = TempDir::new();
    let path = root.path().join(CREDENTIALS_FILE);
    let keys = LockOnReload {
        inner: TestKeyStore::default(),
        reads: Mutex::new(0),
    };
    let mut store = credentials_with_secret("synthetic-key");
    save_credentials_using(
        &path,
        &mut store,
        &keys.inner,
        &PrivateCredentialFileWriter,
        false,
    )
    .unwrap();
    let journal = credential_journal_path(&path);
    let transaction = CredentialTransaction {
        version: CREDENTIAL_TRANSACTION_VERSION,
        old_key_reference: None,
        new_key_reference: store.key_reference.clone(),
    };
    write_credential_journal(&path, &transaction, &PrivateCredentialFileWriter).unwrap();
    let before = fs::read(&path).unwrap();
    let checkpoint = credential_recovery_checkpoint(&path).unwrap();
    let recovery = recover_confirmed_credentials_using(&path, checkpoint, true, &keys).unwrap();
    assert!(matches!(
        recovery.outcome,
        CredentialRecoveryOutcome::Completed
    ));
    assert!(matches!(
        recovery.reloaded_store,
        Err(CredentialStoreError::VaultUnavailable)
    ));
    assert_eq!(*keys.reads.lock().unwrap(), 2);
    assert_eq!(keys.inner.key_count(), 1);
    assert!(!journal.exists());
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn direct_replacement_failure_distinguishes_successful_and_failed_rollback() {
    struct FailWrite {
        fail_rollback_sync: bool,
    }

    impl CredentialFileWriter for FailWrite {
        fn write_journal(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
            PrivateCredentialFileWriter.write_journal(path, bytes)
        }

        fn write_document(&self, _: &Path, _: &[u8]) -> Result<(), PrivateFileWriteError> {
            Err(PrivateFileWriteError::before(
                "synthetic precommit write failure",
            ))
        }

        fn sync_document_directory(&self, path: &Path) -> io::Result<()> {
            if self.fail_rollback_sync {
                Err(io::Error::other("synthetic rollback detail"))
            } else {
                PrivateCredentialFileWriter.sync_document_directory(path)
            }
        }
    }

    let root = TempDir::new();
    for remove in [false, true] {
        for fail_rollback_sync in [false, true] {
            let path = root
                .path()
                .join(format!("{remove}-{fail_rollback_sync}"))
                .join(CREDENTIALS_FILE);
            let keys = TestKeyStore::default();
            let mut store = credentials_with_secret("synthetic-old");
            if remove {
                store.insert("ANTHROPIC_API_KEY", "synthetic-retained".into());
            }
            save_credentials_using(
                &path,
                &mut store,
                &keys,
                &PrivateCredentialFileWriter,
                false,
            )
            .unwrap();
            let document = fs::read(&path).unwrap();
            if remove {
                store.remove("OPENAI_API_KEY");
            } else {
                store.insert("OPENAI_API_KEY", "synthetic-new".into());
            }
            let error = save_credentials_with_precommit(
                &path,
                &mut store,
                &keys,
                &FailWrite { fail_rollback_sync },
                CredentialWriteMode::Direct,
                || Ok(()),
            )
            .unwrap_err();
            assert_eq!(fs::read(&path).unwrap(), document);
            assert_eq!(credential_journal_path(&path).exists(), fail_rollback_sync);
            if fail_rollback_sync {
                assert!(matches!(
                    error,
                    CredentialStoreError::RollbackInterrupted {
                        phase: "credential document write",
                        initiating: "document write",
                        rollback: "document directory sync",
                    }
                ));
                for form in [error.to_string(), format!("{error:?}")] {
                    assert!(!form.contains("synthetic"));
                    assert!(!form.contains(path.to_str().unwrap()));
                }
            } else {
                assert!(matches!(error, CredentialStoreError::DocumentWrite(_)));
                assert!(error
                    .to_string()
                    .contains("synthetic precommit write failure"));
                assert!(!error.to_string().contains("retry"));
                assert_eq!(keys.key_count(), 1);
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn guided_isolated_inspection_and_recovery_use_distinct_sync_requirements() {
    assert_guided_inspection_and_recovery(true);
}

#[cfg(unix)]
#[test]
fn guided_shared_inspection_and_recovery_use_distinct_sync_requirements() {
    assert_guided_inspection_and_recovery(false);
}

#[cfg(unix)]
fn assert_guided_inspection_and_recovery(isolated: bool) {
    let root = TempDir::new();
    let config = root.path().join("config");
    let paths = UserSettingsPaths {
        model: config.join("config.toml"),
        credentials: config.join(CREDENTIALS_FILE),
        provider_profiles: config.join(PROVIDER_PROFILES_FILE),
        permission_mode: config.join(PERMISSION_MODE_FILE),
        model_evidence: config.join(MODEL_EVIDENCE_FILE),
        model_evidence_key: config.join(MODEL_EVIDENCE_KEY_FILE),
        offline_process: config.join(OFFLINE_PROCESS_FILE),
    };
    let (path, key_name) = if isolated {
        (paths.nvidia_nim_credentials(), NVIDIA_NIM_API_KEY)
    } else {
        (paths.credentials.clone(), "OPENAI_API_KEY")
    };
    let keys = TestKeyStore::default();
    let mut store = CredentialStore::empty();
    store.insert(key_name, "synthetic-key".into());
    assert!(matches!(
        save_credentials_using(
            &path,
            &mut store,
            &keys,
            &CommitThenReportSyncFailure,
            false
        ),
        Err(CredentialStoreError::TransactionInterrupted(_))
    ));
    let pending = credential_journal_path(&path);
    let original_journal = fs::read(&pending).unwrap();
    let original_document = fs::read(&path).unwrap();
    let assert_locked = || {
        let lock = open_private_file(&path.with_file_name(CREDENTIAL_LOCK_FILE)).unwrap();
        assert_eq!(
            FileExt::try_lock_exclusive(&lock)
                .unwrap_err()
                .raw_os_error(),
            fs2::lock_contended_error().raw_os_error()
        );
    };

    for fail_ancestors in [true, false].into_iter().filter(|fail| *fail || isolated) {
        let result = load_guided_credentials_using(
            &paths,
            &path,
            &keys,
            &PrivateCredentialFileWriter,
            |actual_paths| {
                assert_locked();
                assert_eq!(actual_paths.model, paths.model);
                if fail_ancestors {
                    Err(io::Error::other("synthetic settings ancestor sync failure"))
                } else {
                    Ok(())
                }
            },
            |actual_parent_of| {
                assert_locked();
                assert!(isolated && !fail_ancestors);
                assert_eq!(actual_parent_of, paths.model);
                Err(io::Error::other("synthetic isolated parent sync failure"))
            },
        );
        assert!(matches!(
            result,
            Err(CredentialStoreError::Io {
                action: SettingsIoAction::SyncParent,
                path: failed,
                kind: io::ErrorKind::Other
            }) if failed.as_path() == if fail_ancestors { paths.model.as_path() } else { path.as_path() }
        ));
        assert_eq!(fs::read(&pending).unwrap(), original_journal);
        assert_eq!(fs::read(&path).unwrap(), original_document);
        assert_eq!(keys.key_count(), 1);
    }

    let recovered = load_guided_credentials_using(
        &paths,
        &path,
        &keys,
        &PrivateCredentialFileWriter,
        sync_provider_settings_entry,
        sync_provider_profile_directory,
    )
    .unwrap()
    .unwrap();
    assert_eq!(recovered.get(key_name), Some("synthetic-key"));
    assert!(!pending.exists());
    let clean = load_guided_credentials_using(
        &paths,
        &path,
        &keys,
        &PrivateCredentialFileWriter,
        |_| panic!("clean inspection must not sync ancestors"),
        |_| panic!("clean inspection must not sync the isolated parent"),
    )
    .unwrap()
    .unwrap();
    assert_eq!(clean.get(key_name), Some("synthetic-key"));
    assert_eq!(fs::read(&path).unwrap(), original_document);

    remove_credentials_using(&path, &keys, &PrivateCredentialFileWriter).unwrap();
    assert!(!path.exists() && !pending.exists());
    let lock_only = load_guided_credentials_using(
        &paths,
        &path,
        &keys,
        &PrivateCredentialFileWriter,
        |_| {
            Err(io::Error::other(
                "synthetic lock-only recovery sync failure",
            ))
        },
        |_| panic!("lock-only failure must stop before isolated-parent sync"),
    );
    assert!(matches!(
        lock_only,
        Err(CredentialStoreError::Io {
            action: SettingsIoAction::SyncParent,
            ..
        })
    ));
    let retried = load_guided_credentials_using(
        &paths,
        &path,
        &keys,
        &PrivateCredentialFileWriter,
        sync_provider_settings_entry,
        sync_provider_profile_directory,
    )
    .unwrap();
    assert!(retried.is_none());
}

#[cfg(unix)]
#[test]
fn direct_last_key_removal_and_encrypted_reset_preserve_unlink_failures() {
    struct FailUnlink {
        fail_rollback_sync: bool,
    }
    impl CredentialFileWriter for FailUnlink {
        fn write_journal(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
            PrivateCredentialFileWriter.write_journal(path, bytes)
        }
        fn write_document(&self, _: &Path, _: &[u8]) -> Result<(), PrivateFileWriteError> {
            panic!("removal must not write the document")
        }
        fn remove_document(&self, path: &Path) -> io::Result<()> {
            let lock = open_private_file(&path.with_file_name(CREDENTIAL_LOCK_FILE)).unwrap();
            assert_eq!(
                FileExt::try_lock_exclusive(&lock)
                    .unwrap_err()
                    .raw_os_error(),
                fs2::lock_contended_error().raw_os_error()
            );
            assert!(credential_journal_path(path).exists());
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "synthetic private unlink detail",
            ))
        }
        fn sync_document_directory(&self, path: &Path) -> io::Result<()> {
            if self.fail_rollback_sync {
                Err(io::Error::other("synthetic private sync detail"))
            } else {
                PrivateCredentialFileWriter.sync_document_directory(path)
            }
        }
    }
    let root = TempDir::new();
    for reset in [false, true] {
        for fail_rollback_sync in [false, true] {
            let path = root
                .path()
                .join(format!("{reset}-{fail_rollback_sync}"))
                .join(CREDENTIALS_FILE);
            let keys = TestKeyStore::default();
            let mut store = credentials_with_secret("synthetic-secret");
            save_credentials_using(
                &path,
                &mut store,
                &keys,
                &PrivateCredentialFileWriter,
                false,
            )
            .unwrap();
            let document = fs::read(&path).unwrap();
            let writer = FailUnlink { fail_rollback_sync };
            let result = if reset {
                remove_credentials_using(&path, &keys, &writer)
            } else {
                store.remove("OPENAI_API_KEY");
                save_credentials_with_precommit(
                    &path,
                    &mut store,
                    &keys,
                    &writer,
                    CredentialWriteMode::Direct,
                    || Ok(()),
                )
            };
            let error = result.unwrap_err();
            let display = error.to_string();
            assert_eq!(fs::read(&path).unwrap(), document);
            assert_eq!(keys.key_count(), 1);
            assert_eq!(credential_journal_path(&path).exists(), fail_rollback_sync);
            if fail_rollback_sync {
                assert!(matches!(
                    error,
                    CredentialStoreError::RollbackInterrupted {
                        phase: "credential document removal",
                        initiating: "filesystem I/O",
                        rollback: "document directory sync",
                    }
                ));
                assert!(display.contains("retry credential recovery"));
                assert!(!display.contains(path.to_str().unwrap()));
                assert!(!format!("{error:?}").contains(path.to_str().unwrap()));
            } else {
                assert!(matches!(
                    error,
                    CredentialStoreError::Io {
                        action: SettingsIoAction::Remove,
                        kind: io::ErrorKind::PermissionDenied,
                        ..
                    }
                ));
                assert!(!display.contains("retry"));
            }
            assert!(!display.contains("synthetic private"));
            remove_credentials_using(&path, &keys, &PrivateCredentialFileWriter).unwrap();
            assert!(!path.exists() && !credential_journal_path(&path).exists());
            assert_eq!(keys.key_count(), 0);
        }
    }
}
