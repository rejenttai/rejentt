//! Per-user model defaults and provider credentials used by `rejentt setup`.

mod credential_transaction;
mod exec_policy;
mod offline_process;
mod permission_mode;
mod private_files;

pub(super) use credential_transaction::CredentialRecoveryOutcome;
pub(super) use exec_policy::load_exec_policy_rules_for_workspace;
#[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
pub(crate) use exec_policy::load_qualified_network_policy;
#[cfg(any(windows, target_os = "macos"))]
pub(crate) use exec_policy::verify_ambient_writable_authority;
#[cfg(windows)]
pub(crate) use exec_policy::verify_windows_native_writable_workspace_authority;
pub(crate) use exec_policy::verify_writable_workspace_owner_authority;

use self::credential_transaction::{
    credential_journal_path, recover_credential_transaction, remove_credentials_unlocked,
    verify_existing_document, write_credential_journal, CredentialTransaction,
    ExistingCredentialDocument, CREDENTIAL_TRANSACTION_VERSION,
};

#[cfg(all(test, unix))]
use self::offline_process::OfflineProcessSettingsError;
use self::offline_process::OFFLINE_PROCESS_FILE;
pub(super) use self::offline_process::{
    load_offline_process_configuration, save_offline_process_configuration,
    OfflineProcessConfiguration,
};
#[cfg(all(test, target_os = "linux"))]
use self::offline_process::{
    prepare_offline_process_configuration, OfflineProcessSettings, OFFLINE_PROCESS_SETTINGS_VERSION,
};
pub(super) use permission_mode::{load_permission_mode, save_permission_mode};
#[cfg(all(test, unix))]
use private_files::ensure_private_metadata_for_user;
#[cfg(test)]
pub(super) use private_files::write_private_file;
pub(super) use private_files::{
    create_private_directory, ensure_private_permissions_with_source, open_private_file,
    persist_private_file, persist_private_file_with, remove_file_if_present,
    set_private_directory_permissions, SettingsFileRemovalError,
};
use private_files::{sync_parent_directory, write_private_file_with_outcome};

use super::config::{
    ordinary_config_path, validate_route_settings, RoutingMode, MAX_FALLBACK_BUDGET_MICRO_USD,
};
use super::credential_vault::{self, CredentialsEnvelope, MasterKeyStore, SecretBytes, VaultError};
use crate::brain::{is_provider_credential_name, validate_model_name_for_provider, ModelProvider};
use fs2::FileExt;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

const CREDENTIALS_FILE: &str = "credentials.json";
const CREDENTIAL_LOCK_FILE: &str = "credentials.json.lock";
const PROVIDER_PROFILE_EPOCH_FILE: &str = "provider-profiles.epoch";
const PROVIDER_PROFILE_RECOVERY_EPOCH_FILE: &str = "provider-profiles.recovery-epoch";
const PROVIDER_PROFILES_FILE: &str = "provider-profiles.json";
const MODEL_EVIDENCE_FILE: &str = "model-evidence.json";
const MODEL_EVIDENCE_KEY_FILE: &str = "model-evidence.key";
const PERMISSION_MODE_FILE: &str = "permission-mode";
const MAX_CREDENTIAL_BYTES: u64 = 96 * 1024;
const MAX_CREDENTIAL_PLAINTEXT_BYTES: usize = 64 * 1024;

pub(super) struct CredentialStore {
    values: BTreeMap<String, String>,
    key_reference: Option<String>,
}

#[derive(Debug)]
pub(super) enum CredentialStoreError {
    Io {
        action: SettingsIoAction,
        path: PathBuf,
        kind: io::ErrorKind,
    },
    Permissions(PrivatePermissionsError),
    NotRegularFile(PathBuf),
    TooLarge(PathBuf),
    InvalidJson(PathBuf),
    InvalidValue(PathBuf),
    LegacyPlaintext(PathBuf),
    MissingBrowseLock(PathBuf),
    UnsupportedVersion(PathBuf),
    InvalidEnvelope(PathBuf),
    MissingVaultKey(PathBuf),
    VaultUnavailable,
    SecureRandomUnavailable,
    AuthenticationFailed(PathBuf),
    TransactionInterrupted(PathBuf),
    RollbackInterrupted {
        phase: &'static str,
        initiating: &'static str,
        rollback: &'static str,
    },
    JournalWrite(PathBuf, PrivateFileWriteError),
    DocumentWrite(PrivateFileWriteError),
    StaleStore(PathBuf),
}

#[derive(Clone, Copy, Debug)]
pub(super) enum SettingsIoAction {
    Inspect,
    Read,
    Remove,
    SyncParent,
}

impl SettingsIoAction {
    pub(super) fn verb(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Read => "read",
            Self::Remove => "remove",
            Self::SyncParent => "synchronize the parent directory of the",
        }
    }
}

#[derive(Debug)]
pub(super) enum PrivatePermissionsError {
    Message(String),
    Io {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
}

impl PrivatePermissionsError {
    fn io(action: &'static str, path: &Path, source: io::Error) -> Self {
        Self::Io {
            action,
            path: path.to_owned(),
            source,
        }
    }

    fn into_io_source(self) -> Option<io::Error> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Message(_) => None,
        }
    }
}

impl fmt::Display for PrivatePermissionsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(message) => formatter.write_str(message),
            Self::Io {
                action,
                path,
                source,
            } => write!(
                formatter,
                "{action} '{}': {}",
                path.display(),
                source.kind()
            ),
        }
    }
}

impl std::error::Error for PrivatePermissionsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Message(_) => None,
        }
    }
}

impl CredentialStoreError {
    fn io(action: SettingsIoAction, path: &Path, cause: io::Error) -> Self {
        Self::Io {
            action,
            path: path.to_owned(),
            kind: cause.kind(),
        }
    }
}

impl fmt::Display for CredentialStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { action, path, kind } => {
                write!(
                    formatter,
                    "cannot {} credential store '{}': {kind}",
                    action.verb(),
                    path.display()
                )
            }
            Self::Permissions(error) => fmt::Display::fmt(error, formatter),
            Self::NotRegularFile(path) => write!(
                formatter,
                "credential store '{}' is not a regular file",
                path.display()
            ),
            Self::TooLarge(path) => write!(
                formatter,
                "credential store '{}' is larger than {MAX_CREDENTIAL_BYTES} bytes",
                path.display()
            ),
            Self::InvalidJson(path) => write!(
                formatter,
                "credential store '{}' is invalid JSON; run `rejentt setup` to replace it",
                path.display()
            ),
            Self::InvalidValue(path) => write!(
                formatter,
                "credential store '{}' contains an unsupported or invalid value",
                path.display()
            ),
            Self::MissingBrowseLock(path) => write!(
                formatter,
                "credential lock '{}' is missing; run `rejentt setup` in a terminal and approve migration if prompted",
                path.display()
            ),
            Self::LegacyPlaintext(path) => write!(
                formatter,
                "credential store '{}' contains legacy plaintext values; run `rejentt setup` and approve migration to the system credential vault",
                path.display()
            ),
            Self::UnsupportedVersion(path) => write!(
                formatter,
                "credential store '{}' uses an unsupported encrypted format version",
                path.display()
            ),
            Self::InvalidEnvelope(path) => write!(
                formatter,
                "credential store '{}' has an invalid encrypted envelope",
                path.display()
            ),
            Self::MissingVaultKey(path) => write!(
                formatter,
                "the system credential vault is missing the key for '{}'; saved credentials are unavailable",
                path.display()
            ),
            Self::VaultUnavailable => formatter.write_str(
                "the system credential vault is unavailable or locked; the credential operation could not be completed",
            ),
            Self::SecureRandomUnavailable => formatter.write_str(
                "the secure random source is unavailable; credentials were not changed",
            ),
            Self::AuthenticationFailed(path) => write!(
                formatter,
                "credential store '{}' failed authentication; saved credentials were not loaded",
                path.display()
            ),
            Self::RollbackInterrupted { phase, initiating, rollback } => write!(
                formatter,
                "credential storage has an interrupted update: {phase} failed ({initiating}); rollback failed ({rollback}); retry credential recovery when the system credential vault is available"
            ),
            Self::TransactionInterrupted(path) | Self::JournalWrite(path, _) => write!(
                formatter,
                "credential storage at '{}' has an interrupted update; retry `rejentt setup` when the system credential vault is available",
                path.display()
            ),
            Self::DocumentWrite(cause) => write!(formatter, "credential document write failed: {cause}"),
            Self::StaleStore(path) => write!(
                formatter,
                "credential store '{}' changed during this operation; reload settings and retry",
                path.display()
            ),
        }
    }
}

impl std::error::Error for CredentialStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::JournalWrite(_, cause) | Self::DocumentWrite(cause) => Some(cause),
            Self::Permissions(cause) => Some(cause),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub(super) enum PrivateFileWriteError {
    BeforeCommit {
        message: String,
        source: Option<io::Error>,
    },
    AfterCommit {
        message: String,
        source: Option<io::Error>,
    },
}

impl PrivateFileWriteError {
    fn before(message: impl Into<String>) -> Self {
        Self::BeforeCommit {
            message: message.into(),
            source: None,
        }
    }

    fn before_io(action: &str, path: &Path, source: io::Error) -> Self {
        let message = format!("{action} '{}': {}", path.display(), source.kind());
        Self::BeforeCommit {
            message,
            source: Some(source),
        }
    }

    fn before_permissions(error: PrivatePermissionsError) -> Self {
        let message = error.to_string();
        let source = error.into_io_source();
        Self::BeforeCommit { message, source }
    }
}

impl fmt::Display for PrivateFileWriteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeforeCommit { message, .. } | Self::AfterCommit { message, .. } => {
                formatter.write_str(message)
            }
        }
    }
}

impl std::error::Error for PrivateFileWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::BeforeCommit { source, .. } | Self::AfterCommit { source, .. } => source
                .as_ref()
                .map(|source| source as &(dyn std::error::Error + 'static)),
        }
    }
}

trait CredentialFileWriter {
    fn write_journal(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError>;
    fn write_document(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError>;
    fn remove_document(&self, path: &Path) -> io::Result<()> {
        match fs::remove_file(path) {
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
    fn sync_document_directory(&self, path: &Path) -> io::Result<()> {
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "missing credential directory")
        })?;
        sync_parent_directory(parent)
    }
}

struct PrivateCredentialFileWriter;

impl CredentialFileWriter for PrivateCredentialFileWriter {
    fn write_journal(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
        persist_private_file(path, bytes, "credential transaction journal")
    }

    fn write_document(&self, path: &Path, bytes: &[u8]) -> Result<(), PrivateFileWriteError> {
        write_private_file_with_outcome(path, bytes, "credential store", sync_parent_directory)
    }
}

pub(super) struct CredentialFileLock(File);

impl CredentialFileLock {
    fn acquire(path: &Path) -> Result<Self, CredentialStoreError> {
        Self::acquire_named(path, CREDENTIAL_LOCK_FILE, "credential transaction lock")
    }

    fn acquire_named(
        path: &Path,
        file_name: &str,
        description: &str,
    ) -> Result<Self, CredentialStoreError> {
        let (file, lock_path) = Self::open_named(path, file_name, description)?;
        FileExt::lock_exclusive(&file).map_err(|cause| {
            CredentialStoreError::io(SettingsIoAction::Inspect, &lock_path, cause)
        })?;
        Ok(Self(file))
    }

    pub(super) fn try_acquire_named(
        path: &Path,
        file_name: &str,
        description: &str,
    ) -> Result<Option<Self>, CredentialStoreError> {
        let (file, lock_path) = Self::open_named(path, file_name, description)?;
        match FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(Some(Self(file))),
            Err(cause)
                if cause.raw_os_error().is_some()
                    && cause.raw_os_error() == fs2::lock_contended_error().raw_os_error() =>
            {
                Ok(None)
            }
            Err(cause) => Err(CredentialStoreError::io(
                SettingsIoAction::Inspect,
                &lock_path,
                cause,
            )),
        }
    }

    fn open_named(
        path: &Path,
        file_name: &str,
        description: &str,
    ) -> Result<(File, PathBuf), CredentialStoreError> {
        let parent = path
            .parent()
            .ok_or_else(|| CredentialStoreError::InvalidValue(path.to_owned()))?;
        create_private_directory(parent)
            .map_err(|cause| CredentialStoreError::io(SettingsIoAction::Inspect, parent, cause))?;
        set_private_directory_permissions(parent).map_err(CredentialStoreError::Permissions)?;
        let lock_path = path.with_file_name(file_name);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(&lock_path).map_err(|cause| {
            CredentialStoreError::io(SettingsIoAction::Inspect, &lock_path, cause)
        })?;
        let metadata = file.metadata().map_err(|cause| {
            CredentialStoreError::io(SettingsIoAction::Inspect, &lock_path, cause)
        })?;
        if !metadata.is_file() {
            return Err(CredentialStoreError::NotRegularFile(lock_path));
        }
        ensure_private_permissions_with_source(&lock_path, &metadata, description)
            .map_err(CredentialStoreError::Permissions)?;
        Ok((file, lock_path))
    }
}

impl Drop for CredentialFileLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

/// Credential resolution without a `Debug` implementation so values stay redacted.
pub(super) enum EffectiveCredentialValue {
    Configured(String),
    Missing,
    InvalidEnvironment,
}

pub(super) fn effective_credential_value(
    environment_value: Result<String, std::env::VarError>,
    saved_value: Option<&str>,
) -> EffectiveCredentialValue {
    match environment_value {
        Ok(value) => EffectiveCredentialValue::Configured(value),
        Err(std::env::VarError::NotPresent) => saved_value.map(str::to_owned).map_or(
            EffectiveCredentialValue::Missing,
            EffectiveCredentialValue::Configured,
        ),
        Err(std::env::VarError::NotUnicode(_)) => EffectiveCredentialValue::InvalidEnvironment,
    }
}

impl CredentialStore {
    pub(super) fn empty() -> Self {
        Self {
            values: BTreeMap::new(),
            key_reference: None,
        }
    }

    pub(super) fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    pub(super) fn insert(&mut self, name: &str, value: String) {
        if let Some(mut old_value) = self.values.insert(name.to_owned(), value) {
            old_value.zeroize();
        }
    }

    pub(super) fn remove(&mut self, name: &str) {
        if let Some(mut value) = self.values.remove(name) {
            value.zeroize();
        }
    }

    pub(super) fn len(&self) -> usize {
        self.values.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

impl Drop for CredentialStore {
    fn drop(&mut self) {
        for value in self.values.values_mut() {
            value.zeroize();
        }
    }
}

#[derive(Clone)]
pub(super) struct UserSettingsPaths {
    pub(super) model: PathBuf,
    pub(super) credentials: PathBuf,
    pub(super) permission_mode: PathBuf,
    pub(super) provider_profiles: PathBuf,
    pub(super) model_evidence: PathBuf,
    pub(super) model_evidence_key: PathBuf,
    pub(super) offline_process: PathBuf,
}

/// Returns the ordinary per-user paths. This deliberately ignores
/// `REJENTT_CONFIG`, which can point inside a project and is only a read override for task defaults.
pub(super) fn user_settings_paths() -> Option<UserSettingsPaths> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    let model = ordinary_config_path(std::env::var_os("XDG_CONFIG_HOME"), home)?;
    Some(UserSettingsPaths {
        credentials: model.with_file_name(CREDENTIALS_FILE),
        permission_mode: model.with_file_name(PERMISSION_MODE_FILE),
        provider_profiles: model.with_file_name(PROVIDER_PROFILES_FILE),
        model_evidence: model.with_file_name(MODEL_EVIDENCE_FILE),
        model_evidence_key: model.with_file_name(MODEL_EVIDENCE_KEY_FILE),
        offline_process: model.with_file_name(OFFLINE_PROCESS_FILE),
        model,
    })
}

// Keep newer NVIDIA credentials separate from the shared provider credential file.
pub(super) const NVIDIA_NIM_API_KEY: &str = "NVIDIA_API_KEY";

impl UserSettingsPaths {
    pub(super) fn nvidia_nim_credentials(&self) -> PathBuf {
        self.credentials
            .with_file_name("nvidia-nim")
            .join(CREDENTIALS_FILE)
    }
}

pub(super) fn load_credentials(
    path: &Path,
) -> Result<Option<CredentialStore>, CredentialStoreError> {
    let key_store = credential_vault::default_master_key_store();
    load_credentials_using(
        path,
        &*key_store,
        open_private_file,
        &PrivateCredentialFileWriter,
    )
}

/// Guided setup can inspect an existing store without certifying
/// durability. A pending transaction or lock-only state needs recovery.
pub(super) fn load_credentials_for_setup(
    paths: &UserSettingsPaths,
    path: &Path,
) -> Result<Option<CredentialStore>, CredentialStoreError> {
    let key_store = credential_vault::default_master_key_store();
    load_guided_credentials_using(
        paths,
        path,
        &*key_store,
        &PrivateCredentialFileWriter,
        sync_provider_settings_entry,
        sync_provider_profile_directory,
    )
}

fn load_guided_credentials_using(
    paths: &UserSettingsPaths,
    path: &Path,
    key_store: &dyn MasterKeyStore,
    writer: &dyn CredentialFileWriter,
    sync_ancestors: impl FnOnce(&UserSettingsPaths) -> io::Result<()>,
    sync_isolated_parent: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<Option<CredentialStore>, CredentialStoreError> {
    load_credentials_for_setup_using(path, key_store, writer, || {
        // Inspection and recovery share the credential lock so a journal cannot
        // appear between this check and the next operation.
        if !credential_entry_exists(&credential_journal_path(path))?
            && credential_entry_exists(path)?
        {
            return Ok(false);
        }
        sync_ancestors(paths).map_err(|cause| {
            CredentialStoreError::io(SettingsIoAction::SyncParent, &paths.model, cause)
        })?;
        if path == paths.nvidia_nim_credentials() {
            sync_isolated_parent(&paths.model).map_err(|cause| {
                CredentialStoreError::io(SettingsIoAction::SyncParent, path, cause)
            })?;
        }
        Ok(true)
    })
}

fn load_credentials_for_setup_using(
    path: &Path,
    key_store: &dyn MasterKeyStore,
    writer: &dyn CredentialFileWriter,
    needs_recovery: impl FnOnce() -> Result<bool, CredentialStoreError>,
) -> Result<Option<CredentialStore>, CredentialStoreError> {
    if !cfg!(unix) {
        return load_credentials_using(path, key_store, open_private_file, writer);
    }
    if !credential_setup_retry_exists(path)? {
        return Ok(None);
    }
    let _lock = CredentialFileLock::acquire(path)?;
    if needs_recovery()? {
        recover_settings_credential(path, key_store, writer)?;
    }
    load_credentials_unlocked(path, key_store, open_private_file)
}

// Keep the inspected journal file open until confirmation is checked. Atomic
// replacements then have a different inode, even when their bytes are identical.
pub(super) struct CredentialRecoveryCheckpoint(Option<(File, CredentialTransaction)>);

pub(super) fn credential_recovery_checkpoint(
    path: &Path,
) -> Result<CredentialRecoveryCheckpoint, CredentialStoreError> {
    let mut opened = None;
    let journal = credential_transaction::read_credential_journal_using(path, |path| {
        let file = open_private_file(path)?;
        opened = Some(file.try_clone()?);
        Ok(file)
    })?;
    Ok(CredentialRecoveryCheckpoint(opened.zip(journal)))
}

fn same_recovery_journal(
    path: &Path,
    expected: CredentialRecoveryCheckpoint,
) -> Result<bool, CredentialStoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (expected.0, credential_recovery_checkpoint(path)?.0) {
            (None, None) => Ok(true),
            (Some((old_file, old)), Some((current_file, current))) if old == current => {
                let metadata = |file: &File| {
                    file.metadata().map_err(|cause| {
                        CredentialStoreError::io(
                            SettingsIoAction::Inspect,
                            &credential_journal_path(path),
                            cause,
                        )
                    })
                };
                let old = metadata(&old_file)?;
                let current = metadata(&current_file)?;
                Ok((old.dev(), old.ino()) == (current.dev(), current.ino()))
            }
            _ => Ok(false),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, expected.0);
        Ok(false)
    }
}

pub(super) struct ConfirmedCredentialRecovery {
    pub(super) outcome: CredentialRecoveryOutcome,
    pub(super) reloaded_store: Result<Option<CredentialStore>, CredentialStoreError>,
}

pub(super) fn recover_confirmed_credentials(
    path: &Path,
    expected: CredentialRecoveryCheckpoint,
    load_store: bool,
) -> Result<ConfirmedCredentialRecovery, CredentialStoreError> {
    let key_store = credential_vault::default_master_key_store();
    recover_confirmed_credentials_using(path, expected, load_store, &*key_store)
}

fn recover_confirmed_credentials_using(
    path: &Path,
    expected: CredentialRecoveryCheckpoint,
    load_store: bool,
    key_store: &dyn MasterKeyStore,
) -> Result<ConfirmedCredentialRecovery, CredentialStoreError> {
    let writer = &PrivateCredentialFileWriter;
    let _lock = CredentialFileLock::acquire(path)?;
    if !same_recovery_journal(path, expected)? {
        return Err(CredentialStoreError::StaleStore(path.to_owned()));
    }
    let mut outcome = recover_settings_credential(path, key_store, writer)?;
    if !load_store && outcome != CredentialRecoveryOutcome::LegacyMigrationRolledBack {
        // A sync-only retry cannot infer a rollback from an absent journal.
        // Inspect only the document format, without loading any vault key.
        if let ExistingCredentialDocument::Legacy(mut values) =
            inspect_existing_document(path, open_private_file)?
        {
            zeroize_values(&mut values);
            outcome = CredentialRecoveryOutcome::LegacyMigrationRequired;
        }
    }
    // A rolled-back migration intentionally leaves the plaintext document in
    // place. Report recovery without reopening that document for a key edit.
    let reloaded_store =
        if load_store && outcome != CredentialRecoveryOutcome::LegacyMigrationRolledBack {
            load_credentials_unlocked(path, key_store, open_private_file)
        } else {
            Ok(None)
        };
    Ok(ConfirmedCredentialRecovery {
        outcome,
        reloaded_store,
    })
}

fn recover_settings_credential(
    path: &Path,
    key_store: &dyn MasterKeyStore,
    writer: &dyn CredentialFileWriter,
) -> Result<CredentialRecoveryOutcome, CredentialStoreError> {
    let outcome = recover_settings_credential_transaction(path, key_store, writer)?;
    if outcome == CredentialRecoveryOutcome::NoPending {
        // The journal may be absent after a prior unlink whose sync failed.
        writer
            .sync_document_directory(path)
            .map_err(|_| CredentialStoreError::TransactionInterrupted(path.to_owned()))?;
    }
    Ok(outcome)
}

fn recover_settings_credential_transaction(
    path: &Path,
    key_store: &dyn MasterKeyStore,
    writer: &dyn CredentialFileWriter,
) -> Result<CredentialRecoveryOutcome, CredentialStoreError> {
    credential_transaction::recover_credential_transaction_with_outcome(
        path,
        key_store,
        open_private_file,
        writer,
    )
}

// Removal can leave only the lock after unlinking the store and its journal.
pub(super) fn credential_setup_retry_exists(path: &Path) -> Result<bool, CredentialStoreError> {
    if credential_file_or_journal_exists(path)? {
        return Ok(true);
    }
    let lock = path.with_file_name(CREDENTIAL_LOCK_FILE);
    match fs::symlink_metadata(&lock) {
        Ok(_) => Ok(true),
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(cause) => Err(CredentialStoreError::io(
            SettingsIoAction::Inspect,
            &lock,
            cause,
        )),
    }
}

/// Inspect saved credentials for display only. Do not create or recover a
/// transaction, even if opening the normal store would do so.
pub(super) fn load_credentials_for_browse(
    path: &Path,
) -> Result<Option<CredentialStore>, CredentialStoreError> {
    let key_store = credential_vault::default_master_key_store();
    load_credentials_for_browse_using(path, &*key_store)
}

fn load_credentials_for_browse_using(
    path: &Path,
    key_store: &dyn MasterKeyStore,
) -> Result<Option<CredentialStore>, CredentialStoreError> {
    if !credential_file_or_journal_exists(path)? {
        return Ok(None);
    }

    // All writers use this same lock, exclusively. Open only an existing
    // private regular file rather than creating the lock or its directory.
    let lock_path = path.with_file_name(CREDENTIAL_LOCK_FILE);
    let metadata = fs::symlink_metadata(&lock_path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            CredentialStoreError::MissingBrowseLock(lock_path.clone())
        } else {
            CredentialStoreError::io(SettingsIoAction::Inspect, &lock_path, error)
        }
    })?;
    if !metadata.is_file() {
        return Err(CredentialStoreError::NotRegularFile(lock_path));
    }
    let file = open_private_file(&lock_path)
        .map_err(|error| CredentialStoreError::io(SettingsIoAction::Read, &lock_path, error))?;
    let opened = file
        .metadata()
        .map_err(|error| CredentialStoreError::io(SettingsIoAction::Inspect, &lock_path, error))?;
    if !opened.is_file() {
        return Err(CredentialStoreError::NotRegularFile(lock_path));
    }
    ensure_private_permissions_with_source(&lock_path, &opened, "credential transaction lock")
        .map_err(CredentialStoreError::Permissions)?;
    FileExt::try_lock_shared(&file)
        .map_err(|error| CredentialStoreError::io(SettingsIoAction::Inspect, &lock_path, error))?;
    let _lock = CredentialFileLock(file);

    let journal_path = credential_journal_path(path);
    match fs::symlink_metadata(&journal_path) {
        Ok(_) => {
            return Err(CredentialStoreError::TransactionInterrupted(
                path.to_owned(),
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(CredentialStoreError::io(
                SettingsIoAction::Inspect,
                &journal_path,
                error,
            ));
        }
    }

    load_credentials_unlocked(path, key_store, open_private_file)
}

#[cfg(test)]
fn load_credentials_with_open_file(
    path: &Path,
    open_file: impl FnOnce(&Path) -> io::Result<File>,
) -> Result<Option<CredentialStore>, CredentialStoreError> {
    let key_store = credential_vault::default_master_key_store();
    load_credentials_using(path, &*key_store, open_file, &PrivateCredentialFileWriter)
}

fn load_credentials_using(
    path: &Path,
    key_store: &dyn MasterKeyStore,
    open_file: impl FnOnce(&Path) -> io::Result<File>,
    writer: &dyn CredentialFileWriter,
) -> Result<Option<CredentialStore>, CredentialStoreError> {
    if !credential_file_or_journal_exists(path)? {
        return Ok(None);
    }
    let _lock = CredentialFileLock::acquire(path)?;
    recover_credential_transaction(path, key_store, open_private_file, writer)?;
    load_credentials_unlocked(path, key_store, open_file)
}

fn load_credentials_unlocked(
    path: &Path,
    key_store: &dyn MasterKeyStore,
    open_file: impl FnOnce(&Path) -> io::Result<File>,
) -> Result<Option<CredentialStore>, CredentialStoreError> {
    let Some(bytes) = read_private_bytes(path, MAX_CREDENTIAL_BYTES, open_file)? else {
        return Ok(None);
    };
    let bytes = SecretBytes::new(bytes);
    match parse_existing_document(path, bytes.as_slice())? {
        ExistingCredentialDocument::Missing => Ok(None),
        ExistingCredentialDocument::Legacy(mut values) => {
            zeroize_values(&mut values);
            Err(CredentialStoreError::LegacyPlaintext(path.to_owned()))
        }
        ExistingCredentialDocument::Encrypted(envelope) => {
            let key_reference = envelope.key_reference().to_owned();
            let key = key_store
                .retrieve(&key_reference)
                .map_err(|cause| map_vault_error(path, cause))?;
            let plaintext = credential_vault::decrypt(&envelope, key.as_slice())
                .map_err(|cause| map_vault_error(path, cause))?;
            let mut values: BTreeMap<String, String> = serde_json::from_slice(plaintext.as_slice())
                .map_err(|_| CredentialStoreError::InvalidValue(path.to_owned()))?;
            if plaintext.as_slice().len() > MAX_CREDENTIAL_PLAINTEXT_BYTES
                || validate_credential_values(path, &values).is_err()
            {
                zeroize_values(&mut values);
                return Err(CredentialStoreError::InvalidValue(path.to_owned()));
            }
            Ok(Some(CredentialStore {
                values,
                key_reference: Some(key_reference),
            }))
        }
    }
}

pub(super) fn load_legacy_credentials(
    path: &Path,
) -> Result<CredentialStore, CredentialStoreError> {
    let key_store = credential_vault::default_master_key_store();
    if !credential_file_or_journal_exists(path)? {
        return Err(CredentialStoreError::InvalidJson(path.to_owned()));
    }
    let _lock = CredentialFileLock::acquire(path)?;
    recover_credential_transaction(
        path,
        &*key_store,
        open_private_file,
        &PrivateCredentialFileWriter,
    )?;
    let Some(bytes) = read_private_bytes(path, MAX_CREDENTIAL_BYTES, open_private_file)? else {
        return Err(CredentialStoreError::InvalidJson(path.to_owned()));
    };
    let bytes = SecretBytes::new(bytes);
    match parse_existing_document(path, bytes.as_slice())? {
        ExistingCredentialDocument::Legacy(values) => Ok(CredentialStore {
            values,
            key_reference: None,
        }),
        ExistingCredentialDocument::Encrypted(_) | ExistingCredentialDocument::Missing => {
            Err(CredentialStoreError::InvalidJson(path.to_owned()))
        }
    }
}

// Call under the provider settings lock, before committing a setup that
// confirmed this shared store but may not invoke its guarded writer.
pub(super) fn ensure_shared_credentials_unchanged(
    path: &Path,
    expected: &CredentialStore,
    expected_legacy: bool,
) -> Result<(), CredentialStoreError> {
    let unchanged = match load_credentials(path) {
        Ok(Some(current)) => {
            !expected_legacy
                && current.key_reference == expected.key_reference
                && current.values == expected.values
        }
        Ok(None) => !expected_legacy && expected.key_reference.is_none() && expected.is_empty(),
        Err(CredentialStoreError::LegacyPlaintext(_)) if expected_legacy => {
            load_legacy_credentials(path)?.values == expected.values
        }
        Err(CredentialStoreError::LegacyPlaintext(_)) => false,
        Err(error) => return Err(error),
    };
    if unchanged {
        Ok(())
    } else {
        Err(CredentialStoreError::StaleStore(path.to_owned()))
    }
}

#[derive(Debug)]
pub(super) enum ModelConfigurationWriteError {
    UnsupportedProvider,
    InvalidModel,
    Routing(&'static str),
    FallbackBudget,
    Encode,
    Write(PrivateFileWriteError),
}

impl fmt::Display for ModelConfigurationWriteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedProvider => formatter.write_str("unsupported provider"),
            Self::InvalidModel => formatter.write_str("invalid model ID"),
            Self::Routing(message) => formatter.write_str(message),
            Self::FallbackBudget => write!(
                formatter,
                "fallback budget must be between 1 and {MAX_FALLBACK_BUDGET_MICRO_USD} micro-USD"
            ),
            Self::Encode => formatter.write_str("cannot serialize model configuration"),
            Self::Write(source) => fmt::Display::fmt(source, formatter),
        }
    }
}

impl std::error::Error for ModelConfigurationWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Write(source) => Some(source),
            _ => None,
        }
    }
}

#[cfg(test)]
pub(super) fn save_model_defaults(
    path: &Path,
    provider: &str,
    model: &str,
) -> Result<(), ModelConfigurationWriteError> {
    save_model_configuration(path, provider, model, RoutingMode::Manual, false, None)
}

pub(super) fn save_model_configuration(
    path: &Path,
    provider: &str,
    model: &str,
    routing_mode: RoutingMode,
    allow_cross_provider_data_transfer: bool,
    fallback_budget_micro_usd: Option<u64>,
) -> Result<(), ModelConfigurationWriteError> {
    let Some(provider_kind) = ModelProvider::parse(provider) else {
        return Err(ModelConfigurationWriteError::UnsupportedProvider);
    };
    validate_model_name_for_provider(model, provider_kind)
        .map_err(|_| ModelConfigurationWriteError::InvalidModel)?;
    validate_route_settings(
        routing_mode,
        allow_cross_provider_data_transfer,
        fallback_budget_micro_usd,
    )
    .map_err(ModelConfigurationWriteError::Routing)?;
    if fallback_budget_micro_usd
        .is_some_and(|budget| budget == 0 || budget > MAX_FALLBACK_BUDGET_MICRO_USD)
    {
        return Err(ModelConfigurationWriteError::FallbackBudget);
    }
    let configuration = ModelConfiguration {
        provider,
        model,
        routing_mode: (routing_mode == RoutingMode::Automatic).then_some("automatic"),
        allow_cross_provider_data_transfer: allow_cross_provider_data_transfer.then_some("true"),
        fallback_budget_micro_usd: fallback_budget_micro_usd.map(|budget| budget.to_string()),
    };
    let contents =
        toml::to_string(&configuration).map_err(|_| ModelConfigurationWriteError::Encode)?;
    persist_private_file(path, contents.as_bytes(), "model configuration")
        .map_err(ModelConfigurationWriteError::Write)
}

#[derive(serde::Serialize)]
struct ModelConfiguration<'a> {
    provider: &'a str,
    model: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    routing_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_cross_provider_data_transfer: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fallback_budget_micro_usd: Option<String>,
}

pub(super) fn save_credentials(
    path: &Path,
    credentials: &mut CredentialStore,
) -> Result<(), CredentialStoreError> {
    save_credentials_with_legacy_replacement(path, credentials, false)
}

pub(super) fn save_direct_credentials(
    path: &Path,
    credentials: &mut CredentialStore,
    sync_parent_before_mutation: impl FnOnce() -> io::Result<()>,
) -> Result<(), CredentialStoreError> {
    let key_store = credential_vault::default_master_key_store();
    save_credentials_with_precommit(
        path,
        credentials,
        &*key_store,
        &PrivateCredentialFileWriter,
        CredentialWriteMode::Direct,
        || {
            sync_parent_before_mutation().map_err(|cause| {
                CredentialStoreError::io(SettingsIoAction::SyncParent, path, cause)
            })
        },
    )
}

pub(super) fn save_credentials_after_approved_migration(
    path: &Path,
    credentials: &mut CredentialStore,
) -> Result<(), CredentialStoreError> {
    save_credentials_with_legacy_replacement(path, credentials, true)
}

fn save_credentials_with_legacy_replacement(
    path: &Path,
    credentials: &mut CredentialStore,
    allow_legacy_replacement: bool,
) -> Result<(), CredentialStoreError> {
    let key_store = credential_vault::default_master_key_store();
    save_credentials_using(
        path,
        credentials,
        &*key_store,
        &PrivateCredentialFileWriter,
        allow_legacy_replacement,
    )
}

// Called only by setup under the provider settings lock. Keep the isolated
// lock through preflight and migration. Other operations take one credential
// lock at a time, including reset, which releases shared before isolated.
pub(super) fn save_nvidia_with_approved_migration(
    paths: &UserSettingsPaths,
    shared: &mut CredentialStore,
    isolated: &mut CredentialStore,
) -> Result<(), String> {
    save_nvidia_migration_using(paths, shared, isolated, &PrivateCredentialFileWriter)
}

fn save_nvidia_migration_using(
    paths: &UserSettingsPaths,
    shared: &mut CredentialStore,
    isolated: &mut CredentialStore,
    isolated_writer: &dyn CredentialFileWriter,
) -> Result<(), String> {
    let path = paths.nvidia_nim_credentials();
    if isolated.get(NVIDIA_NIM_API_KEY).is_none() {
        return Err(CredentialStoreError::InvalidValue(path).to_string());
    }
    validate_credential_values(&path, &isolated.values).map_err(|error| error.to_string())?;
    let mut migrated = false;
    save_credentials_with_precommit(
        &path,
        isolated,
        &*credential_vault::default_master_key_store(),
        isolated_writer,
        CredentialWriteMode::Normal { allow_legacy_replacement: false },
        || {
            save_credentials_after_approved_migration(&paths.credentials, shared)?;
            migrated = true;
            Ok(())
        },
    )
    .map_err(|error| {
        if migrated {
            format!("Shared credential migration completed, but NVIDIA setup did not finish; check settings and retry: {error}")
        } else {
            error.to_string()
        }
    })
}

fn save_credentials_using(
    path: &Path,
    credentials: &mut CredentialStore,
    key_store: &dyn MasterKeyStore,
    writer: &dyn CredentialFileWriter,
    allow_legacy_replacement: bool,
) -> Result<(), CredentialStoreError> {
    save_credentials_with_precommit(
        path,
        credentials,
        key_store,
        writer,
        CredentialWriteMode::Normal {
            allow_legacy_replacement,
        },
        || Ok(()),
    )
}

enum CredentialWriteMode {
    Normal { allow_legacy_replacement: bool },
    Direct,
}

fn save_credentials_with_precommit(
    path: &Path,
    credentials: &mut CredentialStore,
    key_store: &dyn MasterKeyStore,
    writer: &dyn CredentialFileWriter,
    mode: CredentialWriteMode,
    before_mutation: impl FnOnce() -> Result<(), CredentialStoreError>,
) -> Result<(), CredentialStoreError> {
    let _lock = CredentialFileLock::acquire(path)?;
    let allow_legacy_replacement = match mode {
        CredentialWriteMode::Normal {
            allow_legacy_replacement,
        } => {
            recover_credential_transaction(path, key_store, open_private_file, writer)?;
            allow_legacy_replacement
        }
        CredentialWriteMode::Direct => {
            let pending = credential_journal_path(path);
            match fs::symlink_metadata(&pending) {
                Err(cause) if cause.kind() == io::ErrorKind::NotFound => {}
                Err(cause) => {
                    return Err(CredentialStoreError::io(
                        SettingsIoAction::Inspect,
                        &pending,
                        cause,
                    ))
                }
                Ok(_) => {
                    return Err(CredentialStoreError::TransactionInterrupted(
                        path.to_owned(),
                    ))
                }
            }
            false
        }
    };
    let mut existing = inspect_existing_document(path, open_private_file)?;
    verify_existing_document(path, &mut existing, key_store)?;
    let old_key_reference = match existing {
        ExistingCredentialDocument::Missing => {
            if credentials.key_reference.is_some() {
                return Err(CredentialStoreError::StaleStore(path.to_owned()));
            }
            None
        }
        ExistingCredentialDocument::Legacy(mut values) => {
            zeroize_values(&mut values);
            if !allow_legacy_replacement {
                return Err(CredentialStoreError::LegacyPlaintext(path.to_owned()));
            }
            if credentials.key_reference.is_some() {
                return Err(CredentialStoreError::StaleStore(path.to_owned()));
            }
            None
        }
        ExistingCredentialDocument::Encrypted(envelope) => {
            let active_reference = envelope.key_reference().to_owned();
            if credentials.key_reference.as_deref() != Some(active_reference.as_str()) {
                return Err(CredentialStoreError::StaleStore(path.to_owned()));
            }
            Some(active_reference)
        }
    };

    if credentials.is_empty() {
        if matches!(mode, CredentialWriteMode::Direct) {
            before_mutation()?;
        }
        remove_credentials_unlocked(path, old_key_reference, key_store, writer)?;
        credentials.key_reference = None;
        return Ok(());
    }

    let plaintext = SecretBytes::new(
        serde_json::to_vec(&credentials.values)
            .map_err(|_| CredentialStoreError::InvalidValue(path.to_owned()))?,
    );
    if plaintext.as_slice().len() > MAX_CREDENTIAL_PLAINTEXT_BYTES {
        return Err(CredentialStoreError::TooLarge(path.to_owned()));
    }
    let new_key_reference = uuid::Uuid::new_v4().to_string();
    let new_key = credential_vault::create_key().map_err(|cause| map_vault_error(path, cause))?;
    let nonce = credential_vault::create_nonce().map_err(|cause| map_vault_error(path, cause))?;
    let journal = CredentialTransaction {
        version: CREDENTIAL_TRANSACTION_VERSION,
        old_key_reference: old_key_reference.clone(),
        new_key_reference: Some(new_key_reference.clone()),
    };
    before_mutation()?;
    write_credential_journal(path, &journal, writer)?;

    if key_store
        .store(&new_key_reference, new_key.as_slice())
        .is_err()
    {
        return Err(credential_error_after_rollback(
            path,
            key_store,
            writer,
            "vault key write",
            CredentialStoreError::VaultUnavailable,
        ));
    }
    let envelope = match credential_vault::encrypt(
        new_key.as_slice(),
        &new_key_reference,
        nonce.as_slice(),
        plaintext,
    ) {
        Ok(envelope) => envelope,
        Err(cause) => {
            return Err(credential_error_after_rollback(
                path,
                key_store,
                writer,
                "credential encryption",
                map_vault_error(path, cause),
            ));
        }
    };
    let bytes = match credential_vault::serialize_envelope(&envelope) {
        Ok(bytes) => bytes,
        Err(cause) => {
            return Err(credential_error_after_rollback(
                path,
                key_store,
                writer,
                "envelope serialization",
                map_vault_error(path, cause),
            ));
        }
    };
    match writer.write_document(path, &bytes) {
        Ok(()) => {
            credentials.key_reference = Some(new_key_reference);
            recover_credential_transaction(path, key_store, open_private_file, writer)
                .map_err(|_| CredentialStoreError::TransactionInterrupted(path.to_owned()))
        }
        Err(cause @ PrivateFileWriteError::BeforeCommit { .. }) => {
            if matches!(mode, CredentialWriteMode::Direct) {
                return Err(credential_error_after_rollback(
                    path,
                    key_store,
                    writer,
                    "credential document write",
                    CredentialStoreError::DocumentWrite(cause),
                ));
            }
            recover_credential_transaction(path, key_store, open_private_file, writer)?;
            Err(CredentialStoreError::TransactionInterrupted(
                path.to_owned(),
            ))
        }
        Err(PrivateFileWriteError::AfterCommit { .. }) => {
            credentials.key_reference = Some(new_key_reference);
            Err(CredentialStoreError::TransactionInterrupted(
                path.to_owned(),
            ))
        }
    }
}

// Keep detailed causes out of the new interrupted error: path and backend
// details are not needed to distinguish these failure categories.
fn credential_error_category(error: &CredentialStoreError) -> &'static str {
    use CredentialStoreError::*;
    match error {
        Io { .. } => "filesystem I/O",
        Permissions(_) | NotRegularFile(_) | MissingBrowseLock(_) => "private file inspection",
        TooLarge(_)
        | InvalidJson(_)
        | InvalidValue(_)
        | InvalidEnvelope(_)
        | LegacyPlaintext(_)
        | UnsupportedVersion(_) => "invalid or unsupported credential data",
        MissingVaultKey(_) | VaultUnavailable => "credential vault unavailable",
        SecureRandomUnavailable => "secure random source unavailable",
        AuthenticationFailed(_) => "credential authentication",
        JournalWrite(_, _) => "journal write",
        DocumentWrite(_) => "document write",
        TransactionInterrupted(_) | RollbackInterrupted { .. } => {
            "interrupted credential transaction"
        }
        StaleStore(_) => "credential store changed",
    }
}

fn credential_error_after_rollback(
    path: &Path,
    key_store: &dyn MasterKeyStore,
    writer: &dyn CredentialFileWriter,
    phase: &'static str,
    initiating: CredentialStoreError,
) -> CredentialStoreError {
    let mut interrupted_at = None;
    match credential_transaction::recover_credential_transaction_reporting(
        path,
        key_store,
        open_private_file,
        writer,
        |stage| interrupted_at = Some(stage),
    ) {
        Ok(_) => initiating,
        Err(rollback_error) => CredentialStoreError::RollbackInterrupted {
            phase,
            initiating: credential_error_category(&initiating),
            rollback: interrupted_at.unwrap_or_else(|| credential_error_category(&rollback_error)),
        },
    }
}

fn remove_credentials(path: &Path) -> Result<(), CredentialStoreError> {
    let key_store = credential_vault::default_master_key_store();
    remove_credentials_using(path, &*key_store, &PrivateCredentialFileWriter)
}

fn remove_credentials_using(
    path: &Path,
    key_store: &dyn MasterKeyStore,
    writer: &dyn CredentialFileWriter,
) -> Result<(), CredentialStoreError> {
    let _lock = CredentialFileLock::acquire(path)?;
    let outcome = recover_settings_credential_transaction(path, key_store, writer)?;
    let existing = inspect_existing_document(path, open_private_file)?;
    match existing {
        // When no journal was read, a prior unlink may not be durable yet.
        ExistingCredentialDocument::Missing if outcome == CredentialRecoveryOutcome::NoPending => {
            writer
                .sync_document_directory(path)
                .map_err(|_| CredentialStoreError::TransactionInterrupted(path.to_owned()))
        }
        ExistingCredentialDocument::Missing => Ok(()),
        ExistingCredentialDocument::Legacy(mut values) => {
            zeroize_values(&mut values);
            writer
                .remove_document(path)
                .map_err(|cause| CredentialStoreError::io(SettingsIoAction::Remove, path, cause))?;
            writer
                .sync_document_directory(path)
                .map_err(|_| CredentialStoreError::TransactionInterrupted(path.to_owned()))
        }
        ExistingCredentialDocument::Encrypted(envelope) => {
            let old_key_reference = envelope.key_reference().to_owned();
            let key = key_store
                .retrieve(&old_key_reference)
                .map_err(|cause| map_vault_error(path, cause))?;
            let plaintext = credential_vault::decrypt(&envelope, key.as_slice())
                .map_err(|cause| map_vault_error(path, cause))?;
            let mut values: BTreeMap<String, String> = serde_json::from_slice(plaintext.as_slice())
                .map_err(|_| CredentialStoreError::InvalidValue(path.to_owned()))?;
            if validate_credential_values(path, &values).is_err() {
                zeroize_values(&mut values);
                return Err(CredentialStoreError::InvalidValue(path.to_owned()));
            }
            zeroize_values(&mut values);
            remove_credentials_unlocked(path, Some(old_key_reference), key_store, writer)
        }
    }
}

#[derive(Debug)]
pub(super) enum SettingsResetError {
    ProfileEpoch(PrivateFileWriteError),
    UnfencedReset(PrivateFileWriteError),
    Credentials(CredentialStoreError),
    File(SettingsFileRemovalError),
    CleanupSync(io::Error),
    RoutingState(super::task_routing_state::TaskRoutingStateError),
    Multiple(Box<Self>, Box<Self>),
}

impl SettingsResetError {
    fn combine(first: Result<(), Self>, second: Result<(), Self>) -> Result<(), Self> {
        match (first, second) {
            (Err(primary), Err(additional)) => {
                Err(Self::Multiple(Box::new(primary), Box::new(additional)))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }
}

impl fmt::Display for SettingsResetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProfileEpoch(cause) => fmt::Display::fmt(cause, formatter),
            Self::UnfencedReset(cause) => {
                write!(
                    formatter,
                    "reset stopped before deleting saved settings: {cause}"
                )
            }
            Self::Credentials(cause) => fmt::Display::fmt(cause, formatter),
            Self::File(cause) => fmt::Display::fmt(cause, formatter),
            Self::CleanupSync(cause) => {
                write!(formatter, "could not synchronize reset settings: {cause}")
            }
            Self::RoutingState(cause) => fmt::Display::fmt(cause, formatter),
            Self::Multiple(primary, additional) => {
                write!(formatter, "{primary}; additionally: {additional}")
            }
        }
    }
}

impl std::error::Error for SettingsResetError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ProfileEpoch(cause) | Self::UnfencedReset(cause) => Some(cause),
            Self::Credentials(cause) => Some(cause),
            Self::File(cause) => Some(cause),
            Self::CleanupSync(cause) => Some(cause),
            Self::RoutingState(cause) => Some(cause),
            Self::Multiple(primary, _) => Some(primary.as_ref()),
        }
    }
}

// Serialize the confirmed setup commit (credential + model files) against a
// reset. Acquire this before any vault lock; do not hold it for prompts or I/O
// to a provider.
pub(super) fn lock_provider_settings(
    paths: &UserSettingsPaths,
) -> Result<CredentialFileLock, CredentialStoreError> {
    CredentialFileLock::acquire_named(
        &paths.model,
        "provider-settings.lock",
        "provider settings lock",
    )
}

/// Attempt the same provider settings lock without blocking the terminal UI.
#[cfg(feature = "interactive-host")]
pub(super) fn try_lock_provider_settings(
    paths: &UserSettingsPaths,
) -> Result<Option<CredentialFileLock>, CredentialStoreError> {
    CredentialFileLock::try_acquire_named(
        &paths.model,
        "provider-settings.lock",
        "provider settings lock",
    )
}

// Read while holding the provider settings lock. Missing is the legacy epoch.
pub(super) fn provider_profile_epoch(paths: &UserSettingsPaths) -> io::Result<Option<uuid::Uuid>> {
    let recovery = provider_profile_recovery_epoch_path(paths);
    if let Some(epoch) = read_provider_profile_epoch(&recovery)? {
        return Ok(Some(epoch));
    }
    read_provider_profile_epoch(
        &paths
            .provider_profiles
            .with_file_name(PROVIDER_PROFILE_EPOCH_FILE),
    )
}

fn provider_profile_recovery_epoch_path(paths: &UserSettingsPaths) -> std::path::PathBuf {
    paths
        .provider_profiles
        .with_file_name(PROVIDER_PROFILE_RECOVERY_EPOCH_FILE)
}

fn read_provider_profile_epoch(path: &Path) -> io::Result<Option<uuid::Uuid>> {
    let file = match open_private_file(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return match fs::symlink_metadata(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid provider profile epoch",
                )),
            };
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != 36 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid provider profile epoch",
        ));
    }
    ensure_private_permissions_with_source(path, &metadata, "provider profile epoch")
        .map_err(io::Error::other)?;
    let mut bytes = Vec::new();
    file.take(37).read_to_end(&mut bytes)?;
    if bytes.len() != 36 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid provider profile epoch",
        ));
    }
    uuid::Uuid::try_parse_ascii(&bytes)
        .map(Some)
        .map_err(io::Error::other)
}

pub(super) fn advance_provider_profile_epoch(
    paths: &UserSettingsPaths,
) -> Result<(), PrivateFileWriteError> {
    let recovery = provider_profile_recovery_epoch_path(paths);
    // Once committed, the recovery marker is authoritative for every later update.
    let path = match fs::symlink_metadata(&recovery) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => paths
            .provider_profiles
            .with_file_name(PROVIDER_PROFILE_EPOCH_FILE),
        _ => recovery,
    };
    persist_provider_profile_epoch(&path)
}

fn persist_provider_profile_epoch(path: &Path) -> Result<(), PrivateFileWriteError> {
    persist_private_file(
        path,
        uuid::Uuid::new_v4().to_string().as_bytes(),
        "provider profile epoch",
    )
}

// Retry ancestor synchronization regardless of current write permission.
// Without recorded provenance an unreadable ancestor might contain a
// previously unsynchronized entry: fail closed rather than call it durable.
pub(super) fn sync_provider_settings_entry(paths: &UserSettingsPaths) -> io::Result<()> {
    #[cfg(unix)]
    {
        sync_provider_settings_entry_using(paths, sync_parent_directory)
    }
    #[cfg(not(unix))]
    {
        sync_provider_profile_directory(&paths.model)
    }
}

#[cfg(unix)]
fn sync_provider_settings_entry_using(
    paths: &UserSettingsPaths,
    mut sync_directory: impl FnMut(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let directory = paths
        .model
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing settings directory"))?;
    let directory = directory.canonicalize()?;
    for parent in directory.ancestors().skip(1) {
        sync_directory(parent).map_err(|cause| {
            io::Error::new(
                cause.kind(),
                format!("settings ancestor durability could not be verified: {cause}"),
            )
        })?;
    }
    Ok(())
}

pub(super) fn sync_provider_profile_directory(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing profile directory"))?;
    sync_parent_directory(parent)
}

pub(super) fn remove_settings(paths: &UserSettingsPaths) -> Result<(), SettingsResetError> {
    remove_settings_using(paths, remove_credentials)
}

fn remove_settings_using(
    paths: &UserSettingsPaths,
    mut remove_store: impl FnMut(&Path) -> Result<(), CredentialStoreError>,
) -> Result<(), SettingsResetError> {
    let _settings = lock_provider_settings(paths).map_err(SettingsResetError::Credentials)?;
    // Reset is the only cooperating writer that can remove an existing profile
    // identity. Invalidate old confirmations before any destructive effects.
    let epoch = advance_provider_profile_epoch(paths).map_err(SettingsResetError::ProfileEpoch);
    if epoch.is_err() {
        // Keep the recovery generation separate from a blocked primary marker.
        // Do not remove saved settings unless one generation has been committed.
        let recovery = persist_provider_profile_epoch(&provider_profile_recovery_epoch_path(paths))
            .map_err(SettingsResetError::UnfencedReset);
        if recovery.is_err() {
            return SettingsResetError::combine(recovery, epoch);
        }
    }
    // Attempt both vault removals before touching unrelated settings. A failure
    // in either vault must not leave the other vault unprocessed.
    let shared = remove_store(&paths.credentials).map_err(SettingsResetError::Credentials);
    let isolated =
        remove_store(&paths.nvidia_nim_credentials()).map_err(SettingsResetError::Credentials);
    if shared.is_err() {
        return SettingsResetError::combine(shared, isolated);
    }
    // Preserve the legacy cleanup order, but do not let a cleanup error
    // hide a failed credential removal.
    let cleanup = remove_noncredential_settings(paths, sync_provider_profile_directory);
    SettingsResetError::combine(isolated, cleanup)
}

fn remove_noncredential_settings(
    paths: &UserSettingsPaths,
    sync_directory_of: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<(), SettingsResetError> {
    let cleanup = remove_noncredential_files(paths);
    let sync = sync_directory_of(&paths.model).map_err(SettingsResetError::CleanupSync);
    SettingsResetError::combine(cleanup, sync)
}

fn remove_noncredential_files(paths: &UserSettingsPaths) -> Result<(), SettingsResetError> {
    // Advisory metadata cleanup is independent of the existing reset ordering.
    // Report its failure without preventing the established cleanup sequence.
    let legacy = remove_ordinary_noncredential_files(paths);
    let links = remove_file_if_present(
        &super::provider_profiles::catalog_links_path(&paths.provider_profiles),
        "provider catalog links",
    )
    .map_err(SettingsResetError::File);
    SettingsResetError::combine(legacy, links)
}

fn remove_ordinary_noncredential_files(
    paths: &UserSettingsPaths,
) -> Result<(), SettingsResetError> {
    for (path, description) in [
        (paths.provider_profiles.as_path(), "provider profiles"),
        (&paths.model_evidence, "provider evidence"),
        (&paths.model_evidence_key, "provider evidence key"),
        (&paths.offline_process, "offline process settings"),
        (&paths.permission_mode, "permission settings"),
        (
            &paths.model.with_file_name("model-catalog-cache.json"),
            "model catalog cache",
        ),
    ] {
        remove_file_if_present(path, description).map_err(SettingsResetError::File)?;
    }
    super::task_routing_state::remove_task_routing_states(paths)
        .map_err(SettingsResetError::RoutingState)?;
    remove_file_if_present(&paths.model, "model configuration").map_err(SettingsResetError::File)
}

fn credential_entry_exists(path: &Path) -> Result<bool, CredentialStoreError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(cause) => Err(CredentialStoreError::io(
            SettingsIoAction::Inspect,
            path,
            cause,
        )),
    }
}

pub(super) fn credential_file_or_journal_exists(path: &Path) -> Result<bool, CredentialStoreError> {
    Ok(credential_entry_exists(path)? || credential_entry_exists(&credential_journal_path(path))?)
}

fn read_private_bytes(
    path: &Path,
    maximum_bytes: u64,
    open_file: impl FnOnce(&Path) -> io::Result<File>,
) -> Result<Option<Vec<u8>>, CredentialStoreError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(cause) => {
            return Err(CredentialStoreError::io(
                SettingsIoAction::Inspect,
                path,
                cause,
            ));
        }
    };
    if !metadata.file_type().is_file() {
        return Err(CredentialStoreError::NotRegularFile(path.to_owned()));
    }
    let file = open_file(path)
        .map_err(|cause| CredentialStoreError::io(SettingsIoAction::Read, path, cause))?;
    let opened_metadata = file
        .metadata()
        .map_err(|cause| CredentialStoreError::io(SettingsIoAction::Inspect, path, cause))?;
    if !opened_metadata.is_file() {
        return Err(CredentialStoreError::NotRegularFile(path.to_owned()));
    }
    ensure_private_permissions_with_source(path, &opened_metadata, "credential store")
        .map_err(CredentialStoreError::Permissions)?;
    let mut bytes = Vec::new();
    file.take(maximum_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|cause| CredentialStoreError::io(SettingsIoAction::Read, path, cause))?;
    if bytes.len() as u64 > maximum_bytes {
        bytes.zeroize();
        return Err(CredentialStoreError::TooLarge(path.to_owned()));
    }
    Ok(Some(bytes))
}

fn inspect_existing_document(
    path: &Path,
    open_file: impl FnOnce(&Path) -> io::Result<File>,
) -> Result<ExistingCredentialDocument, CredentialStoreError> {
    let Some(mut bytes) = read_private_bytes(path, MAX_CREDENTIAL_BYTES, open_file)? else {
        return Ok(ExistingCredentialDocument::Missing);
    };
    let document = parse_existing_document(path, &bytes);
    bytes.zeroize();
    document
}

fn parse_existing_document(
    path: &Path,
    bytes: &[u8],
) -> Result<ExistingCredentialDocument, CredentialStoreError> {
    match CredentialsEnvelope::parse(bytes) {
        Ok(envelope) => Ok(ExistingCredentialDocument::Encrypted(envelope)),
        Err(VaultError::UnsupportedVersion) => {
            Err(CredentialStoreError::UnsupportedVersion(path.to_owned()))
        }
        Err(VaultError::InvalidEnvelope) => {
            match serde_json::from_slice::<BTreeMap<String, String>>(bytes) {
                Ok(mut values) => {
                    if validate_credential_values(path, &values).is_ok() {
                        Ok(ExistingCredentialDocument::Legacy(values))
                    } else {
                        zeroize_values(&mut values);
                        Err(CredentialStoreError::InvalidValue(path.to_owned()))
                    }
                }
                Err(_) => {
                    let looks_encrypted = serde_json::from_slice::<serde_json::Value>(bytes)
                        .ok()
                        .and_then(|value| value.as_object().cloned())
                        .is_some_and(|object| object.contains_key("format"));
                    if looks_encrypted {
                        Err(CredentialStoreError::InvalidEnvelope(path.to_owned()))
                    } else {
                        Err(CredentialStoreError::InvalidJson(path.to_owned()))
                    }
                }
            }
        }
        Err(_) => Err(CredentialStoreError::InvalidEnvelope(path.to_owned())),
    }
}

fn validate_credential_values(
    path: &Path,
    values: &BTreeMap<String, String>,
) -> Result<(), CredentialStoreError> {
    if values
        .iter()
        .any(|(name, value)| !is_provider_credential_name(name) || !valid_credential(value))
    {
        Err(CredentialStoreError::InvalidValue(path.to_owned()))
    } else {
        Ok(())
    }
}

fn zeroize_values(values: &mut BTreeMap<String, String>) {
    for value in values.values_mut() {
        value.zeroize();
    }
}

fn map_vault_error(path: &Path, error: VaultError) -> CredentialStoreError {
    match error {
        VaultError::Unavailable => CredentialStoreError::VaultUnavailable,
        VaultError::RandomSourceUnavailable => CredentialStoreError::SecureRandomUnavailable,
        VaultError::MissingKey => CredentialStoreError::MissingVaultKey(path.to_owned()),
        VaultError::InvalidKey | VaultError::InvalidEnvelope => {
            CredentialStoreError::InvalidEnvelope(path.to_owned())
        }
        VaultError::UnsupportedVersion => CredentialStoreError::UnsupportedVersion(path.to_owned()),
        VaultError::AuthenticationFailed => {
            CredentialStoreError::AuthenticationFailed(path.to_owned())
        }
    }
}

pub(super) fn valid_credential(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 8 * 1024
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;
