//! Initial host-only transactional text replacement fixture.
//!
//! The existing TaskSession mutation fence and durable owner admission must
//! surround a production caller. No normal Runtime path calls this module.
//! A private, same-filesystem recovery directory retains both exchanged
//! objects. Uncertain effects are never automatically retried or deleted.

use super::paths::{open_workspace_parent, verify_root_descriptor};
use super::syscalls::{
    exchange_file_at, file_has_extended_metadata, fstat_file, is_regular_file, open_at,
    promotion_mount_identity, same_file_snapshot, set_mode, stat_at, sync_directory, sync_file,
    try_lock_file_exclusive, OpenRequest, RenameFileError,
};
use super::types::{CreateMode, DirHandle, WorkspaceRoot, MAX_FILE_SIZE};
use rejentt_sandbox::{WorkspaceStageArtifact, WorkspaceStageChange, WorkspaceStageKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use uuid::Uuid;

const VERSION: u32 = 1;
const MAX_CHANGES: usize = 256;
const MAX_TOTAL_TEXT: usize = 16 * 1024 * 1024;
const MAX_JOURNAL_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Fingerprint {
    device: u64,
    inode: u64,
    mode: u32,
    size: u64,
    uid: u32,
    gid: u32,
    links: u64,
    modified_seconds: i64,
    modified_nanos: i64,
    digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum IntentState {
    Pending,
    Staged,
    Applied,
    RollbackIntent,
    Restored,
    Unknown,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    backup: String,
    parent_device: u64,
    parent_inode: u64,
    parent_mount: u64,
    before: Fingerprint,
    after_digest: [u8; 32],
    staged: Option<Fingerprint>,
    state: IntentState,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u32,
    operation_id: String,
    workspace_device: u64,
    workspace_inode: u64,
    workspace_mount: u64,
    backup_device: u64,
    backup_inode: u64,
    backup_mount: u64,
    entries: Vec<Entry>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PromotionOutcome {
    AppliedRetained,
    RestoredRetained,
    RecoveryHold,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ObservedState {
    NotApplied,
    Applied,
    Restored,
    Unknown,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn protected_component(name: &OsStr) -> bool {
    const PROTECTED: [&str; 5] = [".git", ".agents", ".codex", ".rejentt", ".aws"];
    name.to_str().is_none_or(|name| {
        PROTECTED
            .iter()
            .any(|protected| name.eq_ignore_ascii_case(protected))
    })
}

fn safe_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    let original = Path::new(path);
    let mut normalized = std::path::PathBuf::new();
    for component in original.components() {
        let Component::Normal(name) = component else {
            return false;
        };
        let Some(name) = name.to_str() else {
            return false;
        };
        if protected_component(OsStr::new(name)) {
            return false;
        }
        normalized.push(name);
    }
    normalized.as_os_str() == original.as_os_str()
}

fn backup_name(operation: &str, index: usize) -> String {
    format!("promotion-{operation}-{index:04}")
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 has a fixed output size")
}

fn fingerprint(file: &File) -> io::Result<Fingerprint> {
    let first = fstat_file(file)?;
    let metadata = file.metadata()?;
    let user = crate::tools::owner_settings::private_files::current_user_id();
    // SAFETY: getegid has no arguments or preconditions.
    let group = unsafe { libc::getegid() };
    if !is_regular_file(&first)
        || first.size > MAX_FILE_SIZE as u64
        || metadata.nlink() != 1
        || metadata.uid() != user
        || metadata.gid() != group
        || metadata.mode() & 0o7000 != 0
        || file_has_extended_metadata(file)?
    {
        return Err(invalid("unsupported workspace source metadata"));
    }
    let mut read = file.try_clone()?;
    read.seek(SeekFrom::Start(0))?;
    let mut contents = Vec::new();
    read.take(MAX_FILE_SIZE as u64 + 1)
        .read_to_end(&mut contents)?;
    if contents.len() as u64 != first.size
        || std::str::from_utf8(&contents).is_err()
        || !same_file_snapshot(&first, &fstat_file(file)?)
        || file.metadata()?.mode() != metadata.mode()
    {
        return Err(invalid("workspace source changed or is not bounded UTF-8"));
    }
    Ok(Fingerprint {
        device: first.identity.volume,
        inode: first.identity.file,
        mode: metadata.mode() & 0o777,
        size: first.size,
        uid: metadata.uid(),
        gid: metadata.gid(),
        links: metadata.nlink(),
        modified_seconds: metadata.mtime(),
        modified_nanos: metadata.mtime_nsec(),
        digest: digest(&contents),
    })
}

fn open_fingerprinted(parent: &DirHandle, name: &OsStr) -> io::Result<(File, Fingerprint)> {
    let expected = stat_at(parent, name)?;
    if !is_regular_file(&expected) {
        return Err(invalid(
            "workspace promotion requires an original regular file",
        ));
    }
    let file = open_at(parent, name, OpenRequest::ReadFile)?;
    if !same_file_snapshot(&expected, &fstat_file(&file)?) {
        return Err(invalid("workspace promotion target changed while opening"));
    }
    let observed = fingerprint(&file)?;
    if !same_file_snapshot(&expected, &stat_at(parent, name)?) {
        return Err(invalid("workspace promotion target path changed"));
    }
    Ok((file, observed))
}

fn workspace_parent(
    root: &WorkspaceRoot,
    path: &str,
) -> io::Result<(DirHandle, std::ffi::OsString)> {
    if !safe_path(path) {
        return Err(invalid("protected or invalid workspace promotion path"));
    }
    verify_root_descriptor(&root.descriptor, root.path())
        .map_err(|_| invalid("workspace root changed"))?;
    open_workspace_parent(root, OsStr::new(path))
        .map_err(|_| invalid("workspace promotion parent is unavailable"))
}

fn verify_parent(parent: &DirHandle, entry: &Entry) -> io::Result<()> {
    let metadata = parent.file().metadata()?;
    if metadata.dev() != entry.parent_device
        || metadata.ino() != entry.parent_inode
        || promotion_mount_identity(parent.file())? != entry.parent_mount
    {
        return Err(invalid("workspace promotion parent identity changed"));
    }
    Ok(())
}

fn validate_recovery_root(root: &WorkspaceRoot, backup: &WorkspaceRoot) -> io::Result<()> {
    if root
        .path()
        .components()
        .any(|component| matches!(component, Component::Normal(name) if protected_component(name)))
    {
        return Err(invalid("workspace promotion root is in protected metadata"));
    }

    verify_root_descriptor(&backup.descriptor, backup.path())
        .map_err(|_| invalid("private recovery directory changed"))?;
    let data = backup.descriptor.file().metadata()?;
    let user = crate::tools::owner_settings::private_files::current_user_id();
    if data.uid() != user
        || data.mode() & 0o7777 != 0o700
        || root.identity()?.volume != backup.identity()?.volume
        || crate::tools::process::paths_overlap_with_mounts(root.path(), backup.path())
            .map_err(io::Error::other)?
    {
        return Err(invalid(
            "recovery directory must be private, disjoint and on the same filesystem",
        ));
    }
    Ok(())
}

impl Journal {
    fn encode(&self) -> io::Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        if bytes.len() > MAX_JOURNAL_BYTES {
            return Err(invalid("workspace promotion journal exceeds limit"));
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8], root: &WorkspaceRoot, backup: &WorkspaceRoot) -> io::Result<Self> {
        if bytes.len() > MAX_JOURNAL_BYTES {
            return Err(invalid("workspace promotion journal exceeds limit"));
        }
        let record: Journal = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        validate_recovery_root(root, backup)?;
        let operation = Uuid::parse_str(&record.operation_id).map_err(io::Error::other)?;
        let identity = root.identity()?;
        let backup_identity = backup.identity()?;
        if record.version != VERSION
            || operation.to_string() != record.operation_id
            || identity.volume != record.workspace_device
            || identity.file != record.workspace_inode
            || promotion_mount_identity(root.descriptor.file())? != record.workspace_mount
            || backup_identity.volume != record.backup_device
            || backup_identity.file != record.backup_inode
            || promotion_mount_identity(backup.descriptor.file())? != record.backup_mount
            || record.entries.is_empty()
            || record.entries.len() > MAX_CHANGES
        {
            return Err(invalid("workspace promotion journal identity is invalid"));
        }
        let mut paths = BTreeSet::new();
        for (index, entry) in record.entries.iter().enumerate() {
            if !safe_path(&entry.path)
                || !paths.insert(&entry.path)
                || entry.backup != backup_name(&record.operation_id, index)
                || entry.before.links != 1
                || entry.before.size > MAX_FILE_SIZE as u64
                || entry.before.mode & !0o777 != 0
                || entry.staged.as_ref().is_some_and(|staged| {
                    staged.digest != entry.after_digest
                        || staged.links != 1
                        || staged.mode != entry.before.mode
                        || staged.uid != entry.before.uid
                        || staged.gid != entry.before.gid
                        || staged.size > MAX_FILE_SIZE as u64
                })
                || (entry.state == IntentState::Pending && entry.staged.is_some())
                || (entry.state != IntentState::Pending
                    && entry.state != IntentState::Unknown
                    && entry.staged.is_none())
            {
                return Err(invalid("workspace promotion journal entry is invalid"));
            }
        }
        Ok(record)
    }
}

fn persist(
    record: &Journal,
    write_journal: &mut impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    write_journal(&record.encode()?)
}

fn inspect(root: &WorkspaceRoot, backup: &WorkspaceRoot, entry: &Entry) -> ObservedState {
    let result = (|| -> io::Result<ObservedState> {
        validate_recovery_root(root, backup)?;
        let (parent, name) = workspace_parent(root, &entry.path)?;
        verify_parent(&parent, entry)?;
        let (_, current) = open_fingerprinted(&parent, &name)?;
        let backup_name = OsStr::new(&entry.backup);
        let retained = match stat_at(&backup.descriptor, backup_name) {
            Ok(_) => Some(open_fingerprinted(&backup.descriptor, backup_name)?.1),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        match (&entry.staged, retained) {
            (None, None) if entry.state == IntentState::Pending && current == entry.before => {
                Ok(ObservedState::NotApplied)
            }
            (Some(staged), Some(retained)) if current == entry.before && &retained == staged => Ok(
                if matches!(
                    entry.state,
                    IntentState::Restored | IntentState::RollbackIntent
                ) {
                    ObservedState::Restored
                } else if entry.state == IntentState::Staged {
                    ObservedState::NotApplied
                } else {
                    ObservedState::Unknown
                },
            ),
            (Some(staged), Some(retained)) if &current == staged && retained == entry.before => {
                Ok(ObservedState::Applied)
            }
            _ => Ok(ObservedState::Unknown),
        }
    })();
    result.unwrap_or(ObservedState::Unknown)
}

fn prepare(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    artifact: &WorkspaceStageArtifact,
) -> io::Result<Journal> {
    validate_recovery_root(root, backup)?;
    artifact
        .source
        .verify_current(&root.process_descriptor()?)?;
    if artifact.changes.is_empty() || artifact.changes.len() > MAX_CHANGES {
        return Err(invalid("workspace promotion exceeds change limits"));
    }
    let operation_id = Uuid::new_v4().to_string();
    let identity = root.identity()?;
    let backup_identity = backup.identity()?;
    let mut entries = Vec::new();
    let mut paths = BTreeSet::new();
    let mut total = 0usize;
    for (index, change) in artifact.changes.iter().enumerate() {
        let WorkspaceStageChange::ReplaceText {
            path,
            before_sha256,
            contents,
        } = change
        else {
            return Err(invalid(
                "initial host promotion supports existing text replacements only",
            ));
        };
        let path_text = path
            .to_str()
            .filter(|path| safe_path(path))
            .ok_or_else(|| invalid("protected or invalid workspace promotion path"))?;
        if !paths.insert(path_text) || contents.len() > MAX_FILE_SIZE {
            return Err(invalid("invalid or oversized workspace promotion change"));
        }
        total = total
            .checked_add(contents.len())
            .filter(|total| *total <= MAX_TOTAL_TEXT)
            .ok_or_else(|| invalid("workspace promotion total exceeds limit"))?;
        let source = artifact
            .source
            .entries()
            .get(path)
            .ok_or_else(|| invalid("workspace source target was not captured"))?;
        if source.links != 1
            || source.mode & !0o777 != 0
            || !matches!(&source.kind, WorkspaceStageKind::Regular { sha256, .. } if sha256 == before_sha256)
        {
            return Err(invalid(
                "workspace promotion source is unsupported or inconsistent",
            ));
        }
        let (parent, name) = workspace_parent(root, path_text)?;
        artifact.source.verify_source_directory_identity(
            path.parent().unwrap_or_else(|| Path::new("")),
            parent.file(),
        )?;
        let (original, before) = open_fingerprinted(&parent, &name)?;
        artifact.source.verify_source_entry(path, &original)?;
        if before.digest != *before_sha256 || before.digest == digest(contents.as_bytes()) {
            return Err(invalid(
                "workspace promotion before/after contents are invalid",
            ));
        }
        entries.push(Entry {
            path: path_text.to_owned(),
            backup: backup_name(&operation_id, index),
            parent_device: parent.file().metadata()?.dev(),
            parent_inode: parent.file().metadata()?.ino(),
            parent_mount: promotion_mount_identity(parent.file())?,
            before,
            after_digest: digest(contents.as_bytes()),
            staged: None,
            state: IntentState::Pending,
        });
    }
    Ok(Journal {
        version: VERSION,
        operation_id,
        workspace_device: identity.volume,
        workspace_inode: identity.file,
        workspace_mount: promotion_mount_identity(root.descriptor.file())?,
        backup_device: backup_identity.volume,
        backup_inode: backup_identity.file,
        backup_mount: promotion_mount_identity(backup.descriptor.file())?,
        entries,
    })
}

/// Opaque fixture intent owned by the existing TaskSession permit. Neither
/// this type nor its execution route is exposed through model tools.
pub(crate) enum WorkspacePromotionFixtureIntent {
    Apply(WorkspaceStageArtifact),
    Rollback(Vec<u8>),
}

/// The existing TaskSession owns the authorization checks and exclusive
/// revision lease. Recheck its cancellation token at each exchange.
pub(crate) fn execute_workspace_promotion_fixture(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    intent: WorkspacePromotionFixtureIntent,
    write_journal: impl FnMut(&[u8]) -> io::Result<()>,
    mut before_exchange: impl FnMut() -> io::Result<()>,
) -> io::Result<PromotionOutcome> {
    let exchange = |left: &DirHandle, left_name: &OsStr, right: &DirHandle, right_name: &OsStr| {
        before_exchange().map_err(|_| RenameFileError::NotCommitted)?;
        exchange_file_at(left, left_name, right, right_name)
    };
    match intent {
        WorkspacePromotionFixtureIntent::Apply(artifact) => {
            apply_with_exchange(root, backup, &artifact, write_journal, exchange)
                .map(|(outcome, _)| outcome)
        }
        WorkspacePromotionFixtureIntent::Rollback(bytes) => {
            rollback_with_exchange(root, backup, &bytes, write_journal, exchange)
                .map(|(outcome, _)| outcome)
        }
    }
}

/// Fixture-only host effect. The caller holds the actual managed mutation
/// lease; write_journal must durably commit the supplied bounded record before
/// returning success. Retained originals are never destructively cleaned here.
fn apply(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    artifact: &WorkspaceStageArtifact,
    write_journal: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<(PromotionOutcome, Journal)> {
    apply_with_exchange(root, backup, artifact, write_journal, exchange_file_at)
}

// Test-only substitution point for an actual direct host edit during the
// final check/exchange interval; normal fixture calls use the real syscall.
fn apply_with_exchange(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    artifact: &WorkspaceStageArtifact,
    mut write_journal: impl FnMut(&[u8]) -> io::Result<()>,
    mut exchange: impl FnMut(&DirHandle, &OsStr, &DirHandle, &OsStr) -> Result<(), RenameFileError>,
) -> io::Result<(PromotionOutcome, Journal)> {
    let mut record = prepare(root, backup, artifact)?;
    persist(&record, &mut write_journal)?;
    for index in 0..record.entries.len() {
        let result = (|| -> io::Result<()> {
            validate_recovery_root(root, backup)?;
            let WorkspaceStageChange::ReplaceText { path, contents, .. } = &artifact.changes[index]
            else {
                return Err(invalid("inconsistent prepared workspace promotion"));
            };
            let backup_name = OsStr::new(&record.entries[index].backup);
            let mut staged = open_at(
                &backup.descriptor,
                backup_name,
                OpenRequest::CreateFile(CreateMode::from_bits(0o600)),
            )?;
            staged.write_all(contents.as_bytes())?;
            set_mode(
                &staged,
                CreateMode::from_bits(record.entries[index].before.mode),
            )?;
            sync_file(&staged)?;
            sync_directory(&backup.descriptor)?;
            // The creation handle may be write-only; fingerprint the pinned
            // stage again through the private directory and compare identity.
            let staged_identity = fstat_file(&staged)?.identity;
            drop(staged);
            let (_, staged) = open_fingerprinted(&backup.descriptor, backup_name)?;
            if staged.device != staged_identity.volume
                || staged.inode != staged_identity.file
                || staged.digest != record.entries[index].after_digest
                || staged.mode != record.entries[index].before.mode
                || staged.uid != record.entries[index].before.uid
                || staged.gid != record.entries[index].before.gid
            {
                return Err(invalid("private staged replacement changed"));
            }
            record.entries[index].staged = Some(staged);
            record.entries[index].state = IntentState::Staged;
            persist(&record, &mut write_journal)?;

            let entry = &record.entries[index];
            let (parent, name) = workspace_parent(root, &entry.path)?;
            verify_parent(&parent, entry)?;
            artifact.source.verify_source_directory_identity(
                path.parent().unwrap_or_else(|| Path::new("")),
                parent.file(),
            )?;
            let (original, current) = open_fingerprinted(&parent, &name)?;
            try_lock_file_exclusive(&original)?;
            artifact.source.verify_source_entry(path, &original)?;
            if current != entry.before || inspect(root, backup, entry) != ObservedState::NotApplied
            {
                return Err(invalid("workspace source changed before exchange"));
            }
            match exchange(
                &parent,
                &name,
                &backup.descriptor,
                OsStr::new(&entry.backup),
            ) {
                Ok(()) => {}
                Err(RenameFileError::NotCommitted) => {
                    return Err(io::Error::other("workspace exchange was not committed"))
                }
                Err(RenameFileError::CommittedButUnverified) => {
                    return Err(io::Error::other(
                        "workspace exchange durability is unverified",
                    ))
                }
            }
            // A direct host writer can race the last check. Unlike rename,
            // exchange preserves the actual displaced inode in private state;
            // on mismatch do not delete either object or replay blindly.
            if inspect(root, backup, entry) != ObservedState::Applied {
                return Err(invalid(
                    "workspace exchange result contains an unexpected object",
                ));
            }
            drop(original);
            record.entries[index].state = IntentState::Applied;
            persist(&record, &mut write_journal)
        })();
        if result.is_err() {
            record.entries[index].state = IntentState::Unknown;
            let _ = persist(&record, &mut write_journal);
            return Ok((PromotionOutcome::RecoveryHold, record));
        }
    }
    Ok((PromotionOutcome::AppliedRetained, record))
}

/// Explicit fixture rollback. Reconcile a durable record first, including a
/// crash after exchange but before its Applied receipt. If any destination
/// or backup has changed, preserve both and fail closed without mutation.
fn rollback(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    bytes: &[u8],
    write_journal: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<(PromotionOutcome, Journal)> {
    rollback_with_exchange(root, backup, bytes, write_journal, exchange_file_at)
}

fn rollback_with_exchange(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    bytes: &[u8],
    mut write_journal: impl FnMut(&[u8]) -> io::Result<()>,
    mut exchange: impl FnMut(&DirHandle, &OsStr, &DirHandle, &OsStr) -> Result<(), RenameFileError>,
) -> io::Result<(PromotionOutcome, Journal)> {
    let mut record = Journal::decode(bytes, root, backup)?;
    let observations: Vec<_> = record
        .entries
        .iter()
        .map(|entry| inspect(root, backup, entry))
        .collect();
    if observations.contains(&ObservedState::Unknown) {
        return Ok((PromotionOutcome::RecoveryHold, record));
    }
    for index in (0..record.entries.len()).rev() {
        if observations[index] != ObservedState::Applied {
            continue;
        }
        let result = (|| -> io::Result<()> {
            record.entries[index].state = IntentState::RollbackIntent;
            persist(&record, &mut write_journal)?;
            let entry = &record.entries[index];
            let (parent, name) = workspace_parent(root, &entry.path)?;
            verify_parent(&parent, entry)?;
            let (current_file, current) = open_fingerprinted(&parent, &name)?;
            try_lock_file_exclusive(&current_file)?;
            if entry.staged.as_ref() != Some(&current)
                || inspect(root, backup, entry) != ObservedState::Applied
            {
                return Err(invalid("workspace changed before explicit rollback"));
            }
            exchange(
                &parent,
                &name,
                &backup.descriptor,
                OsStr::new(&entry.backup),
            )
            .map_err(|_| io::Error::other("workspace rollback exchange is unverified"))?;
            if inspect(root, backup, entry) != ObservedState::Restored {
                return Err(invalid(
                    "workspace rollback result contains an unexpected object",
                ));
            }
            record.entries[index].state = IntentState::Restored;
            persist(&record, &mut write_journal)
        })();
        if result.is_err() {
            record.entries[index].state = IntentState::Unknown;
            let _ = persist(&record, &mut write_journal);
            return Ok((PromotionOutcome::RecoveryHold, record));
        }
    }
    Ok((PromotionOutcome::RestoredRetained, record))
}

#[cfg(test)]
mod tests;
