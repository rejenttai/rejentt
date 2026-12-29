//! Host-only transactional text replacement, no-clobber addition and deletion fixture.
//!
//! The existing TaskSession mutation fence and durable owner admission must
//! surround a production caller. No normal Runtime path calls this module.
//! A private, same-filesystem recovery directory retains both exchanged
//! objects. Uncertain effects are never automatically retried or deleted.

use super::paths::{open_workspace_parent, verify_root_descriptor};
use super::syscalls::{
    exchange_file_at, file_has_extended_metadata, fstat_file, is_directory, is_regular_file,
    mkdir_at, move_promotion_noreplace, open_at, promotion_mount_identity, same_file_snapshot,
    set_mode, stat_at, sync_directory, sync_file, try_lock_file_exclusive, DirectoryStream,
    OpenRequest, RenameFileError,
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

const VERSION: u32 = 2;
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DirectoryIdentity {
    device: u64,
    inode: u64,
    mount: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DirectoryFingerprint {
    identity: DirectoryIdentity,
    mode: u32,
    uid: u32,
    gid: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ObjectFingerprint {
    File(Fingerprint),
    Directory(DirectoryFingerprint),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum EntryKind {
    ReplaceText,
    DeleteText,
    CreateText,
    CreateDirectory,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ParentBinding {
    Captured { identity: DirectoryIdentity },
    Created { entry_index: usize },
}

#[derive(Clone, Copy)]
enum PromotionRename {
    Exchange,
    NoReplace,
}

impl PromotionRename {
    fn execute(
        self,
        left: &DirHandle,
        left_name: &OsStr,
        right: &DirHandle,
        right_name: &OsStr,
    ) -> Result<(), RenameFileError> {
        match self {
            Self::Exchange => exchange_file_at(left, left_name, right, right_name),
            Self::NoReplace => move_promotion_noreplace(left, left_name, right, right_name),
        }
    }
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
    kind: EntryKind,
    parent: ParentBinding,
    before: Option<Fingerprint>,
    after_digest: Option<[u8; 32]>,
    staged: Option<ObjectFingerprint>,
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

fn directory_identity(file: &File) -> io::Result<DirectoryIdentity> {
    let metadata = file.metadata()?;
    if !metadata.is_dir() {
        return Err(invalid("workspace promotion parent is not a directory"));
    }
    Ok(DirectoryIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        mount: promotion_mount_identity(file)?,
    })
}

fn open_directory_fingerprinted(
    parent: &DirHandle,
    name: &OsStr,
) -> io::Result<(File, DirectoryFingerprint)> {
    let expected = stat_at(parent, name)?;
    if !is_directory(&expected) {
        return Err(invalid("workspace promotion object is not a directory"));
    }
    let file = open_at(parent, name, OpenRequest::ReadDirectory)?;
    let current = fstat_file(&file)?;
    let metadata = file.metadata()?;
    let user = crate::tools::owner_settings::private_files::current_user_id();
    // SAFETY: getegid has no arguments or preconditions.
    let group = unsafe { libc::getegid() };
    if !same_file_snapshot(&expected, &current)
        || metadata.mode() & 0o7000 != 0
        || metadata.uid() != user
        || metadata.gid() != group
        || file_has_extended_metadata(&file)?
        || file.metadata()?.mode() != metadata.mode()
    {
        return Err(invalid(
            "workspace promotion directory metadata is unsupported or changed",
        ));
    }
    let identity = directory_identity(&file)?;
    Ok((
        file,
        DirectoryFingerprint {
            identity,
            mode: metadata.mode() & 0o777,
            uid: metadata.uid(),
            gid: metadata.gid(),
        },
    ))
}

fn open_object(
    parent: &DirHandle,
    name: &OsStr,
    kind: EntryKind,
) -> io::Result<Option<(File, ObjectFingerprint)>> {
    match stat_at(parent, name) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    let (file, fingerprint) = match kind {
        EntryKind::ReplaceText | EntryKind::DeleteText | EntryKind::CreateText => {
            let (file, fingerprint) = open_fingerprinted(parent, name)?;
            (file, ObjectFingerprint::File(fingerprint))
        }
        EntryKind::CreateDirectory => {
            let (file, fingerprint) = open_directory_fingerprinted(parent, name)?;
            (file, ObjectFingerprint::Directory(fingerprint))
        }
    };
    Ok(Some((file, fingerprint)))
}

fn directory_empty(file: File) -> io::Result<bool> {
    let mut stream = DirectoryStream::open(file)?;
    while let Some((name, _)) = stream.next_entry()? {
        if name != OsStr::new(".") && name != OsStr::new("..") {
            return Ok(false);
        }
    }
    Ok(true)
}

fn verify_parent(parent: &DirHandle, record: &Journal, index: usize) -> io::Result<()> {
    let expected = match &record.entries[index].parent {
        ParentBinding::Captured { identity } => identity,
        ParentBinding::Created { entry_index } => {
            let Some(ObjectFingerprint::Directory(directory)) =
                record.entries[*entry_index].staged.as_ref()
            else {
                return Err(invalid("workspace promotion parent was not staged"));
            };
            &directory.identity
        }
    };
    if directory_identity(parent.file())? != *expected {
        return Err(invalid("workspace promotion parent identity changed"));
    }
    Ok(())
}

// Creation in a disjoint private directory cannot reproduce inherited
// destination ACLs or setgid group inheritance. Reject such parents before
// constructing or moving an object; normal host umask remains authoritative.
fn validate_addition_parent(parent: &File) -> io::Result<()> {
    let metadata = parent.metadata()?;
    if metadata.mode() & 0o7000 != 0 || file_has_extended_metadata(parent)? {
        return Err(invalid(
            "workspace addition parent has unsupported inherited metadata",
        ));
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
            let valid_kind = match (&entry.kind, &entry.before, &entry.after_digest) {
                (EntryKind::ReplaceText, Some(before), Some(_))
                | (EntryKind::DeleteText, Some(before), None) => {
                    before.links == 1
                        && before.size <= MAX_FILE_SIZE as u64
                        && before.mode & !0o777 == 0
                }
                (EntryKind::CreateText, None, Some(_)) => true,
                (EntryKind::CreateDirectory, None, None) => true,
                _ => false,
            };
            let valid_stage = match (&entry.kind, &entry.staged, &entry.before) {
                (_, None, _) => true,
                (EntryKind::ReplaceText, Some(ObjectFingerprint::File(staged)), Some(before)) => {
                    Some(staged.digest) == entry.after_digest
                        && staged.links == 1
                        && staged.mode == before.mode
                        && staged.uid == before.uid
                        && staged.gid == before.gid
                        && staged.size <= MAX_FILE_SIZE as u64
                }
                (EntryKind::DeleteText, Some(ObjectFingerprint::File(staged)), Some(before)) => {
                    staged == before
                }
                (EntryKind::CreateText, Some(ObjectFingerprint::File(staged)), None) => {
                    Some(staged.digest) == entry.after_digest
                        && staged.links == 1
                        && staged.mode & !0o777 == 0
                        && staged.size <= MAX_FILE_SIZE as u64
                }
                (EntryKind::CreateDirectory, Some(ObjectFingerprint::Directory(staged)), None) => {
                    staged.mode & !0o777 == 0
                }
                _ => false,
            };
            let parent_path = Path::new(&entry.path)
                .parent()
                .unwrap_or_else(|| Path::new(""));
            let valid_parent = match &entry.parent {
                ParentBinding::Captured { identity } => {
                    identity.device == record.workspace_device
                        && identity.mount == record.workspace_mount
                }
                ParentBinding::Created { entry_index } => {
                    entry.kind != EntryKind::DeleteText
                        && *entry_index < index
                        && record.entries[*entry_index].kind == EntryKind::CreateDirectory
                        && Path::new(&record.entries[*entry_index].path) == parent_path
                }
            };
            if !safe_path(&entry.path)
                || !paths.insert(&entry.path)
                || entry.backup != backup_name(&record.operation_id, index)
                || !valid_kind
                || !valid_stage
                || !valid_parent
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

fn inspect(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    record: &Journal,
    index: usize,
) -> ObservedState {
    let entry = &record.entries[index];
    let result = (|| -> io::Result<ObservedState> {
        validate_recovery_root(root, backup)?;
        // A pending/restored child can be absent because its planned parent
        // was never applied or has already been restored. Verify that parent
        // through its own recorded dependency, not a path-only assumption.
        let current = match workspace_parent(root, &entry.path) {
            Ok((parent, name)) => {
                verify_parent(&parent, record, index)?;
                open_object(&parent, &name, entry.kind)?.map(|(_, fingerprint)| fingerprint)
            }
            Err(error) => {
                if let ParentBinding::Created { entry_index } = &entry.parent {
                    if matches!(
                        inspect(root, backup, record, *entry_index),
                        ObservedState::NotApplied | ObservedState::Restored
                    ) {
                        None
                    } else {
                        return Err(error);
                    }
                } else {
                    return Err(error);
                }
            }
        };
        let retained = open_object(&backup.descriptor, OsStr::new(&entry.backup), entry.kind)?;
        if entry.kind == EntryKind::CreateDirectory {
            if let Some((file, _)) = &retained {
                if !directory_empty(file.try_clone()?)? {
                    return Ok(ObservedState::Unknown);
                }
            }
        }
        let retained = retained.map(|(_, fingerprint)| fingerprint);
        let before = entry.before.clone().map(ObjectFingerprint::File);
        let staged = entry.staged.as_ref();
        if entry.state == IntentState::Pending
            && staged.is_none()
            && retained.is_none()
            && current == before
        {
            return Ok(ObservedState::NotApplied);
        }
        if entry.kind == EntryKind::DeleteText {
            if staged != before.as_ref() {
                return Ok(ObservedState::Unknown);
            }
            // Relocation retains the exact original, not a synthesized copy.
            // A concurrent replacement, occupied original path, or changed
            // retained file cannot be reconciled as a completed operation.
            if current == before && retained.is_none() {
                return Ok(match entry.state {
                    IntentState::Staged => ObservedState::NotApplied,
                    IntentState::RollbackIntent | IntentState::Restored => ObservedState::Restored,
                    _ => ObservedState::Unknown,
                });
            }
            if current.is_none()
                && retained == before
                && matches!(
                    entry.state,
                    IntentState::Staged
                        | IntentState::Applied
                        | IntentState::Unknown
                        | IntentState::RollbackIntent
                )
            {
                return Ok(ObservedState::Applied);
            }
            return Ok(ObservedState::Unknown);
        }
        if let Some(staged) = staged {
            if current == before && retained.as_ref() == Some(staged) {
                return Ok(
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
                );
            }
            if current.as_ref() == Some(staged) && retained == before {
                return Ok(ObservedState::Applied);
            }
        }
        Ok(ObservedState::Unknown)
    })();
    result.unwrap_or(ObservedState::Unknown)
}

fn prepare(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    artifact: &WorkspaceStageArtifact,
    operation: Uuid,
) -> io::Result<Journal> {
    validate_recovery_root(root, backup)?;
    artifact
        .source
        .verify_current(&root.process_descriptor()?)?;
    if artifact.changes.is_empty() || artifact.changes.len() > MAX_CHANGES {
        return Err(invalid("workspace promotion exceeds change limits"));
    }
    let operation_id = operation.to_string();
    let identity = root.identity()?;
    let backup_identity = backup.identity()?;
    let mut entries = Vec::new();
    let mut paths = BTreeSet::new();
    let mut total = 0usize;
    for (index, change) in artifact.changes.iter().enumerate() {
        let (kind, path, before_digest, contents) = match change {
            WorkspaceStageChange::ReplaceText {
                path,
                before_sha256,
                contents,
            } => (
                EntryKind::ReplaceText,
                path,
                Some(*before_sha256),
                Some(contents),
            ),
            WorkspaceStageChange::DeleteText {
                path,
                before_sha256,
            } => (EntryKind::DeleteText, path, Some(*before_sha256), None),
            WorkspaceStageChange::CreateText { path, contents } => {
                (EntryKind::CreateText, path, None, Some(contents))
            }
            WorkspaceStageChange::CreateDirectory { path } => {
                (EntryKind::CreateDirectory, path, None, None)
            }
        };
        let path_text = path
            .to_str()
            .filter(|path| safe_path(path))
            .ok_or_else(|| invalid("protected or invalid workspace promotion path"))?;
        if !paths.insert(path_text)
            || contents.is_some_and(|contents| contents.len() > MAX_FILE_SIZE)
        {
            return Err(invalid("invalid or oversized workspace promotion change"));
        }
        total = total
            .checked_add(contents.map_or(0, String::len))
            .filter(|total| *total <= MAX_TOTAL_TEXT)
            .ok_or_else(|| invalid("workspace promotion total exceeds limit"))?;
        let parent_path = path.parent().unwrap_or_else(|| Path::new(""));
        let source = artifact.source.entries().get(path);
        let existing_parent = parent_path.as_os_str().is_empty()
            || artifact
                .source
                .entries()
                .get(parent_path)
                .is_some_and(|entry| entry.kind == WorkspaceStageKind::Directory);
        let (parent_binding, original) = if existing_parent {
            let (parent, name) = workspace_parent(root, path_text)?;
            artifact
                .source
                .verify_source_directory_identity(parent_path, parent.file())?;
            if kind != EntryKind::ReplaceText {
                validate_addition_parent(parent.file())?;
                validate_addition_parent(backup.descriptor.file())?;
            }
            let original = open_object(&parent, &name, kind)?;
            (
                ParentBinding::Captured {
                    identity: directory_identity(parent.file())?,
                },
                original,
            )
        } else {
            let parent_index = entries
                .iter()
                .position(|entry: &Entry| {
                    entry.kind == EntryKind::CreateDirectory
                        && Path::new(&entry.path) == parent_path
                })
                .ok_or_else(|| invalid("workspace promotion parent is not captured or planned"))?;
            (
                ParentBinding::Created {
                    entry_index: parent_index,
                },
                None,
            )
        };
        let before = match kind {
            EntryKind::ReplaceText | EntryKind::DeleteText => {
                let source =
                    source.ok_or_else(|| invalid("workspace source target was not captured"))?;
                if source.links != 1
                    || source.mode & !0o777 != 0
                    || !matches!(&source.kind, WorkspaceStageKind::Regular { sha256, .. } if Some(*sha256) == before_digest)
                {
                    return Err(invalid(
                        "workspace promotion source is unsupported or inconsistent",
                    ));
                }
                let Some((file, ObjectFingerprint::File(before))) = original else {
                    return Err(invalid("workspace promotion target is unavailable"));
                };
                artifact.source.verify_source_entry(path, &file)?;
                if Some(before.digest) != before_digest
                    || contents.is_some_and(|contents| before.digest == digest(contents.as_bytes()))
                {
                    return Err(invalid(
                        "workspace promotion before/after contents are invalid",
                    ));
                }
                Some(before)
            }
            EntryKind::CreateText | EntryKind::CreateDirectory => {
                if source.is_some() || original.is_some() {
                    return Err(invalid("workspace addition target already exists"));
                }
                None
            }
        };
        if kind == EntryKind::DeleteText {
            let retained_bytes = usize::try_from(before.as_ref().expect("validated deletion").size)
                .map_err(io::Error::other)?;
            total = total
                .checked_add(retained_bytes)
                .filter(|total| *total <= MAX_TOTAL_TEXT)
                .ok_or_else(|| invalid("workspace promotion total exceeds limit"))?;
        }
        entries.push(Entry {
            path: path_text.to_owned(),
            backup: backup_name(&operation_id, index),
            kind,
            parent: parent_binding,
            before,
            after_digest: contents.map(|contents| digest(contents.as_bytes())),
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

impl WorkspacePromotionFixtureIntent {
    /// Identity allocated by the trusted permit, never by a model. Recovery
    /// carries the original journal operation and is validated again at effect.
    pub(crate) fn operation_id(&self) -> io::Result<Uuid> {
        match self {
            Self::Apply(_) => Ok(Uuid::new_v4()),
            Self::Rollback(bytes) => {
                if bytes.len() > MAX_JOURNAL_BYTES {
                    return Err(invalid("workspace promotion journal exceeds limit"));
                }
                let journal: Journal = serde_json::from_slice(bytes).map_err(io::Error::other)?;
                let operation = Uuid::parse_str(&journal.operation_id).map_err(io::Error::other)?;
                if operation.to_string() != journal.operation_id {
                    return Err(invalid("workspace promotion operation is invalid"));
                }
                Ok(operation)
            }
        }
    }
}

/// Persist only an exact matching journal under its pinned private directory.
/// The surrounding host holds the existing workspace owner marker lock.
pub(crate) fn persist_bound_workspace_promotion_fixture_journal(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    operation: Uuid,
    bytes: &[u8],
) -> io::Result<()> {
    let record = Journal::decode(bytes, root, backup)?;
    if record.operation_id != operation.to_string() {
        return Err(invalid("workspace promotion journal operation changed"));
    }
    persist_fixture_journal_bytes(backup, bytes)
}

// Both the existing low-level fixture and the bound integration use the
// same descriptor-relative private persistence, never separate ledgers.
fn persist_fixture_journal_bytes(backup: &WorkspaceRoot, bytes: &[u8]) -> io::Result<()> {
    let temporary = format!(".journal-{}", Uuid::new_v4());
    let temporary = OsStr::new(&temporary);
    let mut file = open_at(
        &backup.descriptor,
        temporary,
        OpenRequest::CreateFile(CreateMode::from_bits(0o600)),
    )?;
    file.write_all(bytes)?;
    sync_file(&file)?;
    drop(file);
    super::syscalls::rename_file_at(&backup.descriptor, temporary, OsStr::new("journal.json"))
        .map_err(|_| io::Error::other("workspace promotion journal durability unverified"))
}

/// Reopen the exact durable journal from the captured recovery descriptor,
/// not from an arbitrary path or caller-supplied JSON.
pub(crate) fn read_bound_workspace_promotion_fixture_journal(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    operation: Uuid,
) -> io::Result<Vec<u8>> {
    let file = open_at(
        &backup.descriptor,
        OsStr::new("journal.json"),
        OpenRequest::ReadFile,
    )?;
    let expected = fstat_file(&file)?;
    let metadata = file.metadata()?;
    let user = crate::tools::owner_settings::private_files::current_user_id();
    if !metadata.is_file()
        || metadata.uid() != user
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(invalid("workspace promotion journal is not owner-private"));
    }
    let mut bytes = Vec::new();
    (&file)
        .take((MAX_JOURNAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if !same_file_snapshot(&expected, &fstat_file(&file)?)
        || !same_file_snapshot(
            &expected,
            &stat_at(&backup.descriptor, OsStr::new("journal.json"))?,
        )
        || file.metadata()?.mode() != metadata.mode()
    {
        return Err(invalid("workspace promotion journal changed during read"));
    }
    let record = Journal::decode(&bytes, root, backup)?;
    if record.operation_id != operation.to_string() {
        return Err(invalid("workspace promotion journal operation changed"));
    }
    Ok(bytes)
}

/// The existing TaskSession owns the authorization checks and exclusive
/// revision lease. Recheck its cancellation token at each exchange.
pub(crate) fn execute_workspace_promotion_fixture(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    intent: WorkspacePromotionFixtureIntent,
    operation: Uuid,
    write_journal: impl FnMut(&[u8]) -> io::Result<()>,
    mut before_exchange: impl FnMut() -> io::Result<()>,
) -> io::Result<PromotionOutcome> {
    let exchange = |action: PromotionRename,
                    left: &DirHandle,
                    left_name: &OsStr,
                    right: &DirHandle,
                    right_name: &OsStr| {
        before_exchange().map_err(|_| RenameFileError::NotCommitted)?;
        action.execute(left, left_name, right, right_name)
    };
    match intent {
        WorkspacePromotionFixtureIntent::Apply(artifact) => {
            apply_with_operation(root, backup, &artifact, operation, write_journal, exchange)
                .map(|(outcome, _)| outcome)
        }
        WorkspacePromotionFixtureIntent::Rollback(bytes) => {
            if Journal::decode(&bytes, root, backup)?.operation_id != operation.to_string() {
                return Err(invalid("workspace promotion journal operation changed"));
            }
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
    apply_with_exchange(
        root,
        backup,
        artifact,
        write_journal,
        PromotionRename::execute,
    )
}

// Test-only substitution point for an actual direct host edit during the
// final check/exchange interval; normal fixture calls use the real syscall.
fn apply_with_exchange(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    artifact: &WorkspaceStageArtifact,
    write_journal: impl FnMut(&[u8]) -> io::Result<()>,
    exchange: impl FnMut(
        PromotionRename,
        &DirHandle,
        &OsStr,
        &DirHandle,
        &OsStr,
    ) -> Result<(), RenameFileError>,
) -> io::Result<(PromotionOutcome, Journal)> {
    apply_with_operation(
        root,
        backup,
        artifact,
        Uuid::new_v4(),
        write_journal,
        exchange,
    )
}

fn apply_with_operation(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    artifact: &WorkspaceStageArtifact,
    operation: Uuid,
    mut write_journal: impl FnMut(&[u8]) -> io::Result<()>,
    mut exchange: impl FnMut(
        PromotionRename,
        &DirHandle,
        &OsStr,
        &DirHandle,
        &OsStr,
    ) -> Result<(), RenameFileError>,
) -> io::Result<(PromotionOutcome, Journal)> {
    let mut record = prepare(root, backup, artifact, operation)?;
    persist(&record, &mut write_journal)?;
    for index in 0..record.entries.len() {
        let result = (|| -> io::Result<()> {
            validate_recovery_root(root, backup)?;
            let entry = &record.entries[index];
            let backup_name = OsStr::new(&entry.backup);
            let (path, contents) = match &artifact.changes[index] {
                WorkspaceStageChange::ReplaceText { path, contents, .. } => (path, Some(contents)),
                WorkspaceStageChange::DeleteText { path, .. } => (path, None),
                WorkspaceStageChange::CreateText { path, contents } => (path, Some(contents)),
                WorkspaceStageChange::CreateDirectory { path } => (path, None),
            };
            let staged = if entry.kind == EntryKind::DeleteText {
                match stat_at(&backup.descriptor, backup_name) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                    Ok(_) => return Err(invalid("private deletion recovery name is occupied")),
                }
                ObjectFingerprint::File(entry.before.clone().expect("validated deletion source"))
            } else if entry.kind == EntryKind::CreateDirectory {
                mkdir_at(
                    &backup.descriptor,
                    backup_name,
                    CreateMode::from_bits(0o777),
                )?;
                let (directory, fingerprint) =
                    open_directory_fingerprinted(&backup.descriptor, backup_name)?;
                sync_file(&directory)?;
                sync_directory(&backup.descriptor)?;
                ObjectFingerprint::Directory(fingerprint)
            } else {
                let mode = if entry.kind == EntryKind::ReplaceText {
                    0o600
                } else {
                    0o666
                };
                let mut staged = open_at(
                    &backup.descriptor,
                    backup_name,
                    OpenRequest::CreateFile(CreateMode::from_bits(mode)),
                )?;
                staged.write_all(contents.expect("validated text change").as_bytes())?;
                if let Some(before) = &entry.before {
                    set_mode(&staged, CreateMode::from_bits(before.mode))?;
                }
                sync_file(&staged)?;
                sync_directory(&backup.descriptor)?;
                let staged_identity = fstat_file(&staged)?.identity;
                drop(staged);
                let (_, staged) = open_fingerprinted(&backup.descriptor, backup_name)?;
                if staged.device != staged_identity.volume
                    || staged.inode != staged_identity.file
                    || Some(staged.digest) != entry.after_digest
                    || entry.before.as_ref().is_some_and(|before| {
                        staged.mode != before.mode
                            || staged.uid != before.uid
                            || staged.gid != before.gid
                    })
                {
                    return Err(invalid("private staged replacement changed"));
                }
                ObjectFingerprint::File(staged)
            };
            record.entries[index].staged = Some(staged);
            record.entries[index].state = IntentState::Staged;
            persist(&record, &mut write_journal)?;

            let entry = &record.entries[index];
            let (parent, name) = workspace_parent(root, &entry.path)?;
            verify_parent(&parent, &record, index)?;
            if entry.kind != EntryKind::ReplaceText {
                validate_addition_parent(parent.file())?;
                validate_addition_parent(backup.descriptor.file())?;
            }
            if matches!(entry.parent, ParentBinding::Captured { .. }) {
                artifact.source.verify_source_directory_identity(
                    path.parent().unwrap_or_else(|| Path::new("")),
                    parent.file(),
                )?;
            }
            let original = if let Some(before) = &entry.before {
                let (original, current) = open_fingerprinted(&parent, &name)?;
                try_lock_file_exclusive(&original)?;
                artifact.source.verify_source_entry(path, &original)?;
                if current != *before {
                    return Err(invalid("workspace source changed before exchange"));
                }
                Some(original)
            } else {
                if open_object(&parent, &name, entry.kind)?.is_some() {
                    return Err(invalid("workspace addition target already exists"));
                }
                None
            };
            if inspect(root, backup, &record, index) != ObservedState::NotApplied {
                return Err(invalid("workspace promotion target or stage changed"));
            }
            let renamed = if entry.kind == EntryKind::ReplaceText {
                exchange(
                    PromotionRename::Exchange,
                    &parent,
                    &name,
                    &backup.descriptor,
                    OsStr::new(&entry.backup),
                )
            } else if entry.kind == EntryKind::DeleteText {
                exchange(
                    PromotionRename::NoReplace,
                    &parent,
                    &name,
                    &backup.descriptor,
                    OsStr::new(&entry.backup),
                )
            } else {
                exchange(
                    PromotionRename::NoReplace,
                    &backup.descriptor,
                    OsStr::new(&entry.backup),
                    &parent,
                    &name,
                )
            };
            match renamed {
                Ok(()) => {}
                Err(RenameFileError::NotCommitted) => {
                    return Err(io::Error::other("workspace promotion was not committed"))
                }
                Err(RenameFileError::CommittedButUnverified) => {
                    return Err(io::Error::other(
                        "workspace promotion durability is unverified",
                    ))
                }
            }
            // A direct writer may race this check; exchange retains the
            // displaced original, while no-replace cannot destroy an
            // unexpectedly created destination.
            if inspect(root, backup, &record, index) != ObservedState::Applied {
                return Err(invalid(
                    "workspace promotion result contains an unexpected object",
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
    rollback_with_exchange(root, backup, bytes, write_journal, PromotionRename::execute)
}

fn rollback_with_exchange(
    root: &WorkspaceRoot,
    backup: &WorkspaceRoot,
    bytes: &[u8],
    mut write_journal: impl FnMut(&[u8]) -> io::Result<()>,
    mut exchange: impl FnMut(
        PromotionRename,
        &DirHandle,
        &OsStr,
        &DirHandle,
        &OsStr,
    ) -> Result<(), RenameFileError>,
) -> io::Result<(PromotionOutcome, Journal)> {
    let mut record = Journal::decode(bytes, root, backup)?;
    let observations: Vec<_> = (0..record.entries.len())
        .map(|index| inspect(root, backup, &record, index))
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
            verify_parent(&parent, &record, index)?;
            if entry.kind == EntryKind::DeleteText {
                let (original, retained) =
                    open_fingerprinted(&backup.descriptor, OsStr::new(&entry.backup))?;
                try_lock_file_exclusive(&original)?;
                if entry.before.as_ref() != Some(&retained)
                    || inspect(root, backup, &record, index) != ObservedState::Applied
                {
                    return Err(invalid("retained deletion original changed"));
                }
                // Never replace a concurrently recreated original path.
                exchange(
                    PromotionRename::NoReplace,
                    &backup.descriptor,
                    OsStr::new(&entry.backup),
                    &parent,
                    &name,
                )
                .map_err(|_| io::Error::other("workspace deletion rollback is unverified"))?;
                if inspect(root, backup, &record, index) != ObservedState::Restored {
                    return Err(invalid("workspace deletion rollback changed"));
                }
                record.entries[index].state = IntentState::Restored;
                return persist(&record, &mut write_journal);
            }
            let Some((current_file, current)) = open_object(&parent, &name, entry.kind)? else {
                return Err(invalid("workspace rollback target disappeared"));
            };
            if entry.kind == EntryKind::CreateDirectory {
                // Planned children were restored first. Do not move a
                // directory containing a concurrent unplanned user child.
                if !directory_empty(current_file.try_clone()?)? {
                    return Err(invalid("created directory has concurrent children"));
                }
            } else {
                try_lock_file_exclusive(&current_file)?;
            }
            if entry.staged.as_ref() != Some(&current)
                || inspect(root, backup, &record, index) != ObservedState::Applied
            {
                return Err(invalid("workspace changed before explicit rollback"));
            }
            let action = if entry.kind == EntryKind::ReplaceText {
                PromotionRename::Exchange
            } else {
                PromotionRename::NoReplace
            };
            exchange(
                action,
                &parent,
                &name,
                &backup.descriptor,
                OsStr::new(&entry.backup),
            )
            .map_err(|_| io::Error::other("workspace rollback rename is unverified"))?;
            if inspect(root, backup, &record, index) != ObservedState::Restored {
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
