//! Content snapshots of pinned disposable workspace mounts.
//!
//! No workspace changes are applied here. Callers must already own the
//! staging descriptor and establish payload quiescence before scanning.

use super::*;
use sha2::{Digest, Sha256};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Bounded semantic contents of one retained staging mount.
#[derive(Debug, Eq, PartialEq)]
pub struct WorkspaceStageManifest {
    root: StageRoot,
    entries: BTreeMap<PathBuf, WorkspaceStageEntry>,
}

#[derive(Debug, Eq, PartialEq)]
struct StageRoot {
    device: u64,
    inode: u64,
    mount: u64,
    mode: u32,
}

impl StageRoot {
    fn capture(stamp: &Stamp) -> Self {
        Self {
            device: stamp.0.st_dev,
            inode: stamp.0.st_ino,
            mount: stamp.1,
            mode: stamp.0.st_mode & 0o7777,
        }
    }
}

/// Metadata retained for change classification, never host metadata to apply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceStageEntry {
    pub kind: WorkspaceStageKind,
    pub mode: u32,
    pub links: u64,
    bounded_text: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WorkspaceStageKind {
    Directory,
    Regular { bytes: u64, sha256: [u8; 32] },
    Symlink { bytes: u64, sha256: [u8; 32] },
}

impl WorkspaceStageManifest {
    pub fn entries(&self) -> &BTreeMap<PathBuf, WorkspaceStageEntry> {
        &self.entries
    }
}

const WORKSPACE_STAGE_MARKER: u8 = b'W';

/// Transfer the pinned private staging directory from the trusted runner.
/// The separate stream is consumed before payload execution.
#[doc(hidden)]
pub fn hand_workspace_stage_to_host(
    handoff: std::os::unix::net::UnixStream,
    stage: &File,
) -> io::Result<()> {
    use std::time::Duration;
    handoff.set_write_timeout(Some(Duration::from_secs(10)))?;
    crate::runner_handshake::send_single_descriptor(
        &handoff,
        WORKSPACE_STAGE_MARKER,
        stage.as_fd(),
    )?;
    // The receiver checks EOF in addition to the exact descriptor frame.
    handoff.shutdown(std::net::Shutdown::Write)?;
    Ok(())
}

#[cfg(any(test, feature = "bounded-workspace-host-fixture"))]
pub(crate) fn receive_workspace_stage(
    mut handoff: std::os::unix::net::UnixStream,
) -> io::Result<(File, WorkspaceStageManifest)> {
    use std::time::Duration;
    handoff.set_read_timeout(Some(Duration::from_secs(10)))?;
    let stage = File::from(crate::runner_handshake::receive_single_descriptor(
        &handoff,
        WORKSPACE_STAGE_MARKER,
    )?);
    let mut trailing = [0u8; 1];
    if handoff.read(&mut trailing)? != 0 {
        return Err(invalid("workspace stage handoff returned trailing data"));
    }
    let manifest = capture_workspace_stage_manifest(&stage)?;
    Ok((stage, manifest))
}

/// Reads a bounded content manifest through the original staging descriptor.
/// The mount must be the writable private tmpfs established by the trusted
/// runner. This function does not prove quiescence: the caller must hold a
/// pre-launch gate or have confirmed complete payload descendant cleanup.
/// No path is reopened through an ambient host pathname.
#[doc(hidden)]
pub fn capture_workspace_stage_manifest(stage: &File) -> io::Result<WorkspaceStageManifest> {
    if fs::fstatfs(stage)?.f_type != libc::TMPFS_MAGIC {
        return Err(invalid("staging descriptor is not a workspace tmpfs"));
    }
    let target = fs::fstatvfs(stage)?;
    if target.f_blocks.checked_mul(target.f_frsize) != Some(WORKSPACE_TMPFS_BYTES)
        || target.f_flag.contains(fs::StatVfsMountFlags::RDONLY)
    {
        return Err(invalid("unexpected workspace tmpfs capacity or flags"));
    }
    capture(stage, PROFILE_LIMITS)
}

fn capture(stage: &File, limits: Limits) -> io::Result<WorkspaceStageManifest> {
    capture_with_stamps(stage, limits).map(|(manifest, _)| manifest)
}

fn capture_with_stamps(
    stage: &File,
    limits: Limits,
) -> io::Result<(WorkspaceStageManifest, Directory)> {
    let root = stat(stage)?;
    if root.kind() != FileType::Directory {
        return Err(invalid("staging descriptor is not a directory"));
    }
    let mut budget = Budget {
        limits,
        entries: 0,
        bytes: 0,
    };
    let mut entries = BTreeMap::new();
    let checked = scan(stage, root, Path::new(""), 0, &mut budget, &mut entries)?;
    // Recheck the complete descriptor-relative tree after collecting all
    // digests. A changed identity or metadata stamp invalidates the result.
    verify_directory(stage, &checked)?;
    Ok((
        WorkspaceStageManifest {
            root: StageRoot::capture(&root),
            entries,
        },
        checked,
    ))
}

fn scan(
    dir: &File,
    stamp: Stamp,
    relative: &Path,
    depth: usize,
    budget: &mut Budget,
    output: &mut BTreeMap<PathBuf, WorkspaceStageEntry>,
) -> io::Result<Directory> {
    stamp.check(stat(dir)?)?;
    let listing = names(dir, budget.limits.entries - budget.entries)?;
    if depth >= budget.limits.depth && !listing.is_empty() {
        return Err(invalid("workspace snapshot exceeds directory depth limit"));
    }
    budget.entries += listing.len();
    let mut entries = BTreeMap::new();
    for (name, entry) in listing {
        entry.check_same_mount(&stamp)?;
        let path = relative.join(std::ffi::OsStr::from_bytes(name.as_bytes()));
        let (kind, children, bounded_text) = match entry.kind() {
            FileType::Directory => {
                let child = directory_at(dir, &name)?;
                entry.check(stat(&child)?)?;
                let children = scan(&child, entry, &path, depth + 1, budget, output)?;
                (WorkspaceStageKind::Directory, Some(children), false)
            }
            FileType::RegularFile => {
                let (kind, bounded_text) = hash_regular(dir, &name, &entry, budget)?;
                (kind, None, bounded_text)
            }
            FileType::Symlink => (hash_link(dir, &name, &entry, budget)?, None, false),
            _ => return Err(invalid("workspace snapshot rejects special files")),
        };
        entry.check(stat(pin_path(dir, &name)?)?)?;
        if output
            .insert(
                path,
                WorkspaceStageEntry {
                    kind,
                    mode: entry.0.st_mode & 0o7777,
                    // rustix Stat uses architecture-specific link-count widths.
                    #[allow(clippy::unnecessary_cast)]
                    links: entry.0.st_nlink as u64,
                    bounded_text,
                },
            )
            .is_some()
        {
            return Err(invalid("duplicate staged workspace path"));
        }
        entries.insert(
            name,
            Entry {
                stamp: entry,
                children,
            },
        );
    }
    stamp.check(stat(dir)?)?;
    Ok(Directory { stamp, entries })
}

fn hash_regular(
    dir: &File,
    name: &CStr,
    expected: &Stamp,
    budget: &mut Budget,
) -> io::Result<(WorkspaceStageKind, bool)> {
    let bytes =
        u64::try_from(expected.0.st_size).map_err(|_| invalid("invalid workspace file size"))?;
    budget.charge(bytes)?;
    let pinned = pin_entry(dir, name, expected)?;
    // The path opens only the process-owned pinned descriptor, not a mutable
    // stage entry. O_PATH prevents opening substituted special-file contents.
    let proc_fd = format!("/proc/self/fd/{}", pinned.as_raw_fd());
    let mut file = File::from(fs::open(
        proc_fd.as_str(),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    expected.check(stat(&file)?)?;
    let mut hasher = Sha256::new();
    let mut text =
        (bytes <= MAX_EXPORTED_TEXT_BYTES as u64).then(|| Vec::with_capacity(bytes as usize));
    let mut remaining = bytes;
    let mut buffer = [0_u8; 16 * 1024];
    while remaining != 0 {
        let count = file.read(&mut buffer[..remaining.min(16 * 1024) as usize])?;
        if count == 0 {
            return Err(invalid("workspace file size changed during snapshot"));
        }
        hasher.update(&buffer[..count]);
        if let Some(text) = &mut text {
            text.extend_from_slice(&buffer[..count]);
        }
        remaining -= count as u64;
    }
    if file.read(&mut buffer[..1])? != 0 {
        return Err(invalid("workspace file size changed during snapshot"));
    }
    expected.check(stat(&file)?)?;
    let bounded_text =
        text.is_some_and(|text| !text.contains(&0) && std::str::from_utf8(&text).is_ok());
    Ok((
        WorkspaceStageKind::Regular {
            bytes,
            sha256: hasher.finalize().into(),
        },
        bounded_text,
    ))
}

fn hash_link(
    dir: &File,
    name: &CStr,
    expected: &Stamp,
    budget: &mut Budget,
) -> io::Result<WorkspaceStageKind> {
    let pinned = pin_entry(dir, name, expected)?;
    let mut target = [0_u8; LINK_BYTES];
    let length = fs::readlinkat_raw(&pinned, c"", &mut target[..])?;
    if length == target.len() || u64::try_from(expected.0.st_size).ok() != Some(length as u64) {
        return Err(invalid("workspace link changed or exceeds snapshot limit"));
    }
    budget.charge(length as u64)?;
    expected.check(stat(&pinned)?)?;
    Ok(WorkspaceStageKind::Symlink {
        bytes: length as u64,
        sha256: Sha256::digest(&target[..length]).into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs as host_fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    pub(super) fn with_stage(test: impl FnOnce(&Path)) {
        let root = std::env::temp_dir().join(format!("rejentt-stage-{}", uuid::Uuid::new_v4()));
        host_fs::create_dir(&root).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = host_fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        test(&root);
    }

    #[test]
    fn captures_content_mode_and_link_topology_without_following_links() {
        with_stage(|root| {
            let file = root.join("file");
            host_fs::write(&file, b"first").unwrap();
            host_fs::set_permissions(&file, host_fs::Permissions::from_mode(0o600)).unwrap();
            host_fs::create_dir(root.join("nested")).unwrap();
            symlink("/dev/zero", root.join("nested/link")).unwrap();
            let descriptor = File::open(root).unwrap();
            let before = capture(&descriptor, PROFILE_LIMITS).unwrap();
            let first = &before.entries()[Path::new("file")];
            assert_eq!(
                first.kind,
                WorkspaceStageKind::Regular {
                    bytes: 5,
                    sha256: Sha256::digest(b"first").into()
                }
            );
            assert_eq!(first.mode, 0o600);
            assert_eq!(first.links, 1);
            assert_eq!(
                before.entries()[Path::new("nested/link")].kind,
                WorkspaceStageKind::Symlink {
                    bytes: 9,
                    sha256: Sha256::digest(b"/dev/zero").into(),
                }
            );
            host_fs::write(&file, b"other").unwrap();
            host_fs::set_permissions(&file, host_fs::Permissions::from_mode(0o700)).unwrap();
            host_fs::hard_link(&file, root.join("second")).unwrap();
            let after = capture(&descriptor, PROFILE_LIMITS).unwrap();
            let changed = &after.entries()[Path::new("file")];
            assert_ne!(first.kind, changed.kind);
            assert_eq!(changed.mode, 0o700);
            assert_eq!(changed.links, 2);
            assert_eq!(&after.entries()[Path::new("second")], changed);
            assert_ne!(before, after);
        });
    }

    #[test]
    fn rejects_special_entries_and_bounded_scans_without_partial_manifests() {
        with_stage(|root| {
            host_fs::write(root.join("first"), b"abc").unwrap();
            let descriptor = File::open(root).unwrap();
            assert!(capture(
                &descriptor,
                Limits {
                    file_bytes: 2,
                    ..PROFILE_LIMITS
                }
            )
            .is_err());
            host_fs::write(root.join("second"), b"abc").unwrap();
            assert!(capture(
                &descriptor,
                Limits {
                    total_bytes: 5,
                    ..PROFILE_LIMITS
                }
            )
            .is_err());
            assert!(capture(
                &descriptor,
                Limits {
                    entries: 1,
                    ..PROFILE_LIMITS
                }
            )
            .is_err());
            host_fs::create_dir(root.join("nested")).unwrap();
            host_fs::write(root.join("nested/child"), b"data").unwrap();
            assert!(capture(
                &descriptor,
                Limits {
                    depth: 1,
                    ..PROFILE_LIMITS
                }
            )
            .is_err());
            fs::mkfifoat(&descriptor, c"pipe", Mode::from_raw_mode(0o600)).unwrap();
            assert!(capture(&descriptor, PROFILE_LIMITS)
                .unwrap_err()
                .to_string()
                .contains("special files"));
        });
    }

    #[test]
    fn stage_handoff_rejects_an_ambient_descriptor_or_trailing_data() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let original = File::open("/proc/self").unwrap();
        let (sender, receiver) = UnixStream::pair().unwrap();
        hand_workspace_stage_to_host(sender, &original).unwrap();
        assert!(receive_workspace_stage(receiver).is_err());

        let (mut sender, receiver) = UnixStream::pair().unwrap();
        crate::runner_handshake::send_single_descriptor(
            &sender,
            WORKSPACE_STAGE_MARKER,
            original.as_fd(),
        )
        .unwrap();
        sender.write_all(b"extra").unwrap();
        drop(sender);
        assert!(receive_workspace_stage(receiver)
            .unwrap_err()
            .to_string()
            .contains("trailing data"));
    }

    #[test]
    fn does_not_admit_an_ambient_directory_as_the_production_stage() {
        let descriptor = File::open("/proc/self").unwrap();
        assert!(capture_workspace_stage_manifest(&descriptor).is_err());
    }
}

/// Captured source workspace identity, original metadata stamps and content
/// digests. Unlike a stage manifest, this retains source object identities for
/// optimistic-concurrency validation. It is not a reusable permission grant.
#[doc(hidden)]
pub struct WorkspaceSourceSnapshot {
    contents: WorkspaceStageManifest,
    root_stamp: Stamp,
    stamps: BTreeMap<PathBuf, Stamp>,
}

impl WorkspaceSourceSnapshot {
    /// Source properties needed by the later host-owned effect boundary.
    pub fn entries(&self) -> &BTreeMap<PathBuf, WorkspaceStageEntry> {
        self.contents.entries()
    }

    /// Re-open/inspect the source only through its pinned root. Any content,
    /// mode, identity, membership, link-count or timestamp change invalidates
    /// this bounded snapshot; direct host writers are not locked by this check.
    pub fn verify_current(&self, source: &File) -> io::Result<()> {
        let actual = capture_workspace_source_snapshot(source)?;
        if self.contents != actual.contents
            || self.root_stamp != actual.root_stamp
            || self.stamps != actual.stamps
        {
            return Err(invalid("workspace source changed since staged copy"));
        }
        Ok(())
    }

    /// Verify an already pinned original object against the exact captured
    /// source stamp. The caller still has to check its live parent binding and
    /// enforce authorization at the host mutation boundary.
    pub fn verify_source_entry(&self, path: &Path, entry: &File) -> io::Result<()> {
        let expected = self
            .stamps
            .get(path)
            .ok_or_else(|| invalid("workspace source entry was not captured"))?;
        expected.check(stat(entry)?)
    }

    /// Check an original directory's stable object and mount identity while
    /// allowing timestamps to change after an authorized sibling promotion.
    pub fn verify_source_directory_identity(
        &self,
        path: &Path,
        directory: &File,
    ) -> io::Result<()> {
        let expected = if path.as_os_str().is_empty() {
            &self.root_stamp
        } else {
            self.stamps
                .get(path)
                .ok_or_else(|| invalid("workspace source directory was not captured"))?
        };
        let actual = stat(directory)?;
        if expected.kind() != FileType::Directory
            || actual.kind() != FileType::Directory
            || expected.0.st_dev != actual.0.st_dev
            || expected.0.st_ino != actual.0.st_ino
            || expected.1 != actual.1
        {
            return Err(invalid("workspace source directory identity changed"));
        }
        Ok(())
    }

    /// Verify that the trusted runner's initial copy has exactly the captured
    /// source contents and the copy backend's documented metadata normalization.
    pub fn verify_stage_baseline(&self, stage: &WorkspaceStageManifest) -> io::Result<()> {
        if self.contents.entries.len() != stage.entries.len() {
            return Err(invalid("workspace source and stage membership differ"));
        }
        for (path, original) in &self.contents.entries {
            let copied = stage
                .entries
                .get(path)
                .ok_or_else(|| invalid("workspace source entry is missing from stage"))?;
            let copied_mode = match original.kind {
                WorkspaceStageKind::Directory => 0o700,
                WorkspaceStageKind::Regular { .. } => 0o600 | (original.mode & 0o111),
                WorkspaceStageKind::Symlink { .. } => original.mode,
            };
            if original.kind != copied.kind
                || copied.mode != copied_mode
                || (copied.kind != WorkspaceStageKind::Directory && copied.links != 1)
            {
                return Err(invalid(
                    "workspace source and stage content or normalized metadata differ",
                ));
            }
        }
        Ok(())
    }
}

/// Capture the actual source descriptor before payload ACK. This shares the
/// bounded descriptor traversal and fingerprint checks of the existing copy
/// and stage scanner, but deliberately does not require a tmpfs source.
#[doc(hidden)]
pub fn capture_workspace_source_snapshot(source: &File) -> io::Result<WorkspaceSourceSnapshot> {
    let (contents, checked) = capture_with_stamps(source, PROFILE_LIMITS)?;
    let mut stamps = BTreeMap::new();
    fn collect(dir: &Directory, relative: &Path, stamps: &mut BTreeMap<PathBuf, Stamp>) {
        for (name, entry) in &dir.entries {
            let path = relative.join(std::ffi::OsStr::from_bytes(name.as_bytes()));
            stamps.insert(path.clone(), entry.stamp);
            if let Some(children) = &entry.children {
                collect(children, &path, stamps);
            }
        }
    }
    collect(&checked, Path::new(""), &mut stamps);
    Ok(WorkspaceSourceSnapshot {
        contents,
        root_stamp: checked.stamp,
        stamps,
    })
}

/// A detached stage's validated source baseline and bounded text candidates.
/// It is deliberately not serializable or model-visible.
#[doc(hidden)]
pub struct WorkspaceStageArtifact {
    pub source: WorkspaceSourceSnapshot,
    pub changes: Vec<WorkspaceStageChange>,
}

/// A bounded, purely descriptive export candidate. It confers no authority to
/// mutate a host workspace; original source identities and protected paths
/// must still be checked at the separate host effect boundary.
#[derive(Eq, PartialEq)]
pub enum WorkspaceStageChange {
    CreateDirectory {
        path: PathBuf,
    },
    CreateText {
        path: PathBuf,
        contents: String,
    },
    ReplaceText {
        path: PathBuf,
        before_sha256: [u8; 32],
        contents: String,
    },
}

const MAX_EXPORTED_TEXT_BYTES: usize = 1024 * 1024;
const MAX_EXPORTED_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_EXPORTED_CHANGES: usize = 256;

/// Build a candidate after confirmed quiescence using the same pinned stage
/// descriptor captured before launch. Unsupported changes abort the entire
/// export. No host mutation is performed, and no mode bits are exported.
/// Creation uses the host's existing safe creation/umask policy only after
/// separate authorization. Deletions, renames, nontext data, special files,
/// mode changes, changed symlinks, hardlinks and protected metadata are not
/// supported by this initial text candidate contract.
#[doc(hidden)]
pub fn export_workspace_stage_changes(
    stage: &File,
    before: &WorkspaceStageManifest,
) -> io::Result<Vec<WorkspaceStageChange>> {
    let after = capture_workspace_stage_manifest(stage)?;
    let changes = build_changes(stage, before, &after)?;
    if capture_workspace_stage_manifest(stage)? != after {
        return Err(invalid("workspace stage changed during export"));
    }
    Ok(changes)
}

fn build_changes(
    stage: &File,
    before: &WorkspaceStageManifest,
    after: &WorkspaceStageManifest,
) -> io::Result<Vec<WorkspaceStageChange>> {
    if before.root != after.root || after.root != StageRoot::capture(&stat(stage)?) {
        return Err(invalid("workspace stage root changed before export"));
    }
    // Validate removals and replacements before returning any candidate.
    for path in before.entries.keys() {
        if !after.entries.contains_key(path) {
            return Err(invalid(
                "workspace stage export does not support deletions or renames",
            ));
        }
    }
    let mut changes = Vec::new();
    let mut total_bytes = 0usize;
    for (path, entry) in &after.entries {
        let previous = before.entries.get(path);
        if previous == Some(entry)
            || previous.is_some_and(|prior| {
                // Directory link counts legitimately change when children
                // directories are added; this is not an explicit mode edit.
                prior.kind == WorkspaceStageKind::Directory
                    && entry.kind == WorkspaceStageKind::Directory
                    && prior.mode == entry.mode
            })
        {
            continue;
        }
        validate_export_path(path)?;
        if changes.len() >= MAX_EXPORTED_CHANGES {
            return Err(invalid("workspace stage exceeds exported change count"));
        }

        let change = match (&entry.kind, previous) {
            (WorkspaceStageKind::Directory, None) if matches!(entry.mode, 0o700 | 0o755) => {
                WorkspaceStageChange::CreateDirectory { path: path.clone() }
            }
            (WorkspaceStageKind::Regular { bytes, sha256 }, None)
                if entry.links == 1 && matches!(entry.mode, 0o600 | 0o644) =>
            {
                let contents = read_exported_text(stage, path, entry, *bytes, *sha256)?;
                charge_exported_bytes(&mut total_bytes, contents.len())?;
                WorkspaceStageChange::CreateText {
                    path: path.clone(),
                    contents,
                }
            }
            (
                WorkspaceStageKind::Regular { bytes, sha256 },
                Some(WorkspaceStageEntry {
                    kind:
                        WorkspaceStageKind::Regular {
                            sha256: before_sha256,
                            ..
                        },
                    links: 1,
                    mode,
                    bounded_text: true,
                }),
            ) if entry.links == 1 && entry.mode == *mode => {
                let contents = read_exported_text(stage, path, entry, *bytes, *sha256)?;
                charge_exported_bytes(&mut total_bytes, contents.len())?;
                WorkspaceStageChange::ReplaceText {
                    path: path.clone(),
                    before_sha256: *before_sha256,
                    contents,
                }
            }
            _ => return Err(invalid("workspace stage contains unsupported changes")),
        };
        changes.push(change);
    }
    // BTreeMap<PathBuf> places each directory before its children. The host
    // authorizer must nevertheless validate the plan and parent dependencies.
    Ok(changes)
}

fn charge_exported_bytes(total: &mut usize, bytes: usize) -> io::Result<()> {
    *total = total
        .checked_add(bytes)
        .filter(|sum| *sum <= MAX_EXPORTED_TOTAL_BYTES)
        .ok_or_else(|| invalid("workspace stage exceeds exported byte limit"))?;
    Ok(())
}

fn validate_export_path(path: &Path) -> io::Result<()> {
    const PROTECTED: [&str; 5] = [".git", ".agents", ".codex", ".rejentt", ".aws"];
    if path.as_os_str().is_empty()
        || path.components().any(|component| match component {
            std::path::Component::Normal(name) => name.to_str().is_none_or(|name| {
                PROTECTED
                    .iter()
                    .any(|protected| name.eq_ignore_ascii_case(protected))
            }),
            _ => true,
        })
    {
        return Err(invalid(
            "workspace stage contains protected or invalid change paths",
        ));
    }
    Ok(())
}

fn read_exported_text(
    stage: &File,
    path: &Path,
    expected: &WorkspaceStageEntry,
    bytes: u64,
    digest: [u8; 32],
) -> io::Result<String> {
    let bytes = usize::try_from(bytes)
        .ok()
        .filter(|size| *size <= MAX_EXPORTED_TEXT_BYTES)
        .ok_or_else(|| invalid("workspace stage text exceeds export limit"))?;
    let root = stat(stage)?;
    let mut parent = directory_at(stage, c".")?;
    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        let std::path::Component::Normal(name) = component else {
            return Err(invalid("invalid workspace stage export path"));
        };
        let name = CString::new(name.as_bytes())
            .map_err(|_| invalid("invalid workspace stage export path"))?;
        if components.peek().is_some() {
            parent = directory_at(&parent, &name)?;
            stat(&parent)?.check_same_mount(&root)?;
            continue;
        }
        let pinned = pin_path(&parent, &name)?;
        let actual = stat(&pinned)?;
        actual.check_same_mount(&root)?;
        if actual.kind() != FileType::RegularFile
            || actual.0.st_nlink != 1
            || actual.0.st_mode & 0o7777 != expected.mode
            || u64::try_from(actual.0.st_size).ok() != Some(bytes as u64)
        {
            return Err(invalid("workspace stage changed before export"));
        }
        let proc_fd = format!("/proc/self/fd/{}", pinned.as_raw_fd());
        let mut file = File::from(fs::open(
            proc_fd.as_str(),
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        actual.check(stat(&file)?)?;
        let mut contents = Vec::with_capacity(bytes);
        (&mut file)
            .take(bytes as u64 + 1)
            .read_to_end(&mut contents)?;
        actual.check(stat(&file)?)?;
        actual.check(stat(pin_path(&parent, &name)?)?)?;
        let actual_digest: [u8; 32] = Sha256::digest(&contents).into();
        if contents.len() != bytes || actual_digest != digest {
            return Err(invalid("workspace stage content changed before export"));
        }
        if contents.contains(&0) {
            return Err(invalid("workspace stage export rejects NUL bytes"));
        }
        return String::from_utf8(contents)
            .map_err(|_| invalid("workspace stage export only supports UTF-8 text"));
    }
    Err(invalid("empty workspace stage export path"))
}

#[cfg(test)]
mod export_tests {
    use super::*;
    use std::fs as host_fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn exports_only_bounded_safe_text_candidates_after_real_stage_changes() {
        tests::with_stage(|root| {
            host_fs::write(root.join("existing"), "before").unwrap();
            host_fs::set_permissions(
                root.join("existing"),
                host_fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let descriptor = File::open(root).unwrap();
            let before = capture(&descriptor, PROFILE_LIMITS).unwrap();
            host_fs::write(root.join("existing"), "after").unwrap();
            host_fs::create_dir(root.join("nested")).unwrap();
            host_fs::set_permissions(root.join("nested"), host_fs::Permissions::from_mode(0o700))
                .unwrap();
            host_fs::write(root.join("nested/new"), "new text").unwrap();
            host_fs::set_permissions(
                root.join("nested/new"),
                host_fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let after = capture(&descriptor, PROFILE_LIMITS).unwrap();
            let changes = build_changes(&descriptor, &before, &after).unwrap();
            assert!(
                changes
                    == vec![
                        WorkspaceStageChange::ReplaceText {
                            path: PathBuf::from("existing"),
                            before_sha256: Sha256::digest(b"before").into(),
                            contents: "after".into(),
                        },
                        WorkspaceStageChange::CreateDirectory {
                            path: PathBuf::from("nested"),
                        },
                        WorkspaceStageChange::CreateText {
                            path: PathBuf::from("nested/new"),
                            contents: "new text".into(),
                        },
                    ]
            );
        });
    }

    #[test]
    fn unsupported_changes_abort_the_entire_candidate_including_safe_edits() {
        for case in 0..10 {
            tests::with_stage(|root| {
                host_fs::write(root.join("existing"), "before").unwrap();
                let other: &[u8] = match case {
                    7 => &[0xff],
                    8 => b"embedded\0nul",
                    _ => b"original",
                };
                host_fs::write(root.join("other"), other).unwrap();
                host_fs::set_permissions(
                    root.join("existing"),
                    host_fs::Permissions::from_mode(0o600),
                )
                .unwrap();
                let descriptor = File::open(root).unwrap();
                let before = capture(&descriptor, PROFILE_LIMITS).unwrap();
                host_fs::write(root.join("existing"), "after").unwrap();
                match case {
                    0 => host_fs::remove_file(root.join("other")).unwrap(),
                    1 => symlink("/dev/zero", root.join("link")).unwrap(),
                    2 => host_fs::hard_link(root.join("existing"), root.join("linked")).unwrap(),
                    3 => host_fs::set_permissions(
                        root.join("other"),
                        host_fs::Permissions::from_mode(0o700),
                    )
                    .unwrap(),
                    4 => {
                        host_fs::create_dir(root.join(".Git")).unwrap();
                        host_fs::set_permissions(
                            root.join(".Git"),
                            host_fs::Permissions::from_mode(0o700),
                        )
                        .unwrap();
                    }
                    5 => host_fs::write(root.join("existing"), [0xff]).unwrap(),
                    6 => host_fs::write(
                        root.join("existing"),
                        vec![b'x'; MAX_EXPORTED_TEXT_BYTES + 1],
                    )
                    .unwrap(),
                    7 | 8 => host_fs::write(root.join("other"), "replacement text").unwrap(),
                    9 => host_fs::write(root.join("existing"), b"embedded\0nul").unwrap(),
                    _ => unreachable!(),
                }
                let after = capture(&descriptor, PROFILE_LIMITS).unwrap();
                assert!(
                    build_changes(&descriptor, &before, &after).is_err(),
                    "case {case}"
                );
            });
        }
    }

    #[test]
    fn exported_candidate_has_independent_change_and_total_text_limits() {
        tests::with_stage(|root| {
            let descriptor = File::open(root).unwrap();
            let before = capture(&descriptor, PROFILE_LIMITS).unwrap();
            for index in 0..=MAX_EXPORTED_CHANGES {
                let path = root.join(format!("file-{index:04}"));
                host_fs::write(&path, "x").unwrap();
                host_fs::set_permissions(path, host_fs::Permissions::from_mode(0o600)).unwrap();
            }
            let after = capture(&descriptor, PROFILE_LIMITS).unwrap();
            assert!(build_changes(&descriptor, &before, &after).is_err());
        });
        tests::with_stage(|root| {
            let descriptor = File::open(root).unwrap();
            let before = capture(&descriptor, PROFILE_LIMITS).unwrap();
            let text = vec![b'x'; MAX_EXPORTED_TEXT_BYTES];
            for index in 0..=MAX_EXPORTED_TOTAL_BYTES / MAX_EXPORTED_TEXT_BYTES {
                let path = root.join(format!("file-{index:04}"));
                host_fs::write(&path, &text).unwrap();
                host_fs::set_permissions(path, host_fs::Permissions::from_mode(0o600)).unwrap();
            }
            let after = capture(&descriptor, PROFILE_LIMITS).unwrap();
            assert!(build_changes(&descriptor, &before, &after).is_err());
        });
    }

    #[test]
    fn a_manifest_cannot_authorize_export_from_a_different_staging_root() {
        tests::with_stage(|first| {
            tests::with_stage(|second| {
                host_fs::write(first.join("file"), "before").unwrap();
                host_fs::set_permissions(first, host_fs::Permissions::from_mode(0o755)).unwrap();
                host_fs::write(second.join("file"), "after").unwrap();
                let first_fd = File::open(first).unwrap();
                let second_fd = File::open(second).unwrap();
                let before = capture(&first_fd, PROFILE_LIMITS).unwrap();
                let after = capture(&second_fd, PROFILE_LIMITS).unwrap();
                assert!(build_changes(&second_fd, &before, &after).is_err());
                host_fs::set_permissions(first, host_fs::Permissions::from_mode(0o700)).unwrap();
                let changed = capture(&first_fd, PROFILE_LIMITS).unwrap();
                assert_ne!(before.root.mode, changed.root.mode);
                assert!(build_changes(&first_fd, &before, &changed).is_err());
            });
        });
    }

    #[test]
    fn stale_manifest_cannot_export_substituted_or_changed_contents() {
        tests::with_stage(|root| {
            host_fs::write(root.join("file"), "before").unwrap();
            let descriptor = File::open(root).unwrap();
            let before = capture(&descriptor, PROFILE_LIMITS).unwrap();
            host_fs::write(root.join("file"), "after").unwrap();
            let after = capture(&descriptor, PROFILE_LIMITS).unwrap();
            host_fs::write(root.join("file"), "third").unwrap();
            assert!(build_changes(&descriptor, &before, &after).is_err());
            host_fs::remove_file(root.join("file")).unwrap();
            symlink("/dev/zero", root.join("file")).unwrap();
            assert!(build_changes(&descriptor, &before, &after).is_err());
        });
    }
}

#[cfg(test)]
mod source_tests {
    use super::*;
    use std::fs as host_fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn source_snapshot_matches_copy_normalization_and_detects_same_bytes_replacement() {
        tests::with_stage(|root| {
            let lower = root.join("source");
            let upper = root.join("stage");
            host_fs::create_dir(&lower).unwrap();
            host_fs::create_dir(&upper).unwrap();
            let original = lower.join("file");
            host_fs::write(&original, "content").unwrap();
            host_fs::set_permissions(&original, host_fs::Permissions::from_mode(0o755)).unwrap();
            host_fs::hard_link(&original, lower.join("alias")).unwrap();
            symlink("file", lower.join("link")).unwrap();
            host_fs::create_dir(lower.join("nested")).unwrap();
            let source = File::open(&lower).unwrap();
            let stage = File::open(&upper).unwrap();
            copy_workspace(&source, &stage, ".", PROFILE_LIMITS).unwrap();
            let baseline = capture_workspace_source_snapshot(&source).unwrap();
            let copied = capture(&stage, PROFILE_LIMITS).unwrap();
            baseline.verify_stage_baseline(&copied).unwrap();
            baseline.verify_current(&source).unwrap();
            baseline
                .verify_source_entry(Path::new("file"), &File::open(&original).unwrap())
                .unwrap();

            // The ordinary staged copy normalizes hardlinks to independent
            // files. Source snapshot retains the actual source link topology.
            assert_eq!(baseline.entries()[Path::new("file")].links, 2);
            assert_eq!(copied.entries()[Path::new("file")].links, 1);

            let replacement = lower.join("replacement");
            host_fs::write(&replacement, "content").unwrap();
            host_fs::set_permissions(&replacement, host_fs::Permissions::from_mode(0o755)).unwrap();
            host_fs::rename(replacement, &original).unwrap();
            assert!(baseline
                .verify_source_entry(Path::new("file"), &File::open(&original).unwrap())
                .is_err());
            assert!(baseline.verify_current(&source).is_err());
        });
    }

    #[test]
    fn changed_source_before_ack_cannot_bind_a_stale_stage() {
        tests::with_stage(|root| {
            let lower = root.join("source");
            let upper = root.join("stage");
            host_fs::create_dir(&lower).unwrap();
            host_fs::create_dir(&upper).unwrap();
            host_fs::write(lower.join("file"), "first").unwrap();
            let source = File::open(&lower).unwrap();
            let stage = File::open(&upper).unwrap();
            copy_workspace(&source, &stage, ".", PROFILE_LIMITS).unwrap();
            host_fs::write(lower.join("file"), "other").unwrap();
            let changed = capture_workspace_source_snapshot(&source).unwrap();
            let copied = capture(&stage, PROFILE_LIMITS).unwrap();
            assert!(changed.verify_stage_baseline(&copied).is_err());
        });
    }
}
