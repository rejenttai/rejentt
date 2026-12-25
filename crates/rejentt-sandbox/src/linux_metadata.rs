//! Writable-root metadata masks, adapted from Codex linux-sandbox's synthetic mount-target
//! registration and cleanup at 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
//! Rejentt uses its existing native process cleanup proof instead of a second supervisor.
//! Registry leases are deliberately not reclaimed when the owning process disappears without
//! confirming cleanup. A stale lease blocks new launches rather than authorizing deletion.
//! Like the existing descriptor scan, ownership checks require the captured host workspace to
//! remain stable against concurrent external mutation; they do not make pathname updates atomic.

use rustix::fs::{self, AtFlags, Mode, OFlags, RawDir};
use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const REGISTRY_LOCK_WAIT: Duration = Duration::from_millis(250);

// Pinned Codex default_read_only_subpaths_for_writable_root protects absent
// .codex at the writable root; other metadata names are protected when present.
const METADATA_NAME: &str = ".codex";
const MARKER_NAME: &str = "mask.codex";

/// Retains the exact writable-root placeholder lease until confirmed native cleanup.
#[doc(hidden)]
pub struct LinuxMetadataGuard {
    registration: Mutex<Option<Registration>>,
    armed: AtomicBool,
}

struct Registration {
    registry: File,
    root: File,
    entry: File,
    entry_name: String,
    lease: File,
    lease_name: String,
    mask: Option<File>,
}

impl LinuxMetadataGuard {
    /// Create only absent writable-root .codex, register an ownership lease for each
    /// launch and let the existing descriptor scan pin the directory read-only.
    /// Already-existing metadata is never treated as synthetic without a matching private record.
    pub fn prepare(root: &File, cancelled: &AtomicBool) -> io::Result<Self> {
        let temp = Path::new("/tmp").canonicalize()?;
        let uid = unsafe { libc::geteuid() };
        let registry_path = temp.join(format!("rejentt-bwrap-metadata-{uid}"));
        Self::prepare_at(root, &registry_path, cancelled)
    }

    fn prepare_at(root: &File, registry_path: &Path, cancelled: &AtomicBool) -> io::Result<Self> {
        let uid = unsafe { libc::geteuid() };
        let root_metadata = root.metadata()?;
        let root_path = std::fs::read_link(format!("/proc/self/fd/{}", root.as_raw_fd()))?;
        if root_path.starts_with(registry_path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "workspace overlaps native metadata lease registry",
            ));
        }
        // Do not let the workspace map expose registry state, including through an alias.
        for ancestor in registry_path.ancestors() {
            match std::fs::metadata(ancestor) {
                Ok(metadata)
                    if metadata.dev() == root_metadata.dev()
                        && metadata.ino() == root_metadata.ino() =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "workspace overlaps native metadata lease registry",
                    ));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        match std::fs::DirBuilder::new().mode(0o700).create(registry_path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let registry = File::from(fs::open(
            registry_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        verify_private_directory(&registry, uid)?;
        let lock = dir_at(&registry, ".")?;
        lock_registry(&lock, Some(cancelled))?;
        let scan = dir_at(&registry, ".")?;
        let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
        let mut entries = RawDir::new(&scan, &mut buffer);
        while let Some(item) = entries.next() {
            let item = item?;
            let name = item.file_name();
            let stat = fs::statat(&registry, name, AtFlags::SYMLINK_NOFOLLOW)?;
            if identity(&stat) == (root_metadata.dev(), root_metadata.ino()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "workspace aliases native metadata lease registry",
                ));
            }
        }
        let entry_name = format!("{:x}-{:x}", root_metadata.dev(), root_metadata.ino());
        let entry = private_dir_at(&registry, &entry_name, uid)?;
        // Do not proceed if a prior launch disappeared without a positive cleanup proof.
        let has_peer = active_peers(&entry, None, uid)
            .map_err(|error| recovery_required(format!("native metadata registry: {error}")))?;
        if !has_peer && fs::statat(&entry, MARKER_NAME, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
            return Err(recovery_required(
                "native metadata records have no confirmed live owner",
            ));
        }
        let captured_root = dir_at(root, ".")?;
        let lease_name = format!("lease-{}", uuid::Uuid::new_v4());
        let lease = private_create(&entry, &lease_name)?;
        // A create-new lease is private and cannot have a legitimate peer yet.
        if let Err(error) = lock_registry(&lease, None) {
            // No workspace effects exist at this step. Remove only our exact lease.
            let current = fs::statat(&entry, &lease_name, AtFlags::SYMLINK_NOFOLLOW);
            if current.is_ok_and(|stat| {
                fs::fstat(&lease).is_ok_and(|owned| identity(&stat) == identity(&owned))
            }) && fs::unlinkat(&entry, &lease_name, AtFlags::empty()).is_ok()
            {
                return Err(error);
            }
            return Err(recovery_required(format!(
                "native metadata lease could not be locked: {error}"
            )));
        }
        let registration = Registration {
            registry,
            root: captured_root,
            entry,
            entry_name,
            lease,
            lease_name,
            mask: None,
        };
        let guard = Self {
            registration: Mutex::new(Some(registration)),
            armed: AtomicBool::new(false),
        };
        let prepared = (|| {
            let mut state = guard.registration.lock().map_err(|_| poisoned())?;
            let state = state.as_mut().ok_or_else(poisoned)?;
            if cancelled.load(Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "native metadata mask preparation was cancelled",
                ));
            }
            state.prepare_name(uid)
        })();
        // All planning/registration and cleanup use the same private directory lock.
        drop(lock);
        if let Err(error) = prepared {
            guard.confirm_cleanup().map_err(|cleanup| {
                recovery_required(format!(
                    "metadata preparation failed ({error}); cleanup unconfirmed ({cleanup})"
                ))
            })?;
            return Err(error);
        }
        Ok(guard)
    }

    /// Canonical writable-root .codex must be present in the actual read-only descriptor
    /// plan. Refuse filesystems/aliases we could not pin by that name.
    pub fn validate_pins(&self, paths: &[crate::LinuxExecReadOnlyPath]) -> io::Result<()> {
        let state = self.registration.lock().map_err(|_| poisoned())?;
        let state = state.as_ref().ok_or_else(poisoned)?;
        let stat = fs::statat(&state.root, METADATA_NAME, AtFlags::SYMLINK_NOFOLLOW)?;
        let path = paths
            .iter()
            .find(|path| path.relative_path == Path::new(METADATA_NAME))
            .ok_or_else(|| io::Error::other("canonical native metadata mask was not pinned"))?;
        let pinned = identity(&fs::fstat(&path.source_fd)?);
        if state
            .mask
            .as_ref()
            .is_some_and(|mask| match fs::fstat(mask) {
                Ok(owned) => identity(&owned) != pinned,
                Err(_) => true,
            })
            || identity(&stat) != pinned
        {
            return Err(io::Error::other("native metadata pin identity changed"));
        }
        Ok(())
    }

    /// Whether failed preparation left ownership/cleanup evidence needing recovery.
    pub fn requires_recovery(error: &io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(|source| source.is::<MetadataRecoveryRequired>())
    }

    /// An authorized launch is about to enter the actual spawn gate. After this point, Drop
    /// must not delete a mask without positive cleanup proof.
    pub fn arm(&self) {
        self.armed.store(true, Ordering::Release);
    }

    /// Idempotent. Call only before spawn or after the existing process cleanup proof.
    /// An active peer retains the masks; the last confirmed owner removes only empty,
    /// identity-matched synthetic directories.
    pub fn confirm_cleanup(&self) -> io::Result<()> {
        let mut state = self.registration.lock().map_err(|_| poisoned())?;
        if let Err(error) = state.as_ref().map_or(Ok(()), Registration::release) {
            // Keep evidence when cleanup is not proved; do not silently retry in Drop.
            self.armed.store(true, Ordering::Release);
            return Err(error);
        }
        state.take();
        Ok(())
    }
}

impl Drop for LinuxMetadataGuard {
    fn drop(&mut self) {
        if !self.armed.load(Ordering::Acquire) {
            let _ = self.confirm_cleanup();
        }
        // An armed guard with no cleanup proof leaves its private lease/ownership
        // records in place. No later launch may silently reclaim that state.
    }
}

impl Registration {
    fn prepare_name(&mut self, uid: u32) -> io::Result<()> {
        let marker = marker_identity(&self.entry, MARKER_NAME, uid)?;
        match fs::statat(&self.root, METADATA_NAME, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => {
                if let Some(expected) = marker {
                    if identity(&stat) != expected
                        || fs::FileType::from_raw_mode(stat.st_mode) != fs::FileType::Directory
                    {
                        return Err(io::Error::other("owned native metadata mask changed"));
                    }
                    let leaf = dir_at(&self.root, METADATA_NAME)?;
                    if identity(&fs::fstat(&leaf)?) != expected {
                        return Err(io::Error::other("owned native metadata mask changed"));
                    }
                    self.mask = Some(leaf);
                }
                // The existing scan rejects symlinks and non-file/non-directory objects.
                Ok(())
            }
            Err(rustix::io::Errno::NOENT) if marker.is_none() => {
                // Reserve the recovery record before creating a host object. If any
                // following syscall fails, an incomplete record prevents unsafe cleanup.
                let mut marker = private_create(&self.entry, MARKER_NAME)?;
                fs::mkdirat(&self.root, METADATA_NAME, Mode::RWXU)?;
                let leaf = dir_at(&self.root, METADATA_NAME)?;
                let stat = fs::fstat(&leaf)?;
                self.mask = Some(leaf);
                write!(marker, "{}:{}", stat.st_dev, stat.st_ino)?;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    fn release(&self) -> io::Result<()> {
        let lock = dir_at(&self.registry, ".")?;
        lock_registry(&lock, None)?;
        let uid = unsafe { libc::geteuid() };
        // Authenticate the exact registry object and our own lease BEFORE any deletion.
        let entry = dir_at(&self.registry, &self.entry_name)?;
        verify_private_directory(&entry, uid)?;
        if identity(&fs::fstat(&entry)?) != identity(&fs::fstat(&self.entry)?) {
            return Err(io::Error::other(
                "native metadata entry changed; cleanup refused",
            ));
        }
        let own_lease = verified_private_file(&self.entry, &self.lease_name, uid)?;
        if identity(&fs::fstat(&own_lease)?) != identity(&fs::fstat(&self.lease)?) {
            return Err(io::Error::other(
                "native metadata lease changed; cleanup refused",
            ));
        }
        let peer = active_peers(&self.entry, Some(&self.lease_name), uid)?;
        let last_owner_mask = if peer {
            None
        } else {
            marker_identity(&self.entry, MARKER_NAME, uid)?
        };
        if let Some(expected) = last_owner_mask {
            let leaf = self
                .mask
                .as_ref()
                .ok_or_else(|| io::Error::other("missing pinned metadata mask; cleanup refused"))?;
            if identity(&fs::fstat(leaf)?) != expected {
                return Err(io::Error::other(
                    "pinned metadata mask changed; cleanup refused",
                ));
            }
            let stat = fs::statat(&self.root, METADATA_NAME, AtFlags::SYMLINK_NOFOLLOW)?;
            if identity(&stat) != expected
                || fs::FileType::from_raw_mode(stat.st_mode) != fs::FileType::Directory
            {
                return Err(io::Error::other(
                    "owned native metadata mask changed; cleanup refused",
                ));
            }
            // REMOVEDIR refuses a nonempty directory and never follows a symlink.
            fs::unlinkat(&self.root, METADATA_NAME, AtFlags::REMOVEDIR)?;
            fs::unlinkat(&self.entry, MARKER_NAME, AtFlags::empty())?;
        }
        fs::unlinkat(&self.entry, &self.lease_name, AtFlags::empty())?;
        if !peer {
            // All access to this directory is serialized by the registry lock.
            // Empty private bookkeeping is not an active mount or a workspace artifact.
            let _ = fs::unlinkat(&self.registry, &self.entry_name, AtFlags::REMOVEDIR);
        }
        Ok(())
    }
}

#[derive(Debug)]
struct MetadataRecoveryRequired(String);

impl std::fmt::Display for MetadataRecoveryRequired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}
impl std::error::Error for MetadataRecoveryRequired {}

fn recovery_required(reason: impl Into<String>) -> io::Error {
    io::Error::other(MetadataRecoveryRequired(reason.into()))
}

fn lock_registry(lock: &File, cancelled: Option<&AtomicBool>) -> io::Result<()> {
    let deadline = Instant::now() + REGISTRY_LOCK_WAIT;
    loop {
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "native metadata registry lock cancelled",
            ));
        }
        match lock.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "native metadata registry lock unavailable",
                ));
            }
            Err(std::fs::TryLockError::Error(error)) => return Err(error),
        }
    }
}

fn poisoned() -> io::Error {
    io::Error::other("native metadata registration lock poisoned")
}

fn identity(stat: &fs::Stat) -> (u64, u64) {
    (stat.st_dev, stat.st_ino)
}

fn dir_at(parent: &File, name: &str) -> io::Result<File> {
    Ok(File::from(fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?))
}

fn private_dir_at(parent: &File, name: &str, uid: u32) -> io::Result<File> {
    match fs::mkdirat(parent, name, Mode::RWXU) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    let directory = dir_at(parent, name)?;
    verify_private_directory(&directory, uid)?;
    Ok(directory)
}

fn verify_private_directory(directory: &File, uid: u32) -> io::Result<()> {
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted native metadata registry directory",
        ));
    }
    Ok(())
}

fn private_create(parent: &File, name: &str) -> io::Result<File> {
    Ok(File::from(fs::openat(
        parent,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?))
}

fn verified_private_file(parent: &File, name: &str, uid: u32) -> io::Result<File> {
    let file = File::from(fs::openat(
        parent,
        name,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted native metadata registry record",
        ));
    }
    Ok(file)
}

fn marker_identity(parent: &File, name: &str, uid: u32) -> io::Result<Option<(u64, u64)>> {
    let file = match verified_private_file(parent, name, uid) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut text = String::new();
    file.take(65).read_to_string(&mut text)?;
    let (dev, ino) = text
        .split_once(':')
        .ok_or_else(|| io::Error::other("invalid native metadata ownership record"))?;
    let dev = dev.parse().map_err(io::Error::other)?;
    let ino = ino.parse().map_err(io::Error::other)?;
    Ok(Some((dev, ino)))
}

fn active_peers(entry: &File, own: Option<&str>, uid: u32) -> io::Result<bool> {
    let scan = dir_at(entry, ".")?;
    let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
    let mut entries = RawDir::new(&scan, &mut buffer);
    let mut active = false;
    while let Some(item) = entries.next() {
        let item = item?;
        let name: &CStr = item.file_name();
        let name = name.to_str().map_err(io::Error::other)?;
        if name == "." || name == ".." || own == Some(name) || name == MARKER_NAME {
            continue;
        }
        if !name
            .strip_prefix("lease-")
            .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())
        {
            return Err(io::Error::other("unknown native metadata registry entry"));
        }
        let file = verified_private_file(entry, name, uid)?;
        match file.try_lock() {
            Ok(()) => {
                return Err(recovery_required(
                    "unconfirmed previous native metadata lease; recovery required",
                ));
            }
            Err(std::fs::TryLockError::WouldBlock) => active = true,
            Err(std::fs::TryLockError::Error(error)) => return Err(error),
        }
    }
    Ok(active)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Fixture {
        base: PathBuf,
        workspace: PathBuf,
        registry: PathBuf,
        root: File,
    }

    impl Fixture {
        fn new() -> Self {
            let base = std::env::temp_dir()
                .join(format!("rejentt-metadata-test-{}", uuid::Uuid::new_v4()));
            let workspace = base.join("workspace");
            let registry = base.join("registry");
            std::fs::create_dir_all(&workspace).unwrap();
            let root = File::open(&workspace).unwrap();
            Self {
                base,
                workspace,
                registry,
                root,
            }
        }

        fn prepare(&self) -> io::Result<LinuxMetadataGuard> {
            LinuxMetadataGuard::prepare_at(&self.root, &self.registry, &AtomicBool::new(false))
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // Own test-only isolated records, including deliberate stale/altered fixtures.
            std::fs::remove_dir_all(&self.base).unwrap();
        }
    }

    #[test]
    fn existing_metadata_is_preserved_and_masks_live_until_last_confirmed_peer() {
        let fixture = Fixture::new();
        std::fs::create_dir(fixture.workspace.join(".git")).unwrap();
        std::fs::write(fixture.workspace.join(".git/config"), "owner").unwrap();
        let first = fixture.prepare().unwrap();
        for name in [".agents", ".rejentt", ".aws"] {
            assert!(!fixture.workspace.join(name).exists());
        }
        let second = fixture.prepare().unwrap();
        first.arm();
        second.arm();
        let (protected, metadata) =
            crate::capture_workspace_protections(&fixture.root, &AtomicBool::new(false)).unwrap();
        assert!(metadata);
        assert_eq!(protected.len(), 2); // existing .git + missing .codex
        first.validate_pins(&protected).unwrap();
        assert!(first.validate_pins(&[]).is_err());
        assert!(protected
            .iter()
            .any(|item| item.relative_path == Path::new(METADATA_NAME)));
        first.confirm_cleanup().unwrap();
        assert!(fixture.workspace.join(".codex").is_dir());
        second.confirm_cleanup().unwrap();
        second.confirm_cleanup().unwrap(); // terminal polls may repeat cleanup
        assert!(!fixture.workspace.join(METADATA_NAME).exists());
        assert_eq!(
            std::fs::read_to_string(fixture.workspace.join(".git/config")).unwrap(),
            "owner"
        );
        assert!(std::fs::read_dir(&fixture.registry)
            .unwrap()
            .next()
            .is_none());
    }

    #[test]
    fn unconfirmed_cleanup_retains_masks_and_blocks_reacquisition() {
        let fixture = Fixture::new();
        let guard = fixture.prepare().unwrap();
        guard.arm();
        drop(guard);
        let error = match fixture.prepare() {
            Err(error) => error,
            Ok(_) => panic!("stale lease admitted"),
        };
        assert!(LinuxMetadataGuard::requires_recovery(&error), "{error}");
        assert!(fixture.workspace.join(METADATA_NAME).is_dir());
    }

    #[test]
    fn cleanup_refuses_changed_or_nonempty_synthetic_directories() {
        for replacement in [false, true] {
            let fixture = Fixture::new();
            let guard = fixture.prepare().unwrap();
            guard.arm();
            let target = fixture.workspace.join(".codex");
            if replacement {
                std::fs::rename(&target, fixture.workspace.join("old-mask")).unwrap();
                std::fs::create_dir(&target).unwrap();
            }
            std::fs::write(target.join("owner-file"), "preserve").unwrap();
            assert!(guard.confirm_cleanup().is_err());
            assert_eq!(
                std::fs::read_to_string(target.join("owner-file")).unwrap(),
                "preserve"
            );
            drop(guard);
            assert!(target.is_dir());
        }
    }

    #[test]
    fn cancelled_preparation_and_unarmed_drop_leave_no_workspace_artifacts() {
        let fixture = Fixture::new();
        let cancelled = AtomicBool::new(true);
        let error =
            match LinuxMetadataGuard::prepare_at(&fixture.root, &fixture.registry, &cancelled) {
                Err(error) => error,
                Ok(_) => panic!("cancelled preparation admitted"),
            };
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(std::fs::read_dir(&fixture.workspace)
            .unwrap()
            .next()
            .is_none());
        drop(fixture.prepare().unwrap());
        assert!(std::fs::read_dir(&fixture.workspace)
            .unwrap()
            .next()
            .is_none());
        assert!(std::fs::read_dir(&fixture.registry)
            .unwrap()
            .next()
            .is_none());
    }

    #[test]
    fn registry_must_not_overlap_writable_root() {
        let fixture = Fixture::new();
        let error = match LinuxMetadataGuard::prepare_at(
            &fixture.root,
            &fixture.workspace.join("registry"),
            &AtomicBool::new(false),
        ) {
            Err(error) => error,
            Ok(_) => panic!("workspace-visible registry admitted"),
        };
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(std::fs::read_dir(&fixture.workspace)
            .unwrap()
            .next()
            .is_none());
    }

    #[test]
    fn changed_own_lease_refuses_all_cleanup() {
        let fixture = Fixture::new();
        let guard = fixture.prepare().unwrap();
        guard.arm();
        {
            let state = guard.registration.lock().unwrap();
            let state = state.as_ref().unwrap();
            fs::unlinkat(&state.entry, &state.lease_name, AtFlags::empty()).unwrap();
            let _replacement = private_create(&state.entry, &state.lease_name).unwrap();
        }
        assert!(guard.confirm_cleanup().is_err());
        assert!(fixture.workspace.join(METADATA_NAME).is_dir());
    }

    #[test]
    fn registry_contention_is_bounded_and_cancellation_is_observed() {
        let fixture = Fixture::new();
        let first = fixture.prepare().unwrap();
        let held = File::open(&fixture.registry).unwrap();
        held.lock().unwrap();
        let start = Instant::now();
        let error = match fixture.prepare() {
            Err(error) => error,
            Ok(_) => panic!("locked registry admitted"),
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(5));
        let cancelled = AtomicBool::new(true);
        let error =
            lock_registry(&File::open(&fixture.registry).unwrap(), Some(&cancelled)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        drop(held);
        first.confirm_cleanup().unwrap();
    }

    #[test]
    fn genuine_owner_metadata_is_not_a_synthetic_mask() {
        let fixture = Fixture::new();
        let owner_path = fixture.workspace.join(METADATA_NAME);
        std::fs::create_dir(&owner_path).unwrap();
        std::fs::write(owner_path.join("owner-file"), "preserve").unwrap();
        let original = std::fs::metadata(&owner_path).unwrap();
        let guard = fixture.prepare().unwrap();
        let (protected, _) =
            crate::capture_workspace_protections(&fixture.root, &AtomicBool::new(false)).unwrap();
        guard.validate_pins(&protected).unwrap();
        guard.arm();
        guard.confirm_cleanup().unwrap();
        let after = std::fs::metadata(&owner_path).unwrap();
        assert_eq!((original.dev(), original.ino()), (after.dev(), after.ino()));
        assert_eq!(
            std::fs::read_to_string(owner_path.join("owner-file")).unwrap(),
            "preserve"
        );
    }

    #[test]
    fn owner_metadata_symlink_keeps_existing_scan_failure_and_is_not_removed() {
        let fixture = Fixture::new();
        let owner_path = fixture.workspace.join(METADATA_NAME);
        std::os::unix::fs::symlink(&fixture.base, &owner_path).unwrap();
        let guard = fixture.prepare().unwrap();
        assert!(
            crate::capture_workspace_protections(&fixture.root, &AtomicBool::new(false)).is_err()
        );
        guard.confirm_cleanup().unwrap();
        assert_eq!(std::fs::read_link(owner_path).unwrap(), fixture.base);
    }
}
