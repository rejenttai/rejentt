//! POSIX workspace backend for Linux and macOS.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use super::super::syscalls::{OpenRequest, RenameFileError};
use super::super::types::{CreateMode, DirHandle, FileIdentity, FileKind, FileStatus};

fn c_string(value: &OsStr) -> io::Result<CString> {
    CString::new(value.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
}

pub(crate) fn encode_workspace_path(path: &OsStr) -> Vec<u8> {
    path.as_bytes().to_vec()
}

fn owned_file_or_error(descriptor: RawFd) -> io::Result<File> {
    if descriptor < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: a nonnegative descriptor returned by open/openat is newly owned here.
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }
}

pub(crate) fn open_current_directory() -> io::Result<DirHandle> {
    let path = c".";
    // SAFETY: `path` is NUL-terminated and remains valid for this call.
    let descriptor = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    owned_file_or_error(descriptor).map(DirHandle::from_file)
}

pub(crate) fn open_directory_path(path: &Path) -> io::Result<DirHandle> {
    let path = c_string(path.as_os_str())?;
    // SAFETY: `path` is NUL-terminated and remains valid for this call.
    let descriptor = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    owned_file_or_error(descriptor).map(DirHandle::from_file)
}

pub(crate) fn duplicate_directory(directory: &DirHandle) -> io::Result<DirHandle> {
    let name = c".";
    // SAFETY: `directory` is an open directory and `name` is a live NUL-terminated dot path.
    let descriptor = unsafe {
        libc::openat(
            directory.file().as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
    };
    owned_file_or_error(descriptor).map(DirHandle::from_file)
}

pub(crate) fn open_at(parent: &DirHandle, name: &OsStr, request: OpenRequest) -> io::Result<File> {
    let name = c_string(name)?;
    let (flags, mode) = match request {
        OpenRequest::ReadFile => (
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0,
        ),
        OpenRequest::ReadDirectory => (
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        ),
        OpenRequest::CreateFile(mode) => (
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode.bits()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid file mode"))?,
        ),
    };
    // SAFETY: `parent` is an open directory and `name` is a NUL-terminated component.
    let descriptor = unsafe { libc::openat(parent.file().as_raw_fd(), name.as_ptr(), flags, mode) };
    owned_file_or_error(descriptor)
}

/// Create an unnamed regular file in `parent` for an atomic no-clobber addition.
///
/// If the filesystem does not support `O_TMPFILE`, callers must report the
/// operation unavailable instead of creating a visible staging file.
#[cfg(target_os = "linux")]
pub(crate) fn create_unnamed_file_at(parent: &DirHandle, mode: u32) -> io::Result<File> {
    let mode = libc::mode_t::try_from(mode)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid file mode"))?;
    // SAFETY: `parent` is an open directory; the dot path is NUL terminated;
    // O_TMPFILE creates an unnamed inode in that directory and mode is valid.
    let descriptor = unsafe {
        libc::openat(
            parent.file().as_raw_fd(),
            c".".as_ptr(),
            libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
            mode,
        )
    };
    owned_file_or_error(descriptor)
}

/// Publish an unnamed file with linkat's atomic no-clobber semantics.
///
/// The procfs descriptor link is followed only to the still-open O_TMPFILE
/// inode. There is deliberately no named-temp or clobbering-rename fallback.
#[cfg(target_os = "linux")]
pub(crate) fn link_unnamed_file_at(
    file: &File,
    parent: &DirHandle,
    name: &OsStr,
) -> io::Result<()> {
    let source_path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let source = c_string(OsStr::new(&source_path))?;
    let name = c_string(name)?;
    // SAFETY: both descriptors remain open and both C strings live across the
    // call. Following the procfs descriptor symlink links the unnamed inode.
    if unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            source.as_ptr(),
            parent.file().as_raw_fd(),
            name.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    } != 0
    {
        let error = io::Error::last_os_error();
        // ENOENT can describe either the source descriptor path or a removed
        // destination parent. Probe the procfs source before typing it as an
        // unavailable publication backend.
        if linkat_error_indicates_unavailable_procfs(&error, &source) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "procfs descriptor path is unavailable",
            ));
        }
        return Err(error);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn linkat_error_indicates_unavailable_procfs(error: &io::Error, source: &CStr) -> bool {
    error.raw_os_error() == Some(libc::ENOENT) && procfs_descriptor_path_unavailable(source)
}

#[cfg(target_os = "linux")]
fn procfs_descriptor_path_unavailable(source: &CStr) -> bool {
    // SAFETY: `libc::stat` is a plain C output struct that is fully written by fstatat.
    let mut status = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: `source` is a live NUL-terminated path and `status` is writable.
    if unsafe { libc::fstatat(libc::AT_FDCWD, source.as_ptr(), &mut status, 0) } == 0 {
        false
    } else {
        io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT)
    }
}

#[allow(clippy::unnecessary_cast)] // Native stat field widths differ on macOS.
fn file_status(status: &libc::stat) -> FileStatus {
    let file_type = status.st_mode & libc::S_IFMT;
    let kind = if file_type == libc::S_IFDIR {
        FileKind::Directory
    } else if file_type == libc::S_IFREG {
        FileKind::Regular
    } else if file_type == libc::S_IFLNK {
        FileKind::Symlink
    } else {
        FileKind::Other
    };

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let (modified_seconds, modified_nanos, changed_seconds, changed_nanos) = (
        status.st_mtime,
        status.st_mtime_nsec,
        status.st_ctime,
        status.st_ctime_nsec,
    );

    FileStatus {
        identity: FileIdentity {
            volume: status.st_dev as u64,
            file: status.st_ino as u64,
        },
        kind,
        mode: CreateMode::from_bits((status.st_mode & 0o777) as u32),
        size: status.st_size as u64,
        modified_seconds: modified_seconds as i64,
        modified_nanos: modified_nanos as i64,
        changed_seconds: changed_seconds as i64,
        changed_nanos: changed_nanos as i64,
    }
}

fn stat_descriptor(descriptor: RawFd) -> io::Result<FileStatus> {
    // SAFETY: the output points to initialized writable storage and `descriptor` is live.
    let mut status = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: `descriptor` is open and `status` is writable for the call.
    if unsafe { libc::fstat(descriptor, &mut status) } == 0 {
        Ok(file_status(&status))
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) fn stat_at(parent: &DirHandle, name: &OsStr) -> io::Result<FileStatus> {
    let name = c_string(name)?;
    // SAFETY: the output is writable, the directory remains open, and `name` is NUL-terminated.
    let mut status = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: `parent` is open, `name` is valid, and `AT_SYMLINK_NOFOLLOW` classifies the entry itself.
    let result = unsafe {
        libc::fstatat(
            parent.file().as_raw_fd(),
            name.as_ptr(),
            &mut status,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 {
        Ok(file_status(&status))
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) fn fstat_file(file: &File) -> io::Result<FileStatus> {
    stat_descriptor(file.as_raw_fd())
}

pub(crate) fn try_lock_file_exclusive(file: &File) -> io::Result<()> {
    loop {
        // SAFETY: `file` is live for the duration of the call and flock only uses its descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub(crate) fn read_link_at(parent: &DirHandle, name: &OsStr) -> io::Result<PathBuf> {
    let name = c_string(name)?;
    let mut capacity = 256;
    loop {
        let mut target = vec![0_u8; capacity];
        // SAFETY: `target` is writable for `capacity` bytes and both path arguments stay live.
        let length = unsafe {
            libc::readlinkat(
                parent.file().as_raw_fd(),
                name.as_ptr(),
                target.as_mut_ptr().cast(),
                target.len(),
            )
        };
        if length < 0 {
            return Err(io::Error::last_os_error());
        }
        let length = length as usize;
        if length < target.len() {
            target.truncate(length);
            return Ok(PathBuf::from(OsString::from_vec(target)));
        }
        capacity = capacity
            .checked_mul(2)
            .filter(|length| *length <= 1024 * 1024)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "symlink target is too long")
            })?;
    }
}

pub(crate) fn rename_file_at(
    parent: &DirHandle,
    temporary_name: &OsStr,
    name: &OsStr,
) -> Result<(), RenameFileError> {
    rename_file_at_with_sync(parent, temporary_name, name, sync_directory)
}

fn rename_file_at_with_sync<F>(
    parent: &DirHandle,
    temporary_name: &OsStr,
    name: &OsStr,
    sync: F,
) -> Result<(), RenameFileError>
where
    F: FnOnce(&DirHandle) -> io::Result<()>,
{
    let temporary_name = c_string(temporary_name).map_err(|_| RenameFileError::NotCommitted)?;
    let name = c_string(name).map_err(|_| RenameFileError::NotCommitted)?;
    // SAFETY: both names are NUL-terminated components and `parent` is an open directory.
    if unsafe {
        libc::renameat(
            parent.file().as_raw_fd(),
            temporary_name.as_ptr(),
            parent.file().as_raw_fd(),
            name.as_ptr(),
        )
    } != 0
    {
        return Err(RenameFileError::NotCommitted);
    }
    sync(parent).map_err(|_| RenameFileError::CommittedButUnverified)
}

/// Atomically exchange two descriptor-relative regular-file names. The
/// original stays in the private recovery directory; no ordinary rename
/// fallback can discard unexpectedly changed source bytes.
#[cfg(all(test, target_os = "linux", feature = "bounded-workspace-host-fixture"))]
pub(crate) fn exchange_file_at(
    left: &DirHandle,
    left_name: &OsStr,
    right: &DirHandle,
    right_name: &OsStr,
) -> Result<(), RenameFileError> {
    rename_promotion_at(left, left_name, right, right_name, libc::RENAME_EXCHANGE)
}

/// Move one staged file or directory without replacing any existing entry.
/// No fallback to a racy existence check followed by ordinary rename.
#[cfg(all(test, target_os = "linux", feature = "bounded-workspace-host-fixture"))]
pub(crate) fn move_promotion_noreplace(
    source: &DirHandle,
    source_name: &OsStr,
    destination: &DirHandle,
    destination_name: &OsStr,
) -> Result<(), RenameFileError> {
    rename_promotion_at(
        source,
        source_name,
        destination,
        destination_name,
        libc::RENAME_NOREPLACE,
    )
}

#[cfg(all(test, target_os = "linux", feature = "bounded-workspace-host-fixture"))]
fn rename_promotion_at(
    left: &DirHandle,
    left_name: &OsStr,
    right: &DirHandle,
    right_name: &OsStr,
    flags: libc::c_uint,
) -> Result<(), RenameFileError> {
    let left_name = c_string(left_name).map_err(|_| RenameFileError::NotCommitted)?;
    let right_name = c_string(right_name).map_err(|_| RenameFileError::NotCommitted)?;
    // SAFETY: both open directories and NUL-terminated names remain valid.
    // Callers select EXCHANGE or NOREPLACE only, never a clobbering rename.
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            left.file().as_raw_fd(),
            left_name.as_ptr(),
            right.file().as_raw_fd(),
            right_name.as_ptr(),
            flags,
        )
    } != 0
    {
        return Err(RenameFileError::NotCommitted);
    }
    sync_directory(left)
        .and_then(|()| sync_directory(right))
        .map_err(|_| RenameFileError::CommittedButUnverified)
}

/// Verify the exact Linux mount identity, not only device and inode
/// (a bind alias can share both without being the captured workspace path).
#[cfg(all(test, target_os = "linux", feature = "bounded-workspace-host-fixture"))]
pub(crate) fn promotion_mount_identity(file: &File) -> io::Result<u64> {
    // SAFETY: zero is a valid initial statx output; the buffer and fixed
    // empty path remain live while the kernel inspects the owned descriptor.
    let mut status = unsafe { std::mem::zeroed::<libc::statx>() };
    // SAFETY: file is open, the path is NUL terminated, and status is writable.
    if unsafe {
        libc::syscall(
            libc::SYS_statx,
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            &mut status,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if status.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(io::Error::other("workspace mount identity unavailable"));
    }
    Ok(status.stx_mnt_id)
}

/// The conservative initial promotion path cannot reproduce arbitrary
/// xattrs or ACLs. Do not normalize away existing metadata silently.
#[cfg(all(test, target_os = "linux", feature = "bounded-workspace-host-fixture"))]
pub(crate) fn file_has_extended_metadata(file: &File) -> io::Result<bool> {
    // SAFETY: flistxattr with a null zero-length buffer returns a size
    // without writing any memory; the file descriptor remains live.
    let bytes = unsafe { libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0) };
    if bytes < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(bytes != 0)
    }
}

pub(crate) fn unlink_created_file(
    parent: &DirHandle,
    name: &OsStr,
    identity: Option<&FileIdentity>,
) -> io::Result<()> {
    let identity = identity.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "staged file identity is unavailable",
        )
    })?;
    let current = match stat_at(parent, name) {
        Ok(current) => current,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if &current.identity != identity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staged file identity changed before cleanup",
        ));
    }
    if current.kind != FileKind::Regular {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staged file is no longer a regular file",
        ));
    }
    let name = c_string(name)?;
    // SAFETY: `parent` is open, `name` is a single component, and the current file identity matches.
    if unsafe { libc::unlinkat(parent.file().as_raw_fd(), name.as_ptr(), 0) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        Ok(())
    } else {
        Err(error)
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn unlink_at(parent: &DirHandle, name: &OsStr) -> io::Result<()> {
    let name = c_string(name)?;
    // SAFETY: `parent` is an open directory and `name` is a NUL-terminated component.
    if unsafe { libc::unlinkat(parent.file().as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(clippy::useless_conversion)] // Validate the mode_t width on platforms where it is narrower.
pub(crate) fn mkdir_at(parent: &DirHandle, name: &OsStr, mode: CreateMode) -> io::Result<()> {
    let name = c_string(name)?;
    let mode = mode
        .bits()
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid directory mode"))?;
    // SAFETY: `parent` is an open directory and `name` is a NUL-terminated component.
    if unsafe { libc::mkdirat(parent.file().as_raw_fd(), name.as_ptr(), mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(clippy::useless_conversion)] // Validate the mode_t width on platforms where it is narrower.
pub(crate) fn set_mode(file: &File, mode: CreateMode) -> io::Result<()> {
    let mode = mode
        .bits()
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid file mode"))?;
    // SAFETY: `file` is live and the checked mode value fits the platform mode type.
    if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn sync_file(file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: F_FULLFSYNC takes the open file descriptor and no additional argument.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `file` is live and fsync takes one descriptor.
        if unsafe { libc::fsync(file.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub(crate) fn sync_directory(directory: &DirHandle) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: F_FULLFSYNC takes the open directory descriptor and no additional argument.
        if unsafe { libc::fcntl(directory.file().as_raw_fd(), libc::F_FULLFSYNC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `directory` is an open directory descriptor and fsync takes one descriptor.
        if unsafe { libc::fsync(directory.file().as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub(crate) fn close_file(file: File) -> io::Result<()> {
    let descriptor = file.into_raw_fd();
    // SAFETY: ownership was transferred from `file` immediately above and this is its only close.
    if unsafe { libc::close(descriptor) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) struct DirectoryStream(*mut libc::DIR);

impl DirectoryStream {
    pub(crate) fn open(directory: File) -> io::Result<Self> {
        let raw = directory.into_raw_fd();
        // SAFETY: ownership of this live descriptor was transferred from `directory`; fdopendir
        // takes ownership on success, and the error branch below closes it otherwise.
        let stream = unsafe { libc::fdopendir(raw) };
        if stream.is_null() {
            // SAFETY: fdopendir did not take ownership when it returned null.
            unsafe { libc::close(raw) };
            return Err(io::Error::last_os_error());
        }
        Ok(Self(stream))
    }

    pub(crate) fn next_entry(&mut self) -> io::Result<Option<(OsString, Vec<u32>)>> {
        // SAFETY: this selects the calling thread's errno slot for readdir's end/error distinction.
        unsafe { *errno_slot() = 0 };
        // SAFETY: `self.0` owns a live DIR until Drop.
        let entry = unsafe { libc::readdir(self.0) };
        if entry.is_null() {
            // SAFETY: errno is read immediately after readdir returns null.
            if unsafe { *errno_slot() } != 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(None);
        }
        // SAFETY: readdir returns a NUL-terminated name valid until the next call; copy it now.
        let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
            .to_bytes()
            .to_vec();
        let name = OsString::from_vec(bytes.clone());
        Ok(Some((name, python_codepoints(&bytes))))
    }
}

impl Drop for DirectoryStream {
    fn drop(&mut self) {
        // SAFETY: this object uniquely owns the live DIR pointer returned by fdopendir.
        unsafe { libc::closedir(self.0) };
    }
}

#[cfg(target_os = "linux")]
unsafe fn errno_slot() -> *mut libc::c_int {
    // SAFETY: libc returns this thread's errno slot on Linux.
    unsafe { libc::__errno_location() }
}

#[cfg(target_os = "macos")]
unsafe fn errno_slot() -> *mut libc::c_int {
    // SAFETY: libc returns this thread's errno slot on macOS.
    unsafe { libc::__error() }
}

pub(crate) fn is_symlink_loop(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::ELOOP)
}

pub(crate) fn contains_nul(path: &OsStr) -> bool {
    path.as_bytes().contains(&0)
}

pub(crate) fn path_has_trailing_separator(path: &OsStr) -> bool {
    path.as_bytes().last() == Some(&b'/')
}

fn python_codepoints(bytes: &[u8]) -> Vec<u32> {
    let mut codepoints = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        match std::str::from_utf8(&bytes[offset..]) {
            Ok(valid) => {
                codepoints.extend(valid.chars().map(u32::from));
                break;
            }
            Err(error) => {
                let valid_length = error.valid_up_to();
                if valid_length > 0 {
                    let valid = std::str::from_utf8(&bytes[offset..offset + valid_length])
                        .expect("invariant: valid_up_to identifies valid UTF-8");
                    codepoints.extend(valid.chars().map(u32::from));
                    offset += valid_length;
                }
                let invalid_length = error.error_len().unwrap_or(bytes.len() - offset);
                codepoints.extend(
                    bytes[offset..offset + invalid_length]
                        .iter()
                        .map(|byte| 0xdc00 + u32::from(*byte)),
                );
                offset += invalid_length;
            }
        }
    }
    codepoints
}

#[cfg(test)]
mod rename_tests {
    use crate::test_support::TempDir;
    use std::ffi::OsStr;
    use std::fs;
    use std::io;

    use super::{open_directory_path, rename_file_at_with_sync, RenameFileError};

    #[test]
    fn reports_committed_when_directory_sync_fails_after_rename() {
        let directory = TempDir::with_prefix("rejentt-rename-sync-");
        let staged = directory.join(".staged");
        let target = directory.join("target");
        fs::write(&staged, b"new").unwrap();
        fs::write(&target, b"old").unwrap();
        let parent = open_directory_path(&directory).unwrap();

        let result =
            rename_file_at_with_sync(&parent, OsStr::new(".staged"), OsStr::new("target"), |_| {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "simulated sync failure",
                ))
            });

        assert_eq!(result, Err(RenameFileError::CommittedButUnverified));
        assert_eq!(fs::read(&target).unwrap(), b"new");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linkat_enoent_is_platform_unavailable_only_when_procfs_source_is_missing() {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;

        let directory = TempDir::with_prefix("rejentt-linkat-procfs-");
        let file_path = directory.join("source");
        fs::write(&file_path, b"source").unwrap();
        let file = fs::File::open(file_path).unwrap();
        let live_source = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap();
        let missing_source = CString::new("/proc/self/fd/2147483647").unwrap();
        let link_missing = io::Error::from_raw_os_error(libc::ENOENT);
        let link_denied = io::Error::from_raw_os_error(libc::EACCES);
        assert!(super::procfs_descriptor_path_unavailable(&missing_source));
        assert!(super::linkat_error_indicates_unavailable_procfs(
            &link_missing,
            &missing_source
        ));
        if super::procfs_descriptor_path_unavailable(&live_source) {
            return;
        }
        assert!(!super::linkat_error_indicates_unavailable_procfs(
            &link_missing,
            &live_source
        ));
        assert!(!super::linkat_error_indicates_unavailable_procfs(
            &link_denied,
            &missing_source
        ));
    }
}
