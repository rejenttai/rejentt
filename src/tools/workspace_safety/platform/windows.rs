//! Windows workspace identity handles used by native sandbox execution.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};

use super::super::syscalls::{OpenRequest, RenameFileError};
use super::super::types::{CreateMode, DirHandle, FileIdentity, FileKind, FileStatus};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, VOLUME_NAME_DOS,
};

const FILETIME_UNIX_EPOCH: i128 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;
const MAX_FINAL_PATH_UNITS: u32 = 32_768;

pub(crate) fn encode_workspace_path(path: &OsStr) -> Vec<u8> {
    path.encode_wide().flat_map(u16::to_le_bytes).collect()
}

fn wide_path(path: &OsStr) -> io::Result<Vec<u16>> {
    let wide: Vec<u16> = path.encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace path contains NUL",
        ));
    }
    Ok(wide.into_iter().chain(std::iter::once(0)).collect())
}

pub(crate) fn open_current_directory() -> io::Result<DirHandle> {
    open_directory_path(Path::new("."))
}

pub(crate) fn open_directory_path(path: &Path) -> io::Result<DirHandle> {
    let path = wide_path(path.as_os_str())?;
    // SAFETY: the UTF-16 path and null security/template handles remain valid for this call.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned a newly owned, valid handle.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    let status = fstat_file(&file)?;
    if status.kind != FileKind::Directory {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace root is not a directory",
        ));
    }
    Ok(DirHandle::from_file(file))
}

pub(crate) fn duplicate_directory(directory: &DirHandle) -> io::Result<DirHandle> {
    directory.file().try_clone().map(DirHandle::from_file)
}

pub(crate) fn fstat_file(file: &File) -> io::Result<FileStatus> {
    let mut information = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };
    // SAFETY: the handle is owned by `file` and the output is valid writable storage.
    if unsafe {
        GetFileInformationByHandle(
            file.as_raw_handle().cast::<std::ffi::c_void>(),
            &mut information,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    let attributes = information.dwFileAttributes;
    let kind = if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        // Treat every reparse point conservatively as a symlink at this boundary.
        FileKind::Symlink
    } else if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        FileKind::Directory
    } else {
        FileKind::Regular
    };
    let (modified_seconds, modified_nanos) = filetime_unix(&information.ftLastWriteTime);
    let (changed_seconds, changed_nanos) = filetime_unix(&information.ftCreationTime);
    let file_index =
        (u64::from(information.nFileIndexHigh) << 32) | u64::from(information.nFileIndexLow);
    let size = (u64::from(information.nFileSizeHigh) << 32) | u64::from(information.nFileSizeLow);

    Ok(FileStatus {
        identity: FileIdentity {
            volume: u64::from(information.dwVolumeSerialNumber),
            file: file_index,
        },
        kind,
        mode: CreateMode::from_bits(if attributes & FILE_ATTRIBUTE_READONLY != 0 {
            0o444
        } else {
            0o666
        }),
        size,
        modified_seconds,
        modified_nanos,
        changed_seconds,
        changed_nanos,
    })
}

fn filetime_unix(filetime: &windows_sys::Win32::Foundation::FILETIME) -> (i64, i64) {
    let ticks = (i128::from(filetime.dwHighDateTime) << 32) | i128::from(filetime.dwLowDateTime);
    let since_unix_epoch = ticks - FILETIME_UNIX_EPOCH;
    let seconds = since_unix_epoch / FILETIME_TICKS_PER_SECOND;
    let remaining_ticks = since_unix_epoch % FILETIME_TICKS_PER_SECOND;
    (seconds as i64, (remaining_ticks * 100) as i64)
}

pub(crate) fn final_directory_path(file: &File) -> io::Result<PathBuf> {
    let handle = file.as_raw_handle().cast::<std::ffi::c_void>();
    let mut capacity = 512u32;
    loop {
        let mut path = vec![0u16; capacity as usize];
        // SAFETY: `path` is writable for `capacity` UTF-16 code units and the file owns `handle`.
        let written = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                path.as_mut_ptr(),
                capacity,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        };
        if written == 0 {
            return Err(io::Error::last_os_error());
        }
        if written < capacity {
            path.truncate(written as usize);
            return Ok(normalize_final_path(OsString::from_wide(&path)));
        }
        capacity = written
            .checked_add(1)
            .filter(|next| *next <= MAX_FINAL_PATH_UNITS)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "workspace path is too long")
            })?;
    }
}

fn normalize_final_path(path: OsString) -> PathBuf {
    let wide: Vec<u16> = path.encode_wide().collect();
    let extended_prefix = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    let Some(rest) = wide.strip_prefix(&extended_prefix) else {
        return PathBuf::from(path);
    };

    if rest.len() >= 4
        && (rest[0] == b'U' as u16 || rest[0] == b'u' as u16)
        && (rest[1] == b'N' as u16 || rest[1] == b'n' as u16)
        && (rest[2] == b'C' as u16 || rest[2] == b'c' as u16)
        && rest[3] == b'\\' as u16
    {
        let mut unc = vec![b'\\' as u16, b'\\' as u16];
        unc.extend_from_slice(&rest[4..]);
        return PathBuf::from(OsString::from_wide(&unc));
    }

    if rest.len() >= 3
        && matches!(rest[0], 0x41..=0x5a | 0x61..=0x7a)
        && rest[1] == b':' as u16
        && (rest[2] == b'\\' as u16 || rest[2] == b'/' as u16)
    {
        return PathBuf::from(OsString::from_wide(rest));
    }

    PathBuf::from(path)
}

fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "workspace operation is not implemented by the Windows backend",
    )
}

pub(crate) fn open_at(
    _parent: &DirHandle,
    _name: &OsStr,
    _request: OpenRequest,
) -> io::Result<File> {
    Err(unavailable())
}

pub(crate) fn stat_at(_parent: &DirHandle, _name: &OsStr) -> io::Result<FileStatus> {
    Err(unavailable())
}

pub(crate) fn try_lock_file_exclusive(_file: &File) -> io::Result<()> {
    Err(unavailable())
}

pub(crate) fn read_link_at(_parent: &DirHandle, _name: &OsStr) -> io::Result<PathBuf> {
    Err(unavailable())
}

pub(crate) fn rename_file_at(
    _parent: &DirHandle,
    _temporary_name: &OsStr,
    _name: &OsStr,
) -> Result<(), RenameFileError> {
    Err(RenameFileError::NotCommitted)
}

pub(crate) fn unlink_created_file(
    _parent: &DirHandle,
    _name: &OsStr,
    _identity: Option<&super::super::types::FileIdentity>,
) -> io::Result<()> {
    Err(unavailable())
}

pub(crate) fn unlink_at(_parent: &DirHandle, _name: &OsStr) -> io::Result<()> {
    Err(unavailable())
}

pub(crate) fn mkdir_at(_parent: &DirHandle, _name: &OsStr, _mode: CreateMode) -> io::Result<()> {
    Err(unavailable())
}

pub(crate) fn set_mode(_file: &File, _mode: CreateMode) -> io::Result<()> {
    Err(unavailable())
}

pub(crate) fn sync_file(_file: &File) -> io::Result<()> {
    Err(unavailable())
}

pub(crate) fn sync_directory(_directory: &DirHandle) -> io::Result<()> {
    Err(unavailable())
}

pub(crate) fn close_file(_file: File) -> io::Result<()> {
    Err(unavailable())
}

pub(crate) struct DirectoryStream;

impl DirectoryStream {
    pub(crate) fn open(_directory: File) -> io::Result<Self> {
        Err(unavailable())
    }

    pub(crate) fn next_entry(&mut self) -> io::Result<Option<(std::ffi::OsString, Vec<u32>)>> {
        Err(unavailable())
    }
}

pub(crate) fn is_symlink_loop(_error: &io::Error) -> bool {
    false
}

pub(crate) fn contains_nul(path: &OsStr) -> bool {
    path.encode_wide().any(|code_unit| code_unit == 0)
}

pub(crate) fn path_has_trailing_separator(path: &OsStr) -> bool {
    path.to_string_lossy()
        .chars()
        .last()
        .is_some_and(|character| matches!(character, '/' | '\\'))
}

#[cfg(test)]
mod tests {
    use super::{final_directory_path, fstat_file, normalize_final_path, open_directory_path};
    use crate::tools::workspace_safety::types::FileKind;
    use std::ffi::OsString;

    #[test]
    fn extended_drive_path_is_normalized_for_process_working_directories() {
        assert_eq!(
            normalize_final_path(OsString::from(r"\\?\D:\workspace")),
            std::path::PathBuf::from(r"D:\workspace")
        );
    }

    #[test]
    fn extended_unc_path_is_normalized_for_process_working_directories() {
        assert_eq!(
            normalize_final_path(OsString::from(r"\\?\UNC\server\share\workspace")),
            std::path::PathBuf::from(r"\\server\share\workspace")
        );
    }

    #[test]
    fn captured_directory_has_a_stable_windows_file_identity() {
        let fixture = tempfile::tempdir().expect("temporary workspace");
        let captured = open_directory_path(fixture.path()).expect("open workspace directory");
        let captured_status = fstat_file(captured.file()).expect("inspect workspace handle");
        assert_eq!(captured_status.kind, FileKind::Directory);

        let final_path = final_directory_path(captured.file()).expect("resolve handle path");
        assert!(
            !final_path.to_string_lossy().starts_with(r"\\?\"),
            "drive and UNC paths should be returned in process-compatible form"
        );
        let resolved = open_directory_path(&final_path).expect("reopen resolved path");
        let resolved_status = fstat_file(resolved.file()).expect("inspect resolved handle");
        assert_eq!(captured_status.identity, resolved_status.identity);
    }

    #[test]
    fn workspace_handle_rejects_regular_files() {
        let fixture = tempfile::tempdir().expect("temporary workspace");
        let file_path = fixture.path().join("file.txt");
        std::fs::write(&file_path, b"not a directory").expect("write fixture file");
        let error = open_directory_path(&file_path).expect_err("reject regular file root");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    use std::io;
}
