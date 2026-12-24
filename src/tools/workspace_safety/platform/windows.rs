//! Windows workspace identity handles used by native sandbox execution.

use std::ffi::{c_void, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};

use super::super::syscalls::{OpenRequest, RenameFileError};
use super::super::types::{CreateMode, DirHandle, FileIdentity, FileKind, FileStatus};
use windows_sys::Win32::Foundation::{
    RtlNtStatusToDosError, ERROR_REPARSE_POINT_ENCOUNTERED, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS,
    OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_TYPE_DISK,
    OPEN_EXISTING, SYNCHRONIZE, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, IO_STATUS_BLOCK_0};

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
            FILE_READ_ATTRIBUTES | FILE_TRAVERSE,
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

// Adapt the existing native handle-relative no-reparse opening pattern from
// pinned Codex 68d847b07bcc38a7ca8cbf623f74bb0abefcf962,
// windows-sandbox/src/no_reparse_dir.rs (Apache-2.0). Keep this read-only
// workspace boundary separate from native sandbox provisioning/mutation.
const FILE_OPEN: u32 = 1;
const FILE_DIRECTORY_FILE: u32 = 1;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *const UNICODE_STRING,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        file_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
        io_status_block: *mut IO_STATUS_BLOCK,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *const c_void,
        ea_length: u32,
    ) -> NTSTATUS;
}

fn open_relative_read_only(
    parent: &DirHandle,
    name: &OsStr,
    access: u32,
    share_access: u32,
    options: u32,
) -> io::Result<File> {
    // This native call accepts a single *relative* component only. An ADS,
    // separator, absolute/device prefix or dot component could bypass the
    // descriptor walk if passed through to NT name resolution.
    let mut name: Vec<u16> = name.encode_wide().collect();
    if name.is_empty()
        || name == [b'.' as u16]
        || name == [b'.' as u16, b'.' as u16]
        || name
            .iter()
            .any(|unit| matches!(*unit, 0 | 0x2f | 0x5c | 0x3a))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid workspace entry component",
        ));
    }
    let length = u16::try_from(name.len() * std::mem::size_of::<u16>()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace entry name is too long",
        )
    })?;
    let object_name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: name.as_mut_ptr(),
    };
    if fstat_file(parent.file())?.kind != FileKind::Directory {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace parent is not a directory",
        ));
    }
    let attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent.file().as_raw_handle().cast::<c_void>(),
        object_name: &object_name,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        security_descriptor: std::ptr::null(),
        security_quality_of_service: std::ptr::null(),
    };
    let mut io_status = IO_STATUS_BLOCK {
        Anonymous: IO_STATUS_BLOCK_0 { Status: 0 },
        Information: 0,
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: the parent handle is borrowed and live; UTF-16 name, attributes,
    // and writable handle/status buffers remain valid throughout this synchronous
    // call. No unvalidated absolute path or write/create access is supplied.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE,
            &attributes,
            &mut io_status,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            share_access,
            FILE_OPEN,
            options | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: NTSTATUS is a scalar returned by this native operation.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::other("invalid relative workspace handle"));
    }
    // SAFETY: NtCreateFile returned a distinct owned handle successfully.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    // SAFETY: file holds the newly owned valid native handle for this call.
    if unsafe { GetFileType(file.as_raw_handle().cast::<c_void>()) } != FILE_TYPE_DISK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace entry is not a disk file",
        ));
    }
    Ok(file)
}

pub(crate) fn open_at(parent: &DirHandle, name: &OsStr, request: OpenRequest) -> io::Result<File> {
    let (access, options, expected) = match request {
        OpenRequest::ReadFile => (
            FILE_READ_ATTRIBUTES | FILE_READ_DATA,
            FILE_NON_DIRECTORY_FILE,
            FileKind::Regular,
        ),
        OpenRequest::ReadDirectory => (
            FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY | FILE_TRAVERSE,
            FILE_DIRECTORY_FILE,
            FileKind::Directory,
        ),
        OpenRequest::CreateFile(_) => return Err(unavailable()),
    };
    // Do not share write/delete while consuming the pinned entry. A prior
    // writer/delete handle prevents this open instead of silently invalidating
    // the contents read under one identity. Directory walking stays no-reparse.
    let file = open_relative_read_only(parent, name, access, FILE_SHARE_READ, options)?;
    let status = fstat_file(&file)?;
    if status.kind == FileKind::Symlink {
        return Err(io::Error::from_raw_os_error(
            ERROR_REPARSE_POINT_ENCOUNTERED as i32,
        ));
    }
    if status.kind != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace entry changed file type",
        ));
    }
    Ok(file)
}

pub(crate) fn stat_at(parent: &DirHandle, name: &OsStr) -> io::Result<FileStatus> {
    // FILE_OPEN_REPARSE_POINT queries the entry itself. If the kernel refuses
    // even that no-follow open, the error propagates; absence is only an actual
    // native NotFound response, never an unsupported/denied lookup.
    let file = open_relative_read_only(
        parent,
        name,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        0,
    )?;
    fstat_file(&file)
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

pub(crate) fn is_symlink_loop(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_REPARSE_POINT_ENCOUNTERED as i32)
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

    #[test]
    fn windows_root_guidance_distinguishes_absence_regular_file_and_nonregular_entry() {
        use crate::tools::workspace_safety::read::{
            capture_workspace_root_at, read_root_agents_md_at,
        };
        use crate::tools::workspace_safety::types::RootGuidanceReadError;
        let fixture = tempfile::tempdir().unwrap();
        let root = capture_workspace_root_at(fixture.path()).unwrap();
        assert_eq!(read_root_agents_md_at(&root).unwrap(), None);
        let guidance = fixture.path().join("AGENTS.md");
        std::fs::write(&guidance, "native root guidance marker").unwrap();
        assert_eq!(
            read_root_agents_md_at(&root).unwrap().as_deref(),
            Some("native root guidance marker")
        );
        std::fs::remove_file(&guidance).unwrap();
        std::fs::create_dir(&guidance).unwrap();
        assert_eq!(
            read_root_agents_md_at(&root).unwrap_err(),
            RootGuidanceReadError::NotRegularFile
        );
    }

    #[test]
    fn windows_root_guidance_never_reads_reparse_or_outside_target() {
        use crate::tools::workspace_safety::read::{
            capture_workspace_root_at, read_root_agents_md_at,
        };
        use crate::tools::workspace_safety::types::RootGuidanceReadError;
        use std::os::windows::fs::symlink_file;
        let fixture = tempfile::tempdir().unwrap();
        let workspace = fixture.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let outside = fixture.path().join("outside.txt");
        std::fs::write(&outside, "must never reach the model").unwrap();
        let root = capture_workspace_root_at(&workspace).unwrap();
        symlink_file(&outside, workspace.join("AGENTS.md"))
            .expect("native Windows reparse test requires creating its actual fixture");
        let rejected = read_root_agents_md_at(&root).unwrap_err();
        assert!(
            matches!(
                rejected,
                RootGuidanceReadError::Symlink | RootGuidanceReadError::ReadFailed
            ),
            "reparse must fail closed: {rejected:?}"
        );
        let directory = open_directory_path(&workspace).unwrap();
        for unsafe_name in [
            "..",
            "../outside.txt",
            "AGENTS.md:stream",
            "C:\\outside.txt",
        ] {
            let error = super::stat_at(&directory, std::ffi::OsStr::new(unsafe_name)).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidInput,
                "unsafe component was not rejected: {unsafe_name}"
            );
        }
    }

    #[test]
    fn windows_root_guidance_rejects_replaced_captured_workspace_identity() {
        use crate::tools::workspace_safety::read::{
            capture_workspace_root_at, read_root_agents_md_at,
        };
        use crate::tools::workspace_safety::types::RootGuidanceReadError;
        let fixture = tempfile::tempdir().unwrap();
        let workspace = fixture.path().join("workspace");
        let previous = fixture.path().join("previous");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::write(workspace.join("AGENTS.md"), "original guidance").unwrap();
        let root = capture_workspace_root_at(&workspace).unwrap();
        assert_eq!(
            read_root_agents_md_at(&root).unwrap().as_deref(),
            Some("original guidance")
        );
        std::fs::rename(&workspace, &previous).unwrap();
        std::fs::create_dir(&workspace).unwrap();
        std::fs::write(workspace.join("AGENTS.md"), "replacement must not be read").unwrap();
        assert_eq!(
            read_root_agents_md_at(&root).unwrap_err(),
            RootGuidanceReadError::ChangedDuringRead
        );
    }

    use std::io;
}
