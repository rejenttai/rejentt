//! Creation of files and directories inside a verified workspace parent.

use super::paths::{
    current_directory, move_to_parent_directory, open_workspace_parent, validate_mutation_root,
    validate_workspace_mutation_path,
};
#[cfg(not(target_os = "linux"))]
use super::syscalls::{close_file, is_interrupted, unlink_at};
use super::syscalls::{
    contains_nul, duplicate_directory, fstat_file, is_already_exists, is_directory, is_not_found,
    is_relative_workspace_path, is_symlink, mkdir_at, open_at, open_current_directory, same_inode,
    split_components, stat_at, write_to_file, OpenRequest, PathComponent,
};
#[cfg(target_os = "linux")]
use super::syscalls::{
    create_unnamed_file_at, is_regular_file, link_unnamed_file_at, sync_directory, sync_file,
    write_all_to_file,
};
#[cfg(target_os = "linux")]
use super::types::FileStatus;
use super::types::{CliError, CreateMode, DirHandle, WorkspaceRoot, MAX_FILE_SIZE};
use std::ffi::OsStr;
use std::fs::File;
use std::io;

pub(crate) fn create_text_file(path: &OsStr, text: &str) -> Result<(), CliError> {
    let contents = validate_create_text_file(path, text)?;
    let root = open_current_directory()
        .map_err(|error| CliError::from_io(&error, "unable to open current directory"))?;
    create_text_file_at_with_writer(&root, path, contents, write_to_file)
}

pub(crate) fn create_text_file_at(
    root: &WorkspaceRoot,
    path: &OsStr,
    text: &str,
) -> Result<(), CliError> {
    let contents = validate_create_text_file(path, text)?;
    validate_mutation_root(root.path())?;
    create_text_file_at_with_writer(&root.descriptor, path, contents, write_to_file)
}

pub(crate) fn create_directory_at(root: &WorkspaceRoot, path: &OsStr) -> Result<(), CliError> {
    validate_output_path(path, "invalid directory path")?;
    let (parent, name) = open_workspace_parent(root, path)?;
    match stat_at(&parent, &name) {
        Ok(status) if is_symlink(&status) => {
            return Err(CliError::new("symlink paths are not allowed"));
        }
        Ok(_) => return Err(CliError::new("path already exists")),
        Err(error) if is_not_found(&error) => {}
        Err(error) => return Err(CliError::from_io(&error, "invalid directory path")),
    }

    mkdir_at(&parent, &name, CreateMode::from_bits(0o777)).map_err(|error| {
        if is_already_exists(&error) {
            CliError::new("path already exists")
        } else {
            CliError::from_io(&error, "unable to create directory")
        }
    })
}

pub(super) fn create_text_file_at_with_writer<F>(
    root: &DirHandle,
    path: &OsStr,
    contents: &[u8],
    mut writer: F,
) -> Result<(), CliError>
where
    F: FnMut(&mut File, &[u8]) -> io::Result<usize>,
{
    validate_output_path(path, "invalid file path")?;
    validate_workspace_mutation_path(path)?;
    let mut components = split_components(path);
    let Some(name) = components.pop_back() else {
        return Err(CliError::new("invalid file path"));
    };
    let name = match name {
        PathComponent::Normal(name) => name,
        _ => return Err(CliError::new("invalid file path")),
    };

    let mut directories = vec![duplicate_directory(root)
        .map_err(|error| CliError::from_io(&error, "unable to open current directory"))?];
    for component in components {
        let name = match component {
            PathComponent::Current => continue,
            PathComponent::Parent => {
                move_to_parent_directory(&mut directories)?;
                continue;
            }
            PathComponent::Normal(name) => name,
            PathComponent::Prefix(_) | PathComponent::Root => {
                return Err(CliError::new("absolute paths are not allowed"));
            }
        };

        let parent = current_directory(&directories)?;
        let status = stat_at(parent, &name).map_err(|error| {
            if is_not_found(&error) {
                CliError::new("parent directory not found")
            } else {
                CliError::from_io(&error, "invalid parent directory")
            }
        })?;
        if is_symlink(&status) {
            return Err(CliError::new("symlink paths are not allowed"));
        }
        if !is_directory(&status) {
            return Err(CliError::new("parent is not a directory"));
        }

        let opened = open_at(parent, &name, OpenRequest::ReadDirectory)
            .map_err(|error| CliError::from_io(&error, "invalid parent directory"))?;
        let opened = DirHandle::from_file(opened);
        let opened_status = fstat_file(opened.file())
            .map_err(|error| CliError::from_io(&error, "invalid parent directory"))?;
        if !same_inode(&status, &opened_status) {
            return Err(CliError::new("path changed while creating file"));
        }
        directories.push(opened);
    }

    let parent = current_directory(&directories)?;
    #[cfg(target_os = "linux")]
    {
        create_atomic_text_file_at_with_parent(parent, &name, contents, &mut writer)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Keep the existing single-file create behavior on backends without
        // unnamed-inode publication; this branch does not claim transaction semantics.
        let file = open_at(
            parent,
            &name,
            OpenRequest::CreateFile(CreateMode::from_bits(0o666)),
        )
        .map_err(|error| {
            if is_already_exists(&error) {
                CliError::new("file already exists")
            } else if is_not_found(&error) {
                CliError::new("parent directory not found")
            } else {
                CliError::from_io(&error, "unable to create file")
            }
        })?;
        finish_new_file(file, parent, &name, contents, &mut writer)
    }
}

/// Stage complete contents in an unnamed inode, then publish it with one
/// no-clobber directory operation. Any failure before publication drops the
/// unnamed inode; a failure after publication is reported as unverified.
#[cfg(target_os = "linux")]
fn create_atomic_text_file_at_with_parent<F>(
    parent: &DirHandle,
    name: &OsStr,
    contents: &[u8],
    writer: &mut F,
) -> Result<(), CliError>
where
    F: FnMut(&mut File, &[u8]) -> io::Result<usize>,
{
    let mut file = create_unnamed_file_at(parent, 0o666).map_err(|error| {
        if atomic_workspace_create_unavailable(&error) {
            CliError::PlatformUnavailable
        } else {
            CliError::from_io(&error, "unable to create file")
        }
    })?;

    write_all_to_file(&mut file, contents, writer)
        .map_err(|_| CliError::new("unable to write file"))?;
    sync_file(&file).map_err(|error| {
        if atomic_workspace_create_unavailable(&error) {
            CliError::PlatformUnavailable
        } else {
            CliError::new("unable to write file")
        }
    })?;

    let staged = fstat_file(&file).map_err(|error| {
        if atomic_workspace_create_unavailable(&error) {
            CliError::PlatformUnavailable
        } else {
            CliError::new("unable to verify file")
        }
    })?;
    if !is_regular_file(&staged) || staged.size != contents.len() as u64 {
        return Err(CliError::new("unable to verify file"));
    }

    if let Err(error) = link_unnamed_file_at(&file, parent, name) {
        return Err(reconcile_unnamed_link_error(&error, parent, name, &staged));
    }

    let published =
        stat_at(parent, name).map_err(|_| CliError::WorkspaceMutationCommittedButUnverified)?;
    if !same_inode(&staged, &published)
        || !is_regular_file(&published)
        || published.size != contents.len() as u64
    {
        return Err(CliError::WorkspaceMutationCommittedButUnverified);
    }
    sync_directory(parent).map_err(|_| CliError::WorkspaceMutationCommittedButUnverified)?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn atomic_workspace_create_unavailable(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL | libc::EISDIR)
    ) || error.kind() == io::ErrorKind::Unsupported
}

#[cfg(target_os = "linux")]
pub(super) fn reconcile_unnamed_link_error(
    link_error: &io::Error,
    parent: &DirHandle,
    name: &OsStr,
    staged: &FileStatus,
) -> CliError {
    match stat_at(parent, name) {
        Ok(published) if same_inode(staged, &published) => {
            CliError::WorkspaceMutationCommittedButUnverified
        }
        Ok(_) if link_error_is_nondefinitive(link_error) => {
            CliError::WorkspaceMutationOutcomeUnknown
        }
        Ok(_) => CliError::new("file already exists"),
        Err(_) if is_already_exists(link_error) => CliError::WorkspaceMutationOutcomeUnknown,
        Err(_) if atomic_workspace_link_unavailable(link_error) => CliError::PlatformUnavailable,
        Err(_) if link_error_is_nondefinitive(link_error) => {
            CliError::WorkspaceMutationOutcomeUnknown
        }
        Err(_) => CliError::new("unable to create file"),
    }
}

#[cfg(target_os = "linux")]
fn atomic_workspace_link_unavailable(error: &io::Error) -> bool {
    // The publication source is the still-open O_TMPFILE descriptor under
    // /proc/self/fd. The destination parent is already descriptor-pinned and
    // the absent leaf is checked separately, so ENOENT here means the procfs
    // descriptor path needed for linkat is unavailable.
    atomic_workspace_create_unavailable(error) || error.raw_os_error() == Some(libc::ENOENT)
}

#[cfg(target_os = "linux")]
fn link_error_is_nondefinitive(error: &io::Error) -> bool {
    !atomic_workspace_link_unavailable(error)
        && !is_already_exists(error)
        && !matches!(
            error.raw_os_error(),
            Some(
                libc::ENOSPC
                    | libc::EDQUOT
                    | libc::EROFS
                    | libc::EACCES
                    | libc::EPERM
                    | libc::ENOENT
                    | libc::EMLINK
                    | libc::EXDEV
                    | libc::EBADF
                    | libc::EFAULT
                    | libc::ENOTDIR
                    | libc::EISDIR
                    | libc::ENAMETOOLONG
                    | libc::ELOOP
            )
        )
}

#[cfg(not(target_os = "linux"))]
pub(super) fn finish_new_file<F>(
    mut file: File,
    parent: &DirHandle,
    name: &OsStr,
    contents: &[u8],
    writer: &mut F,
) -> Result<(), CliError>
where
    F: FnMut(&mut File, &[u8]) -> io::Result<usize>,
{
    let (identity, mut failure) = match fstat_file(&file) {
        Ok(status) => (Some(status.identity), false),
        Err(_) => (None, true),
    };
    let mut offset = 0;

    while !failure && offset < contents.len() {
        match writer(&mut file, &contents[offset..]) {
            Ok(0) => failure = true,
            Ok(written) if written <= contents.len() - offset => offset += written,
            Ok(_) => failure = true,
            Err(error) if is_interrupted(&error) => continue,
            Err(_) => failure = true,
        }
    }

    if close_file(file).is_err() {
        failure = true;
    }
    if !failure {
        return Ok(());
    }

    if let Some(created) = identity {
        if let Ok(current) = stat_at(parent, name) {
            if current.identity == created && unlink_at(parent, name).is_err() {
                return Err(CliError::new("unable to write file"));
            }
        }
    }
    Err(CliError::new("unable to write file"))
}

pub(super) fn validate_create_text_file<'a>(
    path: &OsStr,
    text: &'a str,
) -> Result<&'a [u8], CliError> {
    validate_output_path(path, "invalid file path")?;
    let contents = text.as_bytes();
    if contents.len() > MAX_FILE_SIZE {
        return Err(CliError::new("text exceeds 1 MiB"));
    }
    Ok(contents)
}

fn validate_output_path(path: &OsStr, error: &'static str) -> Result<(), CliError> {
    if contains_nul(path) {
        return Err(CliError::new(error));
    }
    if !is_relative_workspace_path(path) {
        return Err(CliError::new("absolute paths are not allowed"));
    }
    if path.is_empty() || super::syscalls::path_has_trailing_separator(path) {
        return Err(CliError::new(error));
    }
    Ok(())
}
