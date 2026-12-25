//! Shared private-file operations for per-user settings.

use super::{PrivateFileWriteError, PrivatePermissionsError};
#[cfg(unix)]
use crate::tools::owner_settings::private_files::{current_user_id, open_private_directory};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);

#[cfg(test)]
pub(in crate::cli) fn write_private_file(
    path: &Path,
    bytes: &[u8],
    description: &str,
) -> Result<(), PrivateFileWriteError> {
    persist_private_file(path, bytes, description)
}

pub(in crate::cli) fn persist_private_file(
    path: &Path,
    bytes: &[u8],
    description: &str,
) -> Result<(), PrivateFileWriteError> {
    write_private_file_with_outcome(path, bytes, description, sync_parent_directory)
}

pub(in crate::cli) fn persist_private_file_with(
    path: &Path,
    description: &str,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), PrivateFileWriteError> {
    write_private_file_from(path, description, write, sync_parent_directory)
}

pub(super) fn write_private_file_with_outcome(
    path: &Path,
    bytes: &[u8],
    description: &str,
    sync_directory: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<(), PrivateFileWriteError> {
    write_private_file_from(
        path,
        description,
        |file| file.write_all(bytes),
        sync_directory,
    )
}

fn write_private_file_from(
    path: &Path,
    description: &str,
    write: impl FnOnce(&mut File) -> io::Result<()>,
    sync_directory: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<(), PrivateFileWriteError> {
    let parent = path.parent().ok_or_else(|| {
        PrivateFileWriteError::before(format!(
            "cannot locate the user configuration directory for {description}"
        ))
    })?;
    create_private_directory(parent).map_err(|cause| {
        PrivateFileWriteError::before_io(
            "cannot create user configuration directory",
            parent,
            cause,
        )
    })?;
    let metadata = fs::symlink_metadata(parent).map_err(|cause| {
        PrivateFileWriteError::before_io(
            "cannot inspect user configuration directory",
            parent,
            cause,
        )
    })?;
    if !metadata.file_type().is_dir() {
        return Err(PrivateFileWriteError::before(format!(
            "user configuration path '{}' is not a directory",
            parent.display()
        )));
    }
    set_private_directory_permissions(parent).map_err(PrivateFileWriteError::before_permissions)?;

    if let Ok(existing) = fs::symlink_metadata(path) {
        if !existing.file_type().is_file() {
            return Err(PrivateFileWriteError::before(format!(
                "cannot replace {description} '{}': it is not a regular file",
                path.display()
            )));
        }
    }

    let temp_path = temporary_path(path);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp_path).map_err(|cause| {
        PrivateFileWriteError::before_io("cannot create temporary settings file", &temp_path, cause)
    })?;
    if let Err(cause) = write(&mut file).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&temp_path);
        return Err(PrivateFileWriteError::before_io(
            "cannot write settings file",
            &temp_path,
            cause,
        ));
    }
    if let Err(error) = set_private_file_permissions(&temp_path) {
        let _ = fs::remove_file(&temp_path);
        return Err(PrivateFileWriteError::before_permissions(error));
    }
    drop(file);
    fs::rename(&temp_path, path).map_err(|cause| {
        let _ = fs::remove_file(&temp_path);
        PrivateFileWriteError::before_io("cannot save settings file", path, cause)
    })?;
    sync_directory(parent).map_err(|cause| PrivateFileWriteError::AfterCommit {
        message: format!(
            "saved {description} to '{}', but could not sync its parent directory: {}",
            path.display(),
            cause.kind()
        ),
        source: Some(cause),
    })
}

#[cfg(unix)]
pub(super) fn sync_parent_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(not(unix))]
pub(super) fn sync_parent_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}

pub(in crate::cli) fn create_private_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

fn temporary_path(path: &Path) -> PathBuf {
    let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("settings");
    path.with_file_name(format!(".{name}.{}.{}.tmp", std::process::id(), id))
}

#[derive(Debug)]
pub(in crate::cli) struct SettingsFileRemovalError {
    description: &'static str,
    pub(super) path: PathBuf,
    cause: io::Error,
}

impl fmt::Display for SettingsFileRemovalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "cannot remove {} '{}': {}",
            self.description,
            self.path.display(),
            self.cause.kind()
        )
    }
}

impl std::error::Error for SettingsFileRemovalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

pub(in crate::cli) fn remove_file_if_present(
    path: &Path,
    description: &'static str,
) -> Result<(), SettingsFileRemovalError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(cause) => Err(SettingsFileRemovalError {
            description,
            path: path.to_owned(),
            cause,
        }),
    }
}

pub(in crate::cli) fn set_private_directory_permissions(
    path: &Path,
) -> Result<(), PrivatePermissionsError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;

        let directory = open_private_directory(path).map_err(|cause| {
            PrivatePermissionsError::io("cannot open user configuration directory", path, cause)
        })?;
        let metadata = directory.metadata().map_err(|cause| {
            PrivatePermissionsError::io("cannot inspect user configuration directory", path, cause)
        })?;
        if !metadata.is_dir() {
            return Err(PrivatePermissionsError::Message(format!(
                "user configuration path '{}' is not a directory",
                path.display()
            )));
        }
        if metadata.uid() != current_user_id() {
            return Err(PrivatePermissionsError::Message(format!(
                "user configuration directory '{}' is not owned by the current user",
                path.display()
            )));
        }
        directory
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|cause| {
                PrivatePermissionsError::io(
                    "cannot restrict user configuration directory",
                    path,
                    cause,
                )
            })?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn set_private_file_permissions(path: &Path) -> Result<(), PrivatePermissionsError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|cause| {
            PrivatePermissionsError::io("cannot restrict settings file permissions", path, cause)
        })?;
    }
    let _ = path;
    Ok(())
}
