//! Shared owner settings read permissions and direct file access.

use std::fmt;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub(crate) enum PrivatePermissionsError {
    Message(String),
    Io {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
}

impl PrivatePermissionsError {
    pub(crate) fn io(action: &'static str, path: &Path, source: io::Error) -> Self {
        Self::Io {
            action,
            path: path.to_owned(),
            source,
        }
    }

    pub(crate) fn into_io_source(self) -> Option<io::Error> {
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

pub(crate) fn ensure_private_permissions_with_source(
    path: &Path,
    metadata: &fs::Metadata,
    description: &str,
) -> Result<(), PrivatePermissionsError> {
    #[cfg(unix)]
    {
        let current_uid = current_user_id();
        ensure_private_metadata_for_user(path, metadata, current_uid, description)?;
        if let Some(parent) = path.parent() {
            let parent_directory = open_private_directory(parent).map_err(|cause| {
                PrivatePermissionsError::io(
                    "cannot inspect user configuration directory",
                    parent,
                    cause,
                )
            })?;
            let parent_metadata = parent_directory.metadata().map_err(|cause| {
                PrivatePermissionsError::io(
                    "cannot inspect user configuration directory",
                    parent,
                    cause,
                )
            })?;
            if !parent_metadata.is_dir() {
                return Err(PrivatePermissionsError::Message(format!(
                    "user configuration directory '{}' must be private to the current user",
                    parent.display()
                )));
            }
            ensure_private_metadata_for_user(
                parent,
                &parent_metadata,
                current_uid,
                "user configuration directory",
            )?;
        }
    }
    #[cfg(not(unix))]
    let _ = (path, metadata, description);
    Ok(())
}

#[cfg(unix)]
pub(crate) fn ensure_private_metadata_for_user(
    path: &Path,
    metadata: &fs::Metadata,
    expected_uid: u32,
    description: &str,
) -> Result<(), PrivatePermissionsError> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;

    if metadata.uid() != expected_uid {
        return Err(PrivatePermissionsError::Message(format!(
            "{description} '{}' is not owned by the current user",
            path.display()
        )));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(PrivatePermissionsError::Message(format!(
            "{description} '{}' is accessible by other users; restrict its permissions or run `rejentt setup --reset`",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn current_user_id() -> u32 {
    // SAFETY: geteuid has no preconditions and returns the effective uid of this process.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
pub(crate) fn open_private_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

#[cfg(unix)]
pub(crate) fn open_private_directory(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
}

#[cfg(not(unix))]
pub(crate) fn open_private_file(path: &Path) -> io::Result<File> {
    File::open(path)
}
