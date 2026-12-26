//! Shared owner trust source and effect admission for Core, Tools and CLI policy loading.

use super::is_link;
use super::private_files::ensure_private_permissions_with_source;
#[cfg(not(windows))]
use super::private_files::open_private_file;
use crate::owner_config::{parse_config, ParsedConfig, MAX_CONFIG_BYTES};
use std::fs;
use std::io::{self, Read};
use std::path::Path;

// Rules and the trust configuration are authority, not merely workspace text.
// Require a direct regular file with no hard-link aliases. This checks the
// opened object, not just a pathname snapshot.
pub(crate) fn open_authority_file(path: &Path) -> io::Result<fs::File> {
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?
    };
    #[cfg(not(windows))]
    let file = open_private_file(path)?;
    validate_open_authority_file(file)
}

fn validate_open_authority_file(file: fs::File) -> io::Result<fs::File> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || is_link(&metadata) {
        return Err(io::Error::other(
            "execution policy authority is not a direct regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(io::Error::other(
                "execution policy authority has hard-link aliases",
            ));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };
        let mut information = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
        // SAFETY: the file handle is live and the output is writable for this call.
        if unsafe {
            GetFileInformationByHandle(file.as_raw_handle().cast(), information.as_mut_ptr())
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful call initialized the entire output.
        if unsafe { information.assume_init() }.nNumberOfLinks != 1 {
            return Err(io::Error::other(
                "execution policy authority has hard-link aliases",
            ));
        }
    }
    #[cfg(not(any(unix, windows)))]
    return Err(io::Error::other(
        "execution policy authority alias verification is unavailable",
    ));
    #[cfg(any(unix, windows))]
    Ok(file)
}

pub(crate) fn read_owner_config_text(config_path: &Path) -> io::Result<Option<String>> {
    let file = match open_authority_file(config_path) {
        Ok(file) => file,
        // An unavailable or unsafe trust source cannot authorize project
        // rules; user rules and the selected sandbox remain usable.
        Err(_) => return Ok(None),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(None);
    }
    if ensure_private_permissions_with_source(config_path, &metadata, "user config").is_err() {
        return Ok(None);
    }
    Ok(read_verified_config_text(file).ok())
}

fn read_verified_config_text(file: fs::File) -> io::Result<String> {
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(io::Error::other(
            "owner config exceeds the authority read limit",
        ));
    }
    String::from_utf8(bytes).map_err(|cause| io::Error::new(io::ErrorKind::InvalidData, cause))
}

/// Managed admission cannot infer the absence of a controller from an
/// unsafe authority source. Resolve every component through owned directory
/// descriptors, and inspect the exact opened parent and leaf rather than
/// following an ancestor alias or reopening a mutable pathname.
#[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
pub(crate) fn read_candidate_owner_config_text(config_path: &Path) -> io::Result<Option<String>> {
    open_candidate_owner_config(config_path)
        .and_then(|file| file.map(read_verified_config_text).transpose())
        .map_err(|_| {
            managed_network_admission_refused(
                "managed network owner settings are invalid or unsafe",
            )
        })
}

#[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
fn open_candidate_owner_config(config_path: &Path) -> io::Result<Option<fs::File>> {
    use super::private_files::{current_user_id, ensure_private_metadata_for_user};
    use std::ffi::{CString, OsStr};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    fn open_at(
        parent: &fs::File,
        name: &OsStr,
        flags: libc::c_int,
    ) -> io::Result<Option<fs::File>> {
        let name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
        // SAFETY: parent owns a live directory FD, name is NUL-terminated,
        // flags neither create nor replace files. A nonnegative result is owned.
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            let cause = io::Error::last_os_error();
            // With one direct component and an anchored parent, ENOENT is
            // actual absence, not an unresolved symlink ancestor or leaf.
            if cause.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(cause);
        }
        // SAFETY: openat returned an owned FD, transferred exactly once.
        Ok(Some(unsafe { fs::File::from_raw_fd(fd) }))
    }

    let mut components = config_path.components();
    if !matches!(components.next(), Some(Component::RootDir)) {
        return Err(io::Error::other("owner config path is not absolute"));
    }
    let parts = components
        .map(|part| match part {
            Component::Normal(name) => Ok(name),
            _ => Err(io::Error::other("owner config path is not direct")),
        })
        .collect::<io::Result<Vec<_>>>()?;
    let (leaf, ancestors) = parts
        .split_last()
        .ok_or_else(|| io::Error::other("owner config has no filename"))?;
    let mut directory = fs::File::open("/")?;
    for name in ancestors {
        let Some(next) = open_at(
            &directory,
            name,
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )?
        else {
            return Ok(None);
        };
        directory = next;
    }
    let parent_path = config_path
        .parent()
        .ok_or_else(|| io::Error::other("owner config has no parent"))?;
    let uid = current_user_id();
    ensure_private_metadata_for_user(
        parent_path,
        &directory.metadata()?,
        uid,
        "user config directory",
    )
    .map_err(io::Error::other)?;
    let Some(file) = open_at(
        &directory,
        leaf,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
    )?
    else {
        return Ok(None);
    };
    let file = validate_open_authority_file(file)?;
    ensure_private_metadata_for_user(config_path, &file.metadata()?, uid, "user config")
        .map_err(io::Error::other)?;
    Ok(Some(file))
}

// Ordinary task selection must not silently ignore a private owner controller
// when --no-config skips model defaults. Detect alternate valid TOML spellings
// too, and recognize a malformed supported table header without changing the
// ordinary behavior for unrelated invalid configuration.
fn declares_network_controller(text: &str) -> bool {
    fn contains_controller(values: &toml::Table) -> bool {
        values
            .get("features")
            .and_then(toml::Value::as_table)
            .is_some_and(|features| features.contains_key("network_proxy"))
    }
    if let Ok(values) = toml::from_str::<toml::Table>(text) {
        return contains_controller(&values);
    }
    enum Scope {
        Root,
        Features,
        Other,
    }
    let canonical = |line: &str, prefix: &str| {
        line.strip_prefix(prefix).is_some_and(|suffix| {
            let suffix = suffix.trim_start();
            suffix.is_empty() || suffix.starts_with([']', '.', '='])
        })
    };
    let mut scope = Scope::Root;
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            // Table headings are absolute, even after a different table.
            if canonical(line, "[features.network_proxy") {
                return true;
            }
            if let Ok(values) = toml::from_str::<toml::Table>(line) {
                if contains_controller(&values) {
                    return true;
                }
                scope = if values
                    .get("features")
                    .and_then(toml::Value::as_table)
                    .is_some_and(toml::Table::is_empty)
                {
                    Scope::Features
                } else {
                    Scope::Other
                };
            }
            continue;
        }
        // Assignment keys are relative to the current table. Parsing an
        // unrelated nested key as a root declaration would revoke valid
        // retained work on otherwise unrelated malformed owner settings.
        let declaration = line
            .split_once('=')
            .and_then(|(key, _)| toml::from_str::<toml::Table>(&format!("{key} = true")).ok());
        let managed = match scope {
            Scope::Root => {
                canonical(line, "features.network_proxy")
                    || declaration.as_ref().is_some_and(contains_controller)
            }
            Scope::Features => {
                canonical(line, "network_proxy")
                    || declaration
                        .as_ref()
                        .is_some_and(|values| values.contains_key("network_proxy"))
            }
            Scope::Other => false,
        };
        if managed {
            return true;
        }
        // A well-formed multiline string in an otherwise broken document
        // may contain text that looks like a TOML heading. Recognize its
        // extent with the actual parser and skip only a validated assignment.
        if let Some((_, value)) = line.split_once('=') {
            let value = value.trim_start();
            if let Some(delimiter) = ["\"\"\"", "'''"].into_iter().find(|d| value.starts_with(d)) {
                let mut assignment = line.to_owned();
                let mut remaining = lines.clone();
                if toml::from_str::<toml::Table>(&assignment).is_ok() {
                    continue;
                }
                let mut complete = false;
                for next in remaining.by_ref() {
                    assignment.push('\n');
                    assignment.push_str(next);
                    if next.contains(delimiter)
                        && toml::from_str::<toml::Table>(&assignment).is_ok()
                    {
                        complete = true;
                        break;
                    }
                }
                if complete {
                    lines = remaining;
                    continue;
                }
            }
        }
    }
    false
}

#[derive(Debug)]
pub(crate) struct UnqualifiedNetworkController;

impl std::fmt::Display for UnqualifiedNetworkController {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("managed network controller requires a qualified native runtime")
    }
}

impl std::error::Error for UnqualifiedNetworkController {}

#[derive(Debug)]
pub(crate) struct ManagedNetworkAdmissionRefused(pub(crate) &'static str);

impl std::fmt::Display for ManagedNetworkAdmissionRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for ManagedNetworkAdmissionRefused {}

#[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
pub(crate) fn managed_network_admission_refused(message: &'static str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        ManagedNetworkAdmissionRefused(message),
    )
}

pub(crate) fn is_unqualified_network_controller(cause: &io::Error) -> bool {
    cause.get_ref().is_some_and(|error| {
        error.is::<UnqualifiedNetworkController>() || error.is::<ManagedNetworkAdmissionRefused>()
    })
}

pub(crate) fn read_unqualified_command_config(
    config_path: &Path,
) -> io::Result<Option<ParsedConfig>> {
    parse_unqualified_command_config(read_owner_config_text(config_path)?.as_deref())
}

pub(crate) fn parse_unqualified_command_config(
    text: Option<&str>,
) -> io::Result<Option<ParsedConfig>> {
    let Some(text) = text else {
        return Ok(None);
    };
    match parse_config(text) {
        Ok(parsed) => Ok(Some(parsed)),
        Err(_) if declares_network_controller(text) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            UnqualifiedNetworkController,
        )),
        Err(_) => Ok(None),
    }
}

pub(crate) fn read_owner_trust_config(config_path: &Path) -> io::Result<Option<ParsedConfig>> {
    let Some(text) = read_owner_config_text(config_path)? else {
        return Ok(None);
    };
    if let Ok(parsed) = parse_config(&text) {
        return Ok(Some(parsed));
    }
    // The qualified route's writable-effect recheck must preserve the same
    // trusted project metadata as its initial owner admission, without
    // installing or enabling the controller from a trust read.
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    if declares_network_controller(&text) {
        return crate::owner_config::parse_qualified_network_controller(&text)
            .map(|(parsed, _)| Some(parsed))
            .map_err(|_| io::Error::other("invalid managed network controller config"));
    }
    Ok(None)
}

pub(crate) fn verify_trusted_roots_for_writable_workspace(
    parsed: &ParsedConfig,
    workspace: &Path,
) -> io::Result<()> {
    for (path, trust) in &parsed.project_trust {
        if *trust == Some(true) {
            super::verify_no_trusted_descendant(workspace, path)?;
        }
    }
    Ok(())
}

/// Admit an exact extra writable root for a native runtime (for example a
/// workload temporary directory), not a symbolic or inherited temp path.
/// An ambient root cannot rely on the selected workspace's metadata masks.
#[cfg(any(windows, target_os = "macos", test))]
pub(crate) fn verify_ambient_writable_authority(
    root: &crate::tools::WorkspaceRoot,
) -> Result<(), &'static str> {
    let named = crate::tools::capture_workspace_root_at(root.path())
        .map_err(|_| "ambient writable directory is unavailable")?;
    if named
        .identity()
        .map_err(|_| "ambient directory identity is unavailable")?
        != root
            .identity()
            .map_err(|_| "ambient directory identity is unavailable")?
    {
        return Err("ambient writable directory no longer names its captured root");
    }
    let path = root.path();
    super::verify_current_owner_settings_disjoint(path)?;
    if let Some(paths) = super::current_ordinary_config_path() {
        let parsed = read_owner_trust_config(&paths)
            .map_err(|_| "owner project trust source is unavailable")?;
        if let Some(parsed) = parsed {
            for (trusted, trust) in &parsed.project_trust {
                if *trust == Some(true) {
                    super::verify_ambient_trusted_authority(path, trusted).map_err(|_| {
                        "ambient writable directory overlaps trusted policy authority"
                    })?;
                }
            }
        }
    }
    Ok(())
}

/// Shared host effect admission. Use the same validated ordinary owner trust
/// settings as the command rule loader, not task/project-supplied settings.
pub(crate) fn verify_writable_workspace_owner_authority(
    workspace: &crate::tools::WorkspaceRoot,
) -> Result<(), &'static str> {
    verify_writable_workspace_owner_authority_with_native_metadata(workspace, false)
}

/// Windows ACL backends protect existing metadata objects, not absent paths.
/// MXC emits a readonly path for missing metadata, but first-creation native
/// enforcement has not yet been qualified. No native writable process may
/// supply its own rule source for the exact owner-trusted workspace.
#[cfg(windows)]
pub(crate) fn verify_windows_native_writable_workspace_authority(
    workspace: &crate::tools::WorkspaceRoot,
) -> Result<(), &'static str> {
    verify_writable_workspace_owner_authority_with_native_metadata(workspace, true)
}

fn verify_writable_workspace_owner_authority_with_native_metadata(
    workspace: &crate::tools::WorkspaceRoot,
    require_existing_native_metadata: bool,
) -> Result<(), &'static str> {
    let named = crate::tools::capture_workspace_root_at(workspace.path())
        .map_err(|_| "writable workspace path is unavailable")?;
    if named
        .identity()
        .map_err(|_| "workspace identity is unavailable")?
        != workspace
            .identity()
            .map_err(|_| "workspace identity is unavailable")?
    {
        return Err("writable workspace path no longer names the captured workspace");
    }
    let workspace = workspace.path();
    super::verify_current_owner_settings_disjoint(workspace)?;
    if let Some(paths) = super::current_ordinary_config_path() {
        let parsed = read_owner_trust_config(&paths)
            .map_err(|_| "owner project trust source is unavailable")?;
        if let Some(parsed) = parsed {
            verify_trusted_roots_for_writable_workspace(&parsed, workspace)
                .map_err(|_| "a separately trusted project overlaps the writable task workspace")?;
            if require_existing_native_metadata {
                verify_trusted_windows_metadata_root(&parsed, workspace).map_err(|_| {
                    "Windows native workspace-write requires an existing direct .codex directory in the owner-trusted workspace; create it as the owner or select ReadOnly"
                })?;
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_trusted_windows_metadata_root(
    parsed: &ParsedConfig,
    workspace: &Path,
) -> io::Result<()> {
    let workspace = fs::canonicalize(workspace)?;
    for (configured_path, trusted) in &parsed.project_trust {
        if *trusted != Some(true) {
            continue;
        }
        let configured_path = match fs::canonicalize(configured_path) {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if same_native_path(&workspace, &configured_path) {
            // Do not create filesystem objects on the owner's behalf. The
            // owner must supply a real non-reparse metadata directory before
            // legacy ACL-based or unqualified MXC first-creation execution.
            let metadata = fs::symlink_metadata(workspace.join(".codex"))?;
            if !metadata.is_dir() || is_link(&metadata) {
                return Err(io::Error::other(
                    "owner-trusted workspace metadata is not a direct directory",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn same_native_path(left: &Path, right: &Path) -> bool {
    left.to_string_lossy()
        .eq_ignore_ascii_case(&right.to_string_lossy())
}

#[cfg(not(windows))]
pub(crate) fn same_native_path(left: &Path, right: &Path) -> bool {
    left == right
}
