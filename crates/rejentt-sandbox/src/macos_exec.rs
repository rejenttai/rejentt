//! Codex-derived Seatbelt profile construction for general macOS `exec_command`.
//!
//! The policy defaults come from OpenAI Codex `codex-rs/sandboxing` at pinned commit
//! `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0). Rejentt owns the workspace,
//! temporary-directory and network selections, and the final task-scoped spawn authorization.

use crate::{ExecFilesystemAccess, ExecNetworkAccess};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::path::Path;

pub const MACOS_SEATBELT_EXECUTABLE: &str = "/usr/bin/sandbox-exec";
const SEATBELT_BASE_POLICY: &str = include_str!("macos/seatbelt_base_policy.sbpl");
const SEATBELT_NETWORK_POLICY: &str = include_str!("macos/seatbelt_network_policy.sbpl");
const SEATBELT_PLATFORM_DEFAULTS: &str =
    include_str!("macos/seatbelt_read_only_platform_defaults.sbpl");
const PROTECTED_METADATA_NAMES: [&str; 5] = [".git", ".agents", ".codex", ".rejentt", ".aws"];
const MAX_SEATBELT_PATH_BYTES: usize = 4096;

/// Build arguments for the pinned Codex-style `/usr/bin/sandbox-exec -p` backend.
///
/// Path values remain separate command arguments and are referenced in SBPL through named
/// parameters. The payload is launched through a constant in-profile shell trampoline that writes
/// one byte to `status_fd` before replacing itself with the payload. This marker lets the caller
/// distinguish a Seatbelt setup failure from a command that actually started.
#[doc(hidden)]
pub fn build_macos_exec_arguments(
    payload: impl IntoIterator<Item = OsString>,
    workspace: &Path,
    temp_directory: &Path,
    filesystem: ExecFilesystemAccess,
    network: ExecNetworkAccess,
    status_fd: i32,
) -> io::Result<Vec<OsString>> {
    build_macos_exec_arguments_with_protected_paths(
        payload,
        workspace,
        temp_directory,
        filesystem,
        network,
        status_fd,
        &[],
    )
}

/// Build Seatbelt arguments while excluding Rejentt-captured metadata and hardlink paths.
#[doc(hidden)]
pub fn build_macos_exec_arguments_with_protected_paths(
    payload: impl IntoIterator<Item = OsString>,
    workspace: &Path,
    temp_directory: &Path,
    filesystem: ExecFilesystemAccess,
    network: ExecNetworkAccess,
    status_fd: i32,
    protected_paths: &[std::path::PathBuf],
) -> io::Result<Vec<OsString>> {
    build_macos_exec_arguments_for_network(
        payload,
        workspace,
        temp_directory,
        filesystem,
        network,
        status_fd,
        protected_paths,
    )
}

fn build_macos_exec_arguments_for_network(
    payload: impl IntoIterator<Item = OsString>,
    workspace: &Path,
    temp_directory: &Path,
    filesystem: ExecFilesystemAccess,
    network: ExecNetworkAccess,
    status_fd: i32,
    protected_paths: &[std::path::PathBuf],
) -> io::Result<Vec<OsString>> {
    let workspace = checked_path_parameter("workspace", workspace)?;
    let temp_directory = checked_path_parameter("temporary directory", temp_directory)?;
    if status_fd < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Seatbelt startup status descriptor must be at least 3",
        ));
    }
    let payload: Vec<_> = payload.into_iter().collect();
    if payload.is_empty()
        || payload
            .iter()
            .any(|arg| arg.to_str().is_none_or(|s| s.contains('\0')))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Seatbelt payload must contain a valid UTF-8 executable and NUL-free arguments",
        ));
    }

    let protected_paths = protected_paths
        .iter()
        .map(|path| {
            let value = checked_path_parameter("protected workspace path", path)?;
            if !Path::new(&value).starts_with(&workspace) || value == workspace {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "protected workspace paths must be descendants of the workspace root",
                ));
            }
            Ok(value)
        })
        .collect::<io::Result<Vec<_>>>()?;
    let protected_ancestors = if filesystem == ExecFilesystemAccess::WorkspaceWrite {
        protected_paths
            .iter()
            .flat_map(|path| {
                Path::new(path)
                    .ancestors()
                    .skip(1)
                    .take_while(|ancestor| ancestor.starts_with(&workspace))
                    .map(|ancestor| ancestor.to_owned())
                    .collect::<Vec<_>>()
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };

    let mut arguments = vec![
        OsString::from("-p"),
        OsString::from(seatbelt_profile(
            filesystem,
            network,
            status_fd,
            protected_paths.len(),
            protected_ancestors.len(),
        )),
        OsString::from(format!("-DWORKSPACE={workspace}")),
        OsString::from(format!("-DTEMP_DIR={temp_directory}")),
    ];
    if filesystem == ExecFilesystemAccess::WorkspaceWrite {
        for (index, metadata) in PROTECTED_METADATA_NAMES.iter().enumerate() {
            arguments.push(OsString::from(format!(
                "-DPROTECTED_{index}={}",
                Path::new(&workspace).join(metadata).display()
            )));
        }
        for (index, path) in protected_paths.iter().enumerate() {
            arguments.push(OsString::from(format!("-DPROTECTED_PATH_{index}={path}")));
        }
        for (index, path) in protected_ancestors.iter().enumerate() {
            arguments.push(OsString::from(format!(
                "-DPROTECTED_ANCESTOR_{index}={path}"
            )));
        }
    }
    arguments.extend([
        OsString::from("--"),
        OsString::from("/bin/sh"),
        OsString::from("-c"),
        OsString::from(format!(
            "printf '\\001' >&{status_fd} || exit 125\nexec {status_fd}>&-\nexec \"$@\""
        )),
        OsString::from("rejentt-sandbox-payload"),
    ]);
    arguments.extend(payload);
    Ok(arguments)
}

fn checked_path_parameter(name: &str, path: &Path) -> io::Result<String> {
    let value = path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Seatbelt {name} path is not valid UTF-8"),
        )
    })?;
    if !path.is_absolute()
        || value.is_empty()
        || value.len() > MAX_SEATBELT_PATH_BYTES
        || value.chars().any(char::is_control)
        || path
            .components()
            .any(|component| component == std::path::Component::ParentDir)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Seatbelt {name} path is not an absolute bounded path"),
        ));
    }
    Ok(value.to_owned())
}

fn seatbelt_profile(
    filesystem: ExecFilesystemAccess,
    network: ExecNetworkAccess,
    status_fd: i32,
    protected_path_count: usize,
    protected_ancestor_count: usize,
) -> String {
    let mut sections = vec![
        SEATBELT_BASE_POLICY.to_owned(),
        SEATBELT_PLATFORM_DEFAULTS.to_owned(),
        "(allow file-read* (subpath \"/Applications\"))".to_owned(),
        "(allow file-write* (subpath (param \"TEMP_DIR\")))".to_owned(),
        "(allow file-read* (subpath (param \"TEMP_DIR\")))".to_owned(),
        format!("(allow file-write-data (literal \"/dev/fd/{status_fd}\"))"),
        SEATBELT_NETWORK_POLICY.to_owned(),
        "(allow file-read* (subpath (param \"WORKSPACE\")))".to_owned(),
    ];

    if filesystem == ExecFilesystemAccess::WorkspaceWrite {
        let metadata_exclusions = PROTECTED_METADATA_NAMES
            .iter()
            .enumerate()
            .map(|(index, _)| {
                format!(
                    "(require-not (literal (param \"PROTECTED_{index}\"))) \
                     (require-not (subpath (param \"PROTECTED_{index}\")))"
                )
            })
            .collect::<Vec<_>>();
        let path_exclusions = (0..protected_path_count)
            .map(|index| {
                format!(
                    "(require-not (literal (param \"PROTECTED_PATH_{index}\"))) \
                     (require-not (subpath (param \"PROTECTED_PATH_{index}\")))"
                )
            })
            .collect::<Vec<_>>();
        let exclusions = metadata_exclusions
            .into_iter()
            .chain(path_exclusions)
            .collect::<Vec<_>>()
            .join(" ");
        sections.push(format!(
            "(allow file-write* (require-all (subpath (param \"WORKSPACE\")) {exclusions}))"
        ));
        sections.push(
            "(deny file-write-unlink (require-all \
             (literal (param \"WORKSPACE\")) (vnode-type DIRECTORY)))"
                .to_owned(),
        );
    }

    // Codex explicitly denies these fcntls because they can mutate files through read-only fds.
    sections.push("(deny system-fcntl (fcntl-command 80 110))".to_owned());

    match network {
        ExecNetworkAccess::Enabled => {
            sections.push("(allow network-outbound)\n(allow network-inbound)".to_owned());
        }
        ExecNetworkAccess::Restricted => {}
    }
    sections.push("(deny mach-lookup (xpc-service-name-prefix \"\"))".to_owned());
    for index in 0..protected_ancestor_count {
        // A writable ancestor can otherwise be renamed to move its protected descendant
        // outside the path carveout. Match Codex's unlink denial for protected directories.
        sections.push(format!(
            "(deny file-write-unlink (require-all (vnode-type DIRECTORY) (literal (param \"PROTECTED_ANCESTOR_{index}\"))))"
        ));
    }
    sections.join("\n")
}
