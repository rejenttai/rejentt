//! Codex-derived Seatbelt profile construction for general macOS `exec_command`.
//!
//! The policy defaults come from OpenAI Codex `codex-rs/sandboxing` at pinned commit
//! `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0). Rejentt owns the workspace,
//! temporary-directory and network selections, and the final task-scoped spawn authorization.

use crate::{ExecFilesystemAccess, ExecNetworkAccess};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU16;
use std::path::Path;

pub const MACOS_SEATBELT_EXECUTABLE: &str = "/usr/bin/sandbox-exec";
const SEATBELT_BASE_POLICY: &str = include_str!("macos/seatbelt_base_policy.sbpl");
const SEATBELT_NETWORK_POLICY: &str = include_str!("macos/seatbelt_network_policy.sbpl");
const SEATBELT_PLATFORM_DEFAULTS: &str =
    include_str!("macos/seatbelt_read_only_platform_defaults.sbpl");
// Pinned Codex seatbelt.rs grants this narrow local TLS service only when
// managed proxy ports are available (not for a completely networkless profile).
const SEATBELT_MANAGED_TLS_TRUST_POLICY: &str =
    "(allow mach-lookup (global-name \"com.apple.TrustEvaluationAgent\"))";
const PROTECTED_METADATA_NAMES: [&str; 5] = [".git", ".agents", ".codex", ".rejentt", ".aws"];
const MAX_SEATBELT_PATH_BYTES: usize = 4096;

/// A staged, private Seatbelt route derived from host-owned listener addresses.
///
/// Adapted from pinned Codex `network-proxy/src/proxy.rs` (the
/// `ManagedNetworkSandboxContext::loopback_ports` projection) and
/// `sandboxing/src/seatbelt.rs::build_seatbelt_network_policy`. This is a
/// policy-building input, not an authorization grant. No request/environment
/// values can populate it through the runtime, and no production caller can
/// activate it before native qualification.
#[allow(dead_code)]
pub(crate) struct MacosManagedProxyRoute {
    ports: Vec<NonZeroU16>,
}

#[allow(dead_code)]
impl MacosManagedProxyRoute {
    pub(crate) fn from_host_listener_addresses(
        addresses: impl IntoIterator<Item = SocketAddr>,
    ) -> io::Result<Self> {
        let mut ports = BTreeSet::new();
        for address in addresses {
            if address.ip() != Ipv4Addr::LOCALHOST {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "managed Seatbelt proxy listener must be canonical IPv4 loopback",
                ));
            }
            let port = NonZeroU16::new(address.port()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "managed Seatbelt proxy listener must have a bound nonzero port",
                )
            })?;
            ports.insert(port);
        }
        if ports.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "managed Seatbelt proxy route requires at least one listener",
            ));
        }
        Ok(Self {
            ports: ports.into_iter().collect(),
        })
    }
}

enum SeatbeltNetwork<'a> {
    Direct(ExecNetworkAccess),
    #[allow(dead_code)]
    Managed(&'a MacosManagedProxyRoute),
}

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
        SeatbeltNetwork::Direct(network),
        status_fd,
        protected_paths,
    )
}

/// Build the staged managed proxy profile without activating the route.
/// A native host must independently establish the listener and authorization;
/// never select this builder from child-supplied proxy environment variables.
///
/// Kept crate-private and unused in production until native enforcement of
/// the exact listener-port rules is qualified.
#[allow(dead_code)]
pub(crate) fn build_macos_exec_arguments_for_managed_proxy(
    payload: impl IntoIterator<Item = OsString>,
    workspace: &Path,
    temp_directory: &Path,
    filesystem: ExecFilesystemAccess,
    route: &MacosManagedProxyRoute,
    status_fd: i32,
    protected_paths: &[std::path::PathBuf],
) -> io::Result<Vec<OsString>> {
    build_macos_exec_arguments_for_network(
        payload,
        workspace,
        temp_directory,
        filesystem,
        SeatbeltNetwork::Managed(route),
        status_fd,
        protected_paths,
    )
}

/// Qualification-only typed entrypoint; production Runtime has no selector.
/// The caller supplies the actual host-owned relay listener addresses, not
/// user or child environment values.
#[cfg(feature = "explicit-proxy-host-fixture")]
#[doc(hidden)]
pub fn build_macos_managed_proxy_fixture(
    payload: impl IntoIterator<Item = OsString>,
    workspace: &Path,
    temp_directory: &Path,
    filesystem: ExecFilesystemAccess,
    addresses: [SocketAddr; 2],
    status_fd: i32,
    protected_paths: &[std::path::PathBuf],
) -> io::Result<Vec<OsString>> {
    if addresses[0] == addresses[1]
        || addresses
            .iter()
            .any(|address| address.ip() != Ipv4Addr::LOCALHOST)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "macOS qualification requires two distinct IPv4 loopback relay listeners",
        ));
    }
    let route = MacosManagedProxyRoute::from_host_listener_addresses(addresses)?;
    build_macos_exec_arguments_for_managed_proxy(
        payload,
        workspace,
        temp_directory,
        filesystem,
        &route,
        status_fd,
        protected_paths,
    )
}

fn build_macos_exec_arguments_for_network(
    payload: impl IntoIterator<Item = OsString>,
    workspace: &Path,
    temp_directory: &Path,
    filesystem: ExecFilesystemAccess,
    network: SeatbeltNetwork<'_>,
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
    network: SeatbeltNetwork<'_>,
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
        SeatbeltNetwork::Direct(ExecNetworkAccess::Enabled) => {
            sections.push("(allow network-outbound)\n(allow network-inbound)".to_owned());
        }
        SeatbeltNetwork::Direct(ExecNetworkAccess::Restricted) => {}
        SeatbeltNetwork::Managed(route) => {
            // Pinned Codex uses `remote ip`, which native qualification showed
            // permits IPv6 TCP and UDP at the same port. The narrower `tcp4`
            // filter is used in Harn's macOS policy generator and real socket
            // fixture (58bbc227361b65bc02ecbd77a12a4ddf8254eb1e,
            // crates/harn-vm/src/stdlib/sandbox/macos.rs). It is only staged
            // for qualification here: Seatbelt's `localhost` can match other
            // local IPv4 addresses, not a literal 127.0.0.1 or an owned peer.
            // No general local binding, inbound or Unix socket grant is added.
            for port in &route.ports {
                sections.push(format!(
                    "(allow network-outbound (remote tcp4 \"localhost:{port}\"))"
                ));
            }
            sections.push(SEATBELT_MANAGED_TLS_TRUST_POLICY.to_owned());
        }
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
