//! Codex-derived Linux Bubblewrap launcher for general `exec_command` requests.
//!
//! The filesystem and seccomp translation follows OpenAI Codex
//! `codex-rs/linux-sandbox` at commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`
//! (Apache-2.0). Rejentt keeps TaskSession authorization and process supervision in its own
//! runtime. This launcher intentionally does not select the fixed offline Cargo profile and does
//! not require systemd, cgroups, or Landlock.

use crate::bubblewrap_runtime::{resolve_compatible_bubblewrap, ExecBubblewrapPolicy};
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, RawDir, Stat, StatxFlags};
use std::collections::HashMap;
use std::ffi::{CStr, OsStr, OsString};
use std::fs::File;
use std::io::{self, Seek, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

const WORKSPACE_FD: RawFd = 200;
const WORKSPACE_CWD_FD: RawFd = 207;
const SECCOMP_FD: RawFd = 203;
const STATUS_FD: RawFd = 209;
use crate::runner_contract::FIRST_PINNED_FD;
const BPF_INSTRUCTION_BYTES: usize = 8;
const MAX_BPF_INSTRUCTIONS: usize = 4096;
const MFD_CLOEXEC: libc::c_uint = 0x0001;
const MFD_ALLOW_SEALING: libc::c_uint = 0x0002;

/// Compatibility names for the shared filesystem/network policy passed to native backends.
pub type LinuxExecFilesystemAccess = crate::ExecFilesystemAccess;
pub type LinuxExecNetworkAccess = crate::ExecNetworkAccess;

/// One fully selected and workspace-pinned general command launch.
#[doc(hidden)]
pub struct LinuxExecCommandSpec {
    pub executable: OsString,
    pub arguments: Vec<OsString>,
    pub workspace_fd: File,
    pub working_directory_fd: Option<File>,
    /// Bubblewrap-owned startup and exit status channel.
    pub status_fd: File,
    pub working_directory: String,
    pub read_only_paths: Vec<LinuxExecReadOnlyPath>,
    pub filesystem: LinuxExecFilesystemAccess,
    pub network: LinuxExecNetworkAccess,
}

/// A workspace path captured as a stable filesystem object and mounted read-only.
#[doc(hidden)]
#[derive(Debug)]
pub struct LinuxExecReadOnlyPath {
    pub relative_path: PathBuf,
    pub source_fd: File,
}

/// Capture the workspace metadata paths and hardlink aliases that must remain read-only under
/// Workspace Write. Every discovered entry is pinned before its identity is accepted, and a
/// workspace that crosses a nested mount boundary is rejected because Bubblewrap's descriptor
/// bind is recursive.
///
/// This closes pathname replacement during the scan and detects existing descendant mounts. The
/// caller must still keep the captured workspace authority stable until Bubblewrap has completed
/// setup; this function does not create an atomic snapshot of a live writable workspace.
#[doc(hidden)]
pub fn capture_workspace_protections(
    root: &File,
    cancelled: &std::sync::atomic::AtomicBool,
) -> io::Result<(Vec<LinuxExecReadOnlyPath>, bool)> {
    const PROTECTED_NAMES: [&[u8]; 5] = [b".git", b".agents", b".codex", b".rejentt", b".aws"];

    let root_stamp = linux_exec_stamp(root)?;
    if root_stamp.kind() != FileType::Directory {
        return Err(invalid_workspace_entry("workspace root is not a directory"));
    }
    let root = directory_at(root, c".")?;
    root_stamp.check_same_object(&linux_exec_stamp(&root)?)?;
    let mut pending = vec![(PathBuf::new(), root_stamp)];
    let mut scanned_directories = Vec::new();
    let mut protected = Vec::new();
    let mut protects_workspace_metadata = false;
    let mut hardlinks: HashMap<(u64, u64), (u64, Vec<LinuxExecReadOnlyPath>)> = HashMap::new();

    while let Some((relative_directory, directory_stamp)) = pending.pop() {
        if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "workspace protection scan was cancelled",
            ));
        }
        let directory = open_workspace_directory(&root, &relative_directory)?;
        directory_stamp.check_same_object(&linux_exec_stamp(&directory)?)?;
        scanned_directories.push((relative_directory.clone(), directory_stamp));
        let scan = directory_at(&directory, c".")?;
        let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
        let mut entries = RawDir::new(&scan, &mut buffer);
        while let Some(entry) = entries.next() {
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "workspace protection scan was cancelled",
                ));
            }
            let entry = entry?;
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            let (source_fd, stamp) = pin_entry(&directory, name, entry.ino())?;
            if stamp.stat.st_ino != entry.ino() {
                return Err(invalid_workspace_entry(
                    "workspace directory entry changed during protection scan",
                ));
            }
            stamp.check_same_mount(&directory_stamp)?;
            let relative_path =
                relative_directory.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
            let kind = stamp.kind();
            if PROTECTED_NAMES
                .iter()
                .any(|protected| name.to_bytes() == *protected)
            {
                if kind == FileType::Symlink {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "workspace metadata path {} is a symlink",
                            relative_path.display()
                        ),
                    ));
                }
                if kind != FileType::Directory && kind != FileType::RegularFile {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "workspace metadata path {} is not a regular file or directory",
                            relative_path.display()
                        ),
                    ));
                }
                protected.push(LinuxExecReadOnlyPath {
                    relative_path,
                    source_fd,
                });
                protects_workspace_metadata = true;
                continue;
            }
            if kind == FileType::RegularFile && stamp.stat.st_nlink > 1 {
                let group = hardlinks
                    .entry((stamp.stat.st_dev, stamp.stat.st_ino))
                    .or_insert_with(|| (stamp.stat.st_nlink, Vec::new()));
                if group.0 != stamp.stat.st_nlink {
                    return Err(invalid_workspace_entry(
                        "workspace hardlink count changed during protection scan",
                    ));
                }
                group.1.push(LinuxExecReadOnlyPath {
                    relative_path,
                    source_fd,
                });
                continue;
            }
            if kind == FileType::Directory {
                let child = directory_at(&source_fd, c".")?;
                stamp.check_same_object(&linux_exec_stamp(&child)?)?;
                pending.push((relative_path, stamp));
            }
        }
        directory_stamp.check_same_object(&linux_exec_stamp(&directory)?)?;
    }

    for (relative_path, stamp) in &scanned_directories {
        let directory = open_workspace_directory(&root, relative_path)?;
        stamp.check_same_object(&linux_exec_stamp(&directory)?)?;
    }
    for ((device, inode), (link_count, aliases)) in &hardlinks {
        for alias in aliases {
            let current = linux_exec_stamp(&alias.source_fd)?;
            if current.stat.st_dev != *device
                || current.stat.st_ino != *inode
                || current.stat.st_nlink != *link_count
            {
                return Err(invalid_workspace_entry(
                    "workspace hardlink group changed during protection scan",
                ));
            }
        }
    }
    for (link_count, aliases) in hardlinks.into_values() {
        if u128::from(link_count) > aliases.len() as u128 {
            protected.extend(aliases);
        }
    }
    protected.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    Ok((protected, protects_workspace_metadata))
}

#[derive(Clone, Copy)]
struct LinuxExecStamp {
    stat: Stat,
    mount_id: u64,
}

impl LinuxExecStamp {
    fn kind(&self) -> FileType {
        FileType::from_raw_mode(self.stat.st_mode)
    }

    fn check_same_object(&self, actual: &Self) -> io::Result<()> {
        let (expected, actual_stat) = (&self.stat, &actual.stat);
        if self.mount_id == actual.mount_id
            && expected.st_dev == actual_stat.st_dev
            && expected.st_ino == actual_stat.st_ino
            && expected.st_mode == actual_stat.st_mode
            && expected.st_nlink == actual_stat.st_nlink
            && expected.st_uid == actual_stat.st_uid
            && expected.st_gid == actual_stat.st_gid
            && expected.st_size == actual_stat.st_size
            && expected.st_mtime == actual_stat.st_mtime
            && expected.st_mtime_nsec == actual_stat.st_mtime_nsec
            && expected.st_ctime == actual_stat.st_ctime
            && expected.st_ctime_nsec == actual_stat.st_ctime_nsec
        {
            Ok(())
        } else {
            Err(invalid_workspace_entry(
                "workspace entry changed during protection scan",
            ))
        }
    }

    fn check_same_mount(&self, parent: &Self) -> io::Result<()> {
        if self.mount_id == parent.mount_id && self.stat.st_dev == parent.stat.st_dev {
            Ok(())
        } else {
            Err(invalid_workspace_entry(
                "workspace protection scan crosses a nested mount boundary",
            ))
        }
    }
}

fn linux_exec_stamp(file: &File) -> io::Result<LinuxExecStamp> {
    let stat = fs::fstat(file)?;
    let identity = fs::statx(file, c"", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)?;
    if identity.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err(invalid_workspace_entry(
            "workspace protection scan cannot verify mount identity",
        ));
    }
    Ok(LinuxExecStamp {
        stat,
        mount_id: identity.stx_mnt_id,
    })
}

fn directory_at(directory: &File, path: &CStr) -> io::Result<File> {
    Ok(File::from(fs::openat(
        directory,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?))
}

fn open_workspace_directory(root: &File, relative_path: &Path) -> io::Result<File> {
    let mut directory = directory_at(root, c".")?;
    for component in relative_path.components() {
        let Component::Normal(name) = component else {
            return Err(invalid_workspace_entry(
                "workspace directory path is not a normal relative path",
            ));
        };
        let name = std::ffi::CString::new(name.as_bytes()).map_err(|_| {
            invalid_workspace_entry("workspace directory name contains a null byte")
        })?;
        directory = directory_at(&directory, &name)?;
    }
    Ok(directory)
}

fn pin_entry(
    directory: &File,
    name: &CStr,
    expected_ino: u64,
) -> io::Result<(File, LinuxExecStamp)> {
    let file = File::from(fs::openat(
        directory,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let stamp = linux_exec_stamp(&file)?;
    if stamp.stat.st_ino != expected_ino {
        return Err(invalid_workspace_entry(
            "workspace directory entry changed during protection scan",
        ));
    }
    Ok((file, stamp))
}

fn invalid_workspace_entry(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// Build a Linux Bubblewrap command from a literal inner argv and captured workspace handles.
///
/// `working_directory` is a validated workspace-relative path (`.` for the root). For a nested
/// directory, `working_directory_fd` must pin that directory independently of its pathname.
/// `read_only_paths` contains existing workspace-relative paths and pinned descriptors that must
/// remain read-only under Workspace Write. The only host executable selected by PATH is the trusted Bubblewrap
/// binary.
///
/// # Errors
///
/// Returns an error when the host Bubblewrap executable is unavailable/untrusted, a descriptor
/// cannot be pinned, the profile inputs are malformed, or the Linux syscall filter cannot be
/// compiled. Callers must fail closed on every error.
#[doc(hidden)]
pub fn build_linux_exec_command(spec: LinuxExecCommandSpec) -> io::Result<Command> {
    build_linux_exec_command_with_route(spec, None)
}

struct ExplicitRouteLaunch {
    pin: crate::runner_pin::SandboxRunnerPin,
    inner: crate::explicit_proxy_route::InnerRoute,
    socks: Option<crate::explicit_proxy_route::InnerRoute>,
    parent_namespace: (u64, u64),
}

fn build_linux_exec_command_with_route(
    spec: LinuxExecCommandSpec,
    route: Option<ExplicitRouteLaunch>,
) -> io::Result<Command> {
    let workspace_root =
        std::fs::read_link(format!("/proc/self/fd/{}", spec.workspace_fd.as_raw_fd()))?;
    if !workspace_root.is_absolute() {
        return Err(invalid_workspace_entry(
            "captured workspace descriptor has no absolute host path",
        ));
    }
    let read_only_paths = spec
        .read_only_paths
        .iter()
        .map(|path| path.relative_path.clone())
        .collect::<Vec<_>>();
    let policy = ExecBubblewrapPolicy {
        workspace_root: &workspace_root,
        filesystem: spec.filesystem,
        read_only_paths: &read_only_paths,
    };
    let bwrap = resolve_compatible_bubblewrap(Some(policy))?;
    let mut command = build_linux_exec_command_with_path_and_route(&bwrap.program, spec, route)?;
    if let Some(pinned_file) = bwrap.pinned_file {
        // Keep the verified, sealed memfd alive until exec resolves /proc/self/fd/N. The
        // descriptor is marked close-on-exec by the normal fixed descriptor setup below.
        unsafe {
            command.pre_exec(move || {
                let _pinned_descriptor = pinned_file.as_raw_fd();
                Ok(())
            });
        }
    }
    Ok(command)
}

#[cfg(test)]
fn build_linux_exec_command_with_path(
    bwrap: &Path,
    spec: LinuxExecCommandSpec,
) -> io::Result<Command> {
    build_linux_exec_command_with_path_and_route(bwrap, spec, None)
}

fn build_linux_exec_command_with_path_and_route(
    bwrap: &Path,
    spec: LinuxExecCommandSpec,
    route: Option<ExplicitRouteLaunch>,
) -> io::Result<Command> {
    use crate::runner_contract::{RUNNER_MOUNT_FD, RUNNER_MOUNT_PATH};
    use crate::runner_protocol::{NETWORK_HANDOFF_FD, SOCKS_HANDOFF_FD};
    use std::os::unix::fs::MetadataExt;
    let LinuxExecCommandSpec {
        executable,
        arguments,
        workspace_fd,
        working_directory_fd,
        status_fd,
        working_directory,
        read_only_paths,
        filesystem,
        network,
    } = spec;
    let executable = OsStr::new(&executable);
    validate_workspace_relative_path(&working_directory)?;
    if (working_directory == ".") != working_directory_fd.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace cwd descriptor does not match the selected cwd",
        ));
    }
    for protected_path in &read_only_paths {
        validate_workspace_path(&protected_path.relative_path)?;
    }
    if route.as_ref().is_some_and(|route| {
        if route.socks.is_some() {
            !cfg!(feature = "managed-proxy-transport")
        } else {
            !cfg!(feature = "explicit-proxy-host-fixture")
        }
    }) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native proxy transport is not enabled",
        ));
    }
    if route.is_some() && network != LinuxExecNetworkAccess::Restricted {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "proxy route requires restricted network policy",
        ));
    }
    // The trusted inner helper needs network socket syscalls for verification and the
    // private listener setup. It installs the stricter explicit filter before literal exec.
    // Normal Restricted and Enabled paths are unchanged.
    let filter = crate::seccomp::compile_general_exec_filter(
        network == LinuxExecNetworkAccess::Restricted && route.is_none(),
        filesystem == LinuxExecFilesystemAccess::WorkspaceWrite,
    )?;
    let pinned_route = route
        .map(|route| -> io::Result<_> {
            let metadata = route.pin.executable().metadata()?;
            let pin =
                duplicate_fd_at_or_above(route.pin.executable().as_raw_fd(), FIRST_PINNED_FD)?;
            let control = route.inner.into_control();
            let control = duplicate_fd_at_or_above(control.as_raw_fd(), FIRST_PINNED_FD)?;
            let socks = route
                .socks
                .map(|inner| {
                    let stream = inner.into_control();
                    duplicate_fd_at_or_above(stream.as_raw_fd(), FIRST_PINNED_FD)
                })
                .transpose()?;
            Ok((
                pin,
                control,
                socks,
                route.parent_namespace,
                (metadata.dev(), metadata.ino()),
            ))
        })
        .transpose()?;
    let filter_fd = sealed_filter_fd(&filter)?;
    let pinned_workspace = duplicate_fd_at_or_above(workspace_fd.as_raw_fd(), FIRST_PINNED_FD)?;
    let pinned_cwd = working_directory_fd
        .as_ref()
        .map(|file| duplicate_fd_at_or_above(file.as_raw_fd(), FIRST_PINNED_FD))
        .transpose()?;
    let pinned_filter = duplicate_fd_at_or_above(filter_fd.as_raw_fd(), FIRST_PINNED_FD)?;
    let pinned_status = duplicate_fd_at_or_above(status_fd.as_raw_fd(), FIRST_PINNED_FD)?;
    let pinned_read_only_paths = read_only_paths
        .iter()
        .map(|protected_path| {
            duplicate_fd_at_or_above(protected_path.source_fd.as_raw_fd(), FIRST_PINNED_FD)
                .map(|descriptor| (protected_path.relative_path.clone(), descriptor))
        })
        .collect::<io::Result<Vec<_>>>()?;

    let mut command = Command::new(bwrap);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .arg("--as-pid-1")
        .arg("--new-session")
        .arg("--die-with-parent")
        .arg("--unshare-user")
        .arg("--unshare-pid")
        .arg("--unshare-ipc");
    if network == LinuxExecNetworkAccess::Restricted {
        command.arg("--unshare-net");
    }
    command
        .args(["--cap-drop", "ALL"])
        // Keep host credentials, user data and runtime sockets out of the sandbox. Codex's
        // pinned profile uses a read-only host-root mount; Rejentt's credential privacy contract
        // requires a curated read-only runtime instead.
        .args(["--tmpfs", "/"]);
    for path in ["/usr", "/bin", "/sbin", "/lib", "/lib64"] {
        if Path::new(path).exists() {
            command
                .arg("--dir")
                .arg(path)
                .args(["--ro-bind", path, path]);
        }
    }
    command
        .args(["--dir", "/etc"])
        .args(["--dev", "/dev"])
        .args(["--proc", "/proc"])
        .args(["--tmpfs", "/tmp"])
        .args(["--dir", "/tmp/home"])
        .args(["--dir", "/workspace"]);
    for path in [
        "/etc/passwd",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/localtime",
        "/etc/ld.so.cache",
        "/etc/alternatives",
        "/etc/ssl/certs",
        "/etc/pki/tls/certs",
    ] {
        if Path::new(path).exists() {
            if path.starts_with("/etc/ssl/") {
                command.args(["--dir", "/etc/ssl"]);
            } else if path.starts_with("/etc/pki/tls/") {
                command
                    .args(["--dir", "/etc/pki"])
                    .args(["--dir", "/etc/pki/tls"]);
            }
            command.args(["--ro-bind", path, path]);
        }
    }
    let workspace_fd = WORKSPACE_FD.to_string();
    let workspace_option = match filesystem {
        LinuxExecFilesystemAccess::ReadOnly => "--ro-bind-fd",
        LinuxExecFilesystemAccess::WorkspaceWrite => "--bind-fd",
    };
    command.args([workspace_option, &workspace_fd, "/workspace"]);
    if let Some(pinned_cwd) = pinned_cwd.as_ref() {
        let cwd_fd = WORKSPACE_CWD_FD.to_string();
        let cwd_target = format!("/workspace/{working_directory}");
        command.args([workspace_option, &cwd_fd, &cwd_target]);
        // Keep the command's cwd anchored to the captured directory even if its path is replaced
        // between TaskSession validation and Bubblewrap setup.
        let _ = pinned_cwd;
    }
    if filesystem == LinuxExecFilesystemAccess::WorkspaceWrite {
        for (path, descriptor) in &pinned_read_only_paths {
            let metadata_path = Path::new("/workspace").join(path);
            command
                .arg("--ro-bind-fd")
                .arg(descriptor.as_raw_fd().to_string())
                .arg(metadata_path.as_os_str());
        }
    }
    if pinned_route.is_some() {
        command
            .args(["--dir", "/run"])
            .arg("--ro-bind-fd")
            .arg(RUNNER_MOUNT_FD.to_string())
            .arg(RUNNER_MOUNT_PATH);
    }
    let sandbox_cwd = if working_directory == "." {
        "/workspace".to_owned()
    } else {
        format!("/workspace/{working_directory}")
    };
    let seccomp_fd = SECCOMP_FD.to_string();
    let status_fd = STATUS_FD.to_string();
    command
        .args(["--chdir", &sandbox_cwd])
        .arg("--clearenv")
        .args(["--setenv", "PATH", "/usr/bin:/bin"])
        .args(["--setenv", "HOME", "/tmp/home"])
        .args(["--setenv", "TMPDIR", "/tmp"])
        .args(["--setenv", "LANG", "C"])
        .args(["--setenv", "PWD", &sandbox_cwd])
        .args(["--json-status-fd", &status_fd])
        .args(["--seccomp", &seccomp_fd])
        .arg("--");
    if let Some((_, _, socks, (net_dev, net_ino), (runner_dev, runner_ino))) = &pinned_route {
        command
            .arg(RUNNER_MOUNT_PATH)
            .arg(if socks.is_some() {
                "--rejentt-managed-proxy-inner-v1"
            } else {
                "--rejentt-explicit-proxy-inner-fixture-v1"
            })
            .arg(format!("{net_dev}:{net_ino}"))
            .arg(format!("{runner_dev}:{runner_ino}"))
            .arg(if filesystem == LinuxExecFilesystemAccess::WorkspaceWrite {
                "workspace-write"
            } else {
                "read-only"
            });
        if socks.is_some() {
            command.arg("2"); // exact host-generated protocol count
        }
        command.arg("--");
    }
    command.arg(executable).args(arguments);

    // Keep source descriptors out of the child namespace and install only the fixed Bubblewrap
    // descriptor contract. close_range and dup2 are async-signal-safe; owned source descriptors
    // stay alive until exec has completed.
    unsafe {
        command.pre_exec(move || {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::dup2(pinned_workspace.as_raw_fd(), WORKSPACE_FD) < 0
                || libc::dup2(pinned_filter.as_raw_fd(), SECCOMP_FD) < 0
                || libc::dup2(pinned_status.as_raw_fd(), STATUS_FD) < 0
            {
                return Err(io::Error::last_os_error());
            }
            if let Some((runner, control, socks, _, _)) = pinned_route.as_ref() {
                if libc::dup2(runner.as_raw_fd(), RUNNER_MOUNT_FD) < 0
                    || libc::dup2(control.as_raw_fd(), NETWORK_HANDOFF_FD) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if let Some(socks) = socks {
                    if libc::dup2(socks.as_raw_fd(), SOCKS_HANDOFF_FD) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
            }
            for (_, descriptor) in &pinned_read_only_paths {
                if libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if let Some(pinned_cwd) = pinned_cwd.as_ref() {
                if libc::dup2(pinned_cwd.as_raw_fd(), WORKSPACE_CWD_FD) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(command)
}

/// Strict native fixture preparation. There is no model/tool route selector.
/// The endpoint is taken from an owned actual host listener, not an env value or
/// command argument. The caller must own the returned host side until completion.
#[cfg(feature = "explicit-proxy-host-fixture")]
#[doc(hidden)]
pub fn build_linux_explicit_proxy_fixture(
    spec: LinuxExecCommandSpec,
    endpoint: &std::net::TcpListener,
) -> io::Result<(Command, ExplicitProxyFixtureHost)> {
    use std::os::unix::fs::MetadataExt;
    let endpoint = endpoint.local_addr()?;
    let (host, inner) = crate::explicit_proxy_route::prepare_routes(
        [endpoint],
        &std::collections::BTreeSet::from([endpoint]),
    )?
    .pop()
    .ok_or_else(|| io::Error::other("missing explicit route"))?;
    let pin = crate::runner_pin::SandboxRunnerPin::resolve_sibling()?;
    let ns = std::fs::metadata("/proc/self/ns/net")?;
    let command = build_linux_exec_command_with_route(
        spec,
        Some(ExplicitRouteLaunch {
            pin,
            inner,
            socks: None,
            parent_namespace: (ns.dev(), ns.ino()),
        }),
    )?;
    Ok((command, ExplicitProxyFixtureHost(host)))
}

/// The test supervisor alone owns the route into the verified inner namespace.
#[cfg(feature = "explicit-proxy-host-fixture")]
#[doc(hidden)]
pub struct ExplicitProxyFixtureHost(crate::explicit_proxy_route::HostRoute);

#[cfg(feature = "explicit-proxy-host-fixture")]
impl ExplicitProxyFixtureHost {
    pub fn receive(self) -> io::Result<(std::net::SocketAddr, std::net::TcpListener)> {
        self.0.receive()
    }
}

/// Two actual host-owned managed proxy endpoints in a restricted native launch.
/// The HTTP and SOCKS endpoint
/// identity must be selected by the scoped proxy plan, not payload arguments.
#[cfg(feature = "managed-proxy-transport")]
#[doc(hidden)]
pub fn build_linux_managed_proxy(
    spec: LinuxExecCommandSpec,
    http: std::net::SocketAddr,
    socks: std::net::SocketAddr,
) -> io::Result<(Command, ManagedProxyHost)> {
    use std::os::unix::fs::MetadataExt;
    if http == socks {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "managed HTTP and SOCKS endpoints must be distinct",
        ));
    }
    let authorized = std::collections::BTreeSet::from([http, socks]);
    let pair = |endpoint| {
        crate::explicit_proxy_route::prepare_routes([endpoint], &authorized)?
            .pop()
            .ok_or_else(|| io::Error::other("missing managed route"))
    };
    let (http_host, inner) = pair(http)?;
    let (socks_host, socks) = pair(socks)?;
    let pin = crate::runner_pin::SandboxRunnerPin::resolve_managed_sibling(&spec.workspace_fd)?;
    let runner_path =
        std::fs::read_link(format!("/proc/self/fd/{}", pin.executable().as_raw_fd()))?;
    let ns = std::fs::metadata("/proc/self/ns/net")?;
    let command = build_linux_exec_command_with_route(
        spec,
        Some(ExplicitRouteLaunch {
            pin,
            inner,
            socks: Some(socks),
            parent_namespace: (ns.dev(), ns.ino()),
        }),
    )?;
    Ok((
        command,
        ManagedProxyHost {
            routes: [http_host, socks_host],
            runner_path,
        },
    ))
}

#[cfg(feature = "managed-proxy-transport")]
#[doc(hidden)]
pub struct ManagedProxyHost {
    routes: [crate::explicit_proxy_route::HostRoute; 2],
    runner_path: std::path::PathBuf,
}

#[cfg(feature = "managed-proxy-transport")]
#[doc(hidden)]
pub struct ManagedProxyReady([crate::explicit_proxy_route::PendingHostReady; 2]);

/// A supervisor can interrupt both bootstrap receives without waiting for
/// their socket timeouts. Drop this duplicate before sending READY: the
/// trusted inner helper must observe EOF on the original private channel.
#[cfg(feature = "managed-proxy-transport")]
#[doc(hidden)]
pub struct ManagedProxyCancel([std::os::unix::net::UnixStream; 2]);

#[cfg(feature = "managed-proxy-transport")]
impl ManagedProxyCancel {
    pub fn cancel(self) {
        for control in self.0 {
            let _ = control.shutdown(std::net::Shutdown::Both);
        }
    }
}

#[cfg(feature = "managed-proxy-transport")]
impl ManagedProxyHost {
    /// Exact opened helper's path, for host workspace mount-alias checks
    /// before this private transport is handed to the process supervisor.
    pub fn runner_path(&self) -> &std::path::Path {
        &self.runner_path
    }

    pub fn cancellation_handle(&self) -> io::Result<ManagedProxyCancel> {
        Ok(ManagedProxyCancel([
            self.routes[0].clone_control()?,
            self.routes[1].clone_control()?,
        ]))
    }

    /// Receive both authenticated listeners before sending either READY.
    pub fn receive(
        self,
    ) -> io::Result<(
        std::collections::BTreeMap<std::net::SocketAddr, std::net::TcpListener>,
        ManagedProxyReady,
    )> {
        let [http, socks] = self.routes;
        let (http_endpoint, http_listener, http_ready) = http.receive_pending()?;
        let (socks_endpoint, socks_listener, socks_ready) = socks.receive_pending()?;
        Ok((
            std::collections::BTreeMap::from([
                (http_endpoint, http_listener),
                (socks_endpoint, socks_listener),
            ]),
            ManagedProxyReady([http_ready, socks_ready]),
        ))
    }
}

#[cfg(feature = "managed-proxy-transport")]
impl ManagedProxyReady {
    /// Call only after the host-owned bridge accepts and owns the complete set.
    pub fn acknowledge(self) -> io::Result<()> {
        let [http, socks] = self.0;
        http.acknowledge()?;
        socks.acknowledge()?;
        Ok(())
    }
}

fn validate_workspace_relative_path(value: &str) -> io::Result<()> {
    if value.contains('\0') || value.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace paths may not contain NUL or control characters",
        ));
    }
    validate_workspace_path(Path::new(value))
}

fn validate_workspace_path(path: &Path) -> io::Result<()> {
    if path == Path::new(".") {
        return Ok(());
    }
    let valid = !path.as_os_str().is_empty()
        && !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
        && path.components().next().is_some();
    if !valid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace paths must be relative and contain no parent or root components",
        ));
    }
    Ok(())
}

fn sealed_filter_fd(filter: &[u8]) -> io::Result<OwnedFd> {
    if filter.is_empty()
        || !filter.len().is_multiple_of(BPF_INSTRUCTION_BYTES)
        || filter.len() / BPF_INSTRUCTION_BYTES > MAX_BPF_INSTRUCTIONS
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "compiled syscall filter has an invalid byte length",
        ));
    }
    let name = b"rejentt-general-exec-seccomp\0";
    let raw_fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            name.as_ptr().cast::<libc::c_char>(),
            MFD_CLOEXEC | MFD_ALLOW_SEALING,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { File::from_raw_fd(raw_fd as RawFd) };
    file.write_all(filter)?;
    file.rewind()?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file.into())
}

fn duplicate_fd_at_or_above(fd: RawFd, minimum: RawFd) -> io::Result<OwnedFd> {
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, minimum) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

#[cfg(test)]
mod tests {
    use super::{
        build_linux_exec_command_with_path, capture_workspace_protections,
        validate_workspace_relative_path, LinuxExecCommandSpec, LinuxExecFilesystemAccess,
        LinuxExecNetworkAccess,
    };
    use std::fs::{self, File};
    use std::path::Path;
    use uuid::Uuid;

    #[test]
    fn workspace_path_rejects_escape_and_absolute_paths() {
        for path in ["../outside", "a/../../outside", "/tmp/outside", ""] {
            assert!(validate_workspace_relative_path(path).is_err(), "{path:?}");
        }
        assert!(validate_workspace_relative_path(".").is_ok());
        assert!(validate_workspace_relative_path("crates/member").is_ok());
    }

    #[test]
    fn workspace_protection_scan_rejects_an_entry_on_a_different_mount() {
        let temporary =
            std::env::temp_dir().join(format!("rejentt-linux-exec-mount-id-{}", Uuid::new_v4()));
        fs::create_dir_all(&temporary).unwrap();
        let directory = File::open(&temporary).unwrap();
        let root = super::linux_exec_stamp(&directory).unwrap();
        let mut mounted_child = root;
        mounted_child.mount_id = mounted_child.mount_id.wrapping_add(1);

        let error = mounted_child.check_same_mount(&root).unwrap_err();
        assert!(error
            .to_string()
            .contains("crosses a nested mount boundary"));
        fs::remove_dir_all(temporary).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn workspace_protection_scan_keeps_descriptor_use_bounded() {
        const ROOT_ENV: &str = "REJENTT_LINUX_SCAN_LOW_NOFILE_ROOT";
        if let Some(root) = std::env::var_os(ROOT_ENV) {
            let root = File::open(root).expect("open low-descriptor workspace");
            let (protected, protects_metadata) =
                capture_workspace_protections(&root, &std::sync::atomic::AtomicBool::new(false))
                    .expect("scan a wide workspace within a small fd budget");
            assert!(protected.is_empty());
            assert!(!protects_metadata);
            return;
        }

        let temporary =
            std::env::temp_dir().join(format!("rejentt-linux-exec-low-nofile-{}", Uuid::new_v4()));
        fs::create_dir(&temporary).unwrap();
        for index in 0..256 {
            fs::create_dir(temporary.join(format!("directory-{index}"))).unwrap();
        }

        let mut command = std::process::Command::new(
            std::env::current_exe().expect("locate the unit test binary"),
        );
        command
            .arg("--exact")
            .arg("linux_exec::tests::workspace_protection_scan_keeps_descriptor_use_bounded")
            .arg("--nocapture")
            .env(ROOT_ENV, &temporary);
        use std::os::unix::process::CommandExt;
        unsafe {
            command.pre_exec(|| {
                let mut limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                limit.rlim_cur = limit.rlim_max.min(48);
                if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let result = command.output().expect("run low-descriptor child test");
        let _ = fs::remove_dir_all(&temporary);
        assert!(
            result.status.success(),
            "low-descriptor workspace scan failed: {}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[cfg(feature = "explicit-proxy-host-fixture")]
    #[test]
    fn explicit_fixture_requires_restricted_and_mounts_only_pinned_runner_before_literal_argv() {
        use super::{build_linux_exec_command_with_path_and_route, ExplicitRouteLaunch};
        let create_route = || {
            let endpoint = "127.0.0.1:2345".parse().unwrap();
            let (_host, inner) = crate::explicit_proxy_route::prepare_routes(
                [endpoint],
                &std::collections::BTreeSet::from([endpoint]),
            )
            .unwrap()
            .pop()
            .unwrap();
            ExplicitRouteLaunch {
                pin: crate::runner_pin::SandboxRunnerPin::from_open_file(
                    File::open("/usr/bin/true").unwrap(),
                )
                .unwrap(),
                inner,
                socks: None,
                parent_namespace: (7, 8),
            }
        };
        let spec = |network| LinuxExecCommandSpec {
            executable: "/usr/bin/echo".into(),
            arguments: vec!["a; literal argument".into()],
            workspace_fd: File::open("/tmp").unwrap(),
            working_directory_fd: None,
            status_fd: File::open("/dev/null").unwrap(),
            working_directory: ".".into(),
            read_only_paths: vec![],
            filesystem: LinuxExecFilesystemAccess::ReadOnly,
            network,
        };
        assert_eq!(
            build_linux_exec_command_with_path_and_route(
                Path::new("/usr/bin/bwrap"),
                spec(LinuxExecNetworkAccess::Enabled),
                Some(create_route()),
            )
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        let command = build_linux_exec_command_with_path_and_route(
            Path::new("/usr/bin/bwrap"),
            spec(LinuxExecNetworkAccess::Restricted),
            Some(create_route()),
        )
        .unwrap();
        let args = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(args.iter().any(|arg| arg == "--unshare-net"));
        assert!(args
            .windows(3)
            .any(|args| args == ["--ro-bind-fd", "206", "/run/rejentt-sandbox-runner"]));
        assert!(args
            .windows(3)
            .any(|args| args == ["--setenv", "PWD", "/workspace"]));
        let payload = args.iter().position(|arg| arg == "--").unwrap();
        assert_eq!(
            &args[payload + 1..payload + 4],
            [
                "/run/rejentt-sandbox-runner",
                "--rejentt-explicit-proxy-inner-fixture-v1",
                "7:8"
            ]
        );
        assert_eq!(
            &args[args.len() - 3..],
            ["--", "/usr/bin/echo", "a; literal argument"]
        );
    }

    #[cfg(feature = "explicit-proxy-host-fixture")]
    #[test]
    fn managed_fixture_uses_separate_fixed_channels_and_exact_count() {
        use super::{build_linux_exec_command_with_path_and_route, ExplicitRouteLaunch};
        let http = "127.0.0.1:4321".parse().unwrap();
        let socks = "127.0.0.1:4322".parse().unwrap();
        let (hosts, mut inners): (Vec<_>, Vec<_>) = crate::explicit_proxy_route::prepare_routes(
            [http, socks],
            &std::collections::BTreeSet::from([http, socks]),
        )
        .unwrap()
        .into_iter()
        .unzip();
        let route = ExplicitRouteLaunch {
            pin: crate::runner_pin::SandboxRunnerPin::from_open_file(
                File::open("/usr/bin/true").unwrap(),
            )
            .unwrap(),
            socks: Some(inners.pop().unwrap()),
            inner: inners.pop().unwrap(),
            parent_namespace: (7, 8),
        };
        let spec = LinuxExecCommandSpec {
            executable: "/usr/bin/echo".into(),
            arguments: vec!["literal;not shell".into()],
            workspace_fd: File::open("/tmp").unwrap(),
            working_directory_fd: None,
            status_fd: File::open("/dev/null").unwrap(),
            working_directory: ".".into(),
            read_only_paths: vec![],
            filesystem: LinuxExecFilesystemAccess::ReadOnly,
            network: LinuxExecNetworkAccess::Restricted,
        };
        let command = build_linux_exec_command_with_path_and_route(
            Path::new("/usr/bin/bwrap"),
            spec,
            Some(route),
        )
        .unwrap();
        let args = command
            .get_args()
            .map(|value| value.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let entry = args
            .iter()
            .position(|arg| arg == "--rejentt-managed-proxy-inner-v1")
            .unwrap();
        assert_eq!(args[entry + 4], "2");
        assert_eq!(
            &args[entry + 5..],
            ["--", "/usr/bin/echo", "literal;not shell"]
        );
        assert_eq!(crate::runner_protocol::NETWORK_HANDOFF_FD, 208);
        assert_eq!(crate::runner_protocol::SOCKS_HANDOFF_FD, 211);
        assert_eq!(super::FIRST_PINNED_FD, 212);
        drop(hosts);
    }

    #[test]
    fn bubblewrap_profiles_separate_workspace_and_network_authority_without_extra_managers() {
        let workspace = std::env::temp_dir().join(format!("rejentt-linux-exec-{}", Uuid::new_v4()));
        fs::create_dir_all(&workspace).unwrap();
        fs::write(workspace.join("linked-canary.txt"), b"canary").unwrap();
        for path in [
            ".git",
            ".agents",
            ".codex",
            ".rejentt",
            ".aws",
            "module/.git",
        ] {
            fs::create_dir_all(workspace.join(path)).unwrap();
        }
        let read_only = build_linux_exec_command_with_path(
            Path::new("/usr/bin/bwrap"),
            LinuxExecCommandSpec {
                executable: "/usr/bin/true".into(),
                arguments: vec![],
                workspace_fd: File::open(&workspace).unwrap(),
                working_directory_fd: None,
                status_fd: File::open("/dev/null").unwrap(),
                working_directory: ".".into(),
                read_only_paths: vec![],
                filesystem: LinuxExecFilesystemAccess::ReadOnly,
                network: LinuxExecNetworkAccess::Restricted,
            },
        )
        .unwrap();
        let read_only_args = read_only
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(read_only_args.iter().any(|arg| arg == "--as-pid-1"));
        assert!(read_only_args
            .windows(3)
            .any(|args| { args == ["--ro-bind-fd", "200", "/workspace"] }));
        assert!(read_only_args.iter().any(|arg| arg == "--unshare-net"));
        assert!(read_only_args.iter().any(|arg| arg == "--seccomp"));
        assert!(read_only_args.iter().any(|arg| arg == "--json-status-fd"));
        assert!(read_only_args
            .windows(3)
            .all(|args| args != ["--ro-bind", "/", "/"]));
        assert!(read_only_args
            .windows(3)
            .all(|args| args != ["--bind", "/", "/"]));
        assert!(read_only_args
            .windows(3)
            .all(|args| args != ["--ro-bind-try", "/", "/"]));
        assert!(!read_only_args.iter().any(|arg| {
            ["systemd", "cgroup", "landlock"]
                .iter()
                .any(|token| arg.contains(token))
        }));

        let workspace_write = build_linux_exec_command_with_path(
            Path::new("/usr/bin/bwrap"),
            LinuxExecCommandSpec {
                executable: "/usr/bin/true".into(),
                arguments: vec![],
                workspace_fd: File::open(&workspace).unwrap(),
                working_directory_fd: None,
                status_fd: File::open("/dev/null").unwrap(),
                working_directory: ".".into(),
                read_only_paths: [
                    ".git",
                    ".agents",
                    ".codex",
                    ".rejentt",
                    ".aws",
                    "module/.git",
                    "linked-canary.txt",
                ]
                .into_iter()
                .map(|path| super::LinuxExecReadOnlyPath {
                    relative_path: path.into(),
                    source_fd: File::open(workspace.join(path)).unwrap(),
                })
                .collect(),
                filesystem: LinuxExecFilesystemAccess::WorkspaceWrite,
                network: LinuxExecNetworkAccess::Enabled,
            },
        )
        .unwrap();
        let write_args = workspace_write
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(write_args
            .windows(3)
            .any(|args| args == ["--bind-fd", "200", "/workspace"]));
        assert!(!write_args.iter().any(|arg| arg == "--unshare-net"));
        assert!(write_args
            .windows(3)
            .any(|args| { args[0] == "--ro-bind-fd" && args[2] == "/workspace/.git" }));
        assert!(write_args
            .windows(3)
            .any(|args| { args[0] == "--ro-bind-fd" && args[2] == "/workspace/module/.git" }));
        assert!(write_args.windows(3).any(|args| {
            args[0] == "--ro-bind-fd" && args[2] == "/workspace/linked-canary.txt"
        }));
        assert!(write_args.iter().any(|arg| arg == "--seccomp"));
        drop(workspace_write);
        drop(read_only);
        fs::remove_dir_all(workspace).unwrap();
    }
}
