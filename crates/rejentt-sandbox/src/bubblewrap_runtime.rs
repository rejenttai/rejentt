//! Bubblewrap selection for the Linux backend.
//!
//! The executable lookup and replacement checks are adapted from OpenAI Codex
//! `codex-rs/sandboxing/src/bwrap.rs` and `codex-rs/linux-sandbox/src/bundled_bwrap.rs` at commit
//! `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0). This Rejentt port
//! keeps the fixed profile, selects trusted system helpers first, and can launch the separately
//! packaged Codex-derived helper from a sealed memfd after checking its build-time SHA-256 pin.
//! Modified for Rejentt by separating helper selection from Codex permission types and preserving
//! fail-closed startup behavior.

use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const BWRAP_PROGRAM: &str = "bwrap";
const BUNDLED_BWRAP_PROGRAM: &str = "rejentt-bwrap";
const SYSTEM_PATHS: &[&str] = &["/usr/bin", "/bin"];
const MAX_BUNDLED_BWRAP_BYTES: u64 = 8 * 1024 * 1024;
const GENERAL_EXEC_BWRAP_FLAGS: &[&str] = &[
    "--as-pid-1",
    "--unshare-user",
    "--unshare-pid",
    "--unshare-ipc",
    "--unshare-net",
    "--cap-drop",
    "--ro-bind-fd",
    "--bind-fd",
    "--seccomp",
    "--json-status-fd",
];

#[derive(Debug)]
pub(super) struct ResolvedBubblewrap {
    pub(super) program: PathBuf,
    pub(super) pinned_file: Option<File>,
}

#[derive(Clone, Copy)]
pub(super) struct ExecBubblewrapPolicy<'a> {
    pub(super) workspace_root: &'a Path,
    pub(super) filesystem: crate::ExecFilesystemAccess,
    /// Workspace-relative paths that the selected profile binds read-only.
    pub(super) read_only_paths: &'a [PathBuf],
}

/// Select one trusted compatible helper for every Linux sandbox entry point. This follows the
/// pinned Codex system-first, bundled-second order and never returns an unconfined alternative.
pub(super) fn resolve_compatible_bubblewrap(
    policy: Option<ExecBubblewrapPolicy<'_>>,
) -> io::Result<ResolvedBubblewrap> {
    if std::env::var_os("REJENTT_FORCE_BUNDLED_BWRAP").as_deref() != Some(std::ffi::OsStr::new("1"))
    {
        let cwd = std::env::current_dir()?;
        for search_path in system_search_paths() {
            let Some(candidate) =
                find_trusted_executable_with_policy(BWRAP_PROGRAM, [search_path], &cwd, policy)
            else {
                continue;
            };
            if system_bubblewrap_supports_general_exec(&candidate) {
                return Ok(ResolvedBubblewrap {
                    program: candidate,
                    pinned_file: None,
                });
            }
        }
    }

    if let Some((file, path)) = open_bundled_bubblewrap()? {
        let pinned_file = seal_bundled_bubblewrap(&file, &path)?;
        let program = PathBuf::from(format!("/proc/self/fd/{}", pinned_file.as_raw_fd()));
        return Ok(ResolvedBubblewrap {
            program,
            pinned_file: Some(pinned_file),
        });
    }

    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no compatible trusted system Bubblewrap or verified Rejentt Bubblewrap helper was found",
    ))
}

fn open_bundled_bubblewrap() -> io::Result<Option<(File, PathBuf)>> {
    let executable = std::env::current_exe()?;
    let Some(directory) = executable.parent() else {
        return Ok(None);
    };
    let mut candidates = vec![directory.join(BUNDLED_BWRAP_PROGRAM)];
    if directory.file_name().is_some_and(|name| name == "deps") {
        if let Some(target_directory) = directory.parent() {
            candidates.push(target_directory.join(BUNDLED_BWRAP_PROGRAM));
        }
    }

    for candidate in candidates {
        if let Some(file) = open_bundled_bubblewrap_candidate(&candidate)? {
            return Ok(Some((file, candidate)));
        }
    }
    Ok(None)
}

fn open_bundled_bubblewrap_candidate(candidate: &Path) -> io::Result<Option<File>> {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        // Pinned Codex opens the candidate nonblocking before inspecting its
        // type. Do not let a FIFO in the installed helper path block the host.
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(candidate)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.len() > MAX_BUNDLED_BWRAP_BYTES
        || metadata.permissions().mode() & 0o111 == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bundled Bubblewrap is not a bounded executable file",
        ));
    }
    let mut magic = [0; 4];
    let mut check = file.try_clone()?;
    check.read_exact(&mut magic)?;
    if magic != *b"\x7fELF" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bundled Bubblewrap is not an ELF executable",
        ));
    }
    Ok(Some(file))
}

fn seal_bundled_bubblewrap(source: &File, path: &Path) -> io::Result<File> {
    let expected = expected_bubblewrap_sha256().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "bundled Bubblewrap has no build-time SHA-256 pin",
        )
    })?;
    let mut limit = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit64 writes the process's existing limit to a valid pointer.
    let limit = (unsafe { libc::getrlimit64(libc::RLIMIT_FSIZE, &mut limit) } == 0)
        .then_some(limit.rlim_cur);
    seal_bundled_bubblewrap_with_limit(source, path, expected, limit)
}

fn seal_bundled_bubblewrap_with_limit(
    source: &File,
    path: &Path,
    expected: [u8; 32],
    file_size_limit: Option<u64>,
) -> io::Result<File> {
    use rustix::fs::{fcntl_add_seals, memfd_create, Access, AtFlags, MemfdFlags, SealFlags, CWD};

    let size = source.metadata()?.len();
    if size > MAX_BUNDLED_BWRAP_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bundled Bubblewrap exceeds 8 MiB",
        ));
    }

    let source_path = format!("/proc/self/fd/{}", source.as_raw_fd());
    // Like pinned Codex, check effective execute permission on the exact source
    // inode before copying it into an executable memfd.
    rustix::fs::accessat(CWD, &source_path, Access::EXEC_OK, AtFlags::EACCESS)?;
    let mut bounded_source = File::open(&source_path)?.take(size);

    // Pinned Codex authenticates the source before reporting an insufficient
    // file-size limit; otherwise copying it could terminate the host via SIGXFSZ.
    if file_size_limit.is_none_or(|limit| size > limit) {
        verify_bubblewrap_digest(&mut bounded_source, expected, path)?;
        if bounded_source.limit() != 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bundled Bubblewrap exceeds the permitted file-size limit",
        ));
    }

    let flags = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
    let image_fd = match memfd_create("rejentt-bwrap", flags | MemfdFlags::EXEC) {
        Err(rustix::io::Errno::INVAL) => memfd_create("rejentt-bwrap", flags),
        result => result,
    }
    .map_err(io::Error::from)?;
    let mut image = File::from(image_fd);
    let copied = io::copy(&mut bounded_source, &mut image)?;
    if copied != size {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "bundled Bubblewrap changed while being copied",
        ));
    }
    fcntl_add_seals(
        &image,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )
    .map_err(io::Error::from)?;
    image.rewind()?;
    verify_bubblewrap_sha256(&mut image, expected, path)?;

    let readonly = File::open(format!("/proc/self/fd/{}", image.as_raw_fd()))?;
    let raw = readonly.as_raw_fd();
    let minimum = crate::runner_contract::FIRST_PINNED_FD;
    if raw >= minimum {
        return Ok(readonly);
    }
    // Both launchers dup2 fixed descriptors before exec. The executable is
    // addressed through /proc/self/fd, so pin it above those destinations to
    // preserve the verified inode until exec, independently of host FD usage.
    // SAFETY: F_DUPFD_CLOEXEC duplicates the valid read-only memfd.
    let duplicate = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, minimum) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fcntl returned a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(duplicate) })
}

fn expected_bubblewrap_sha256() -> Option<[u8; 32]> {
    let raw = option_env!("REJENTT_BWRAP_SHA256")?;
    if raw.len() != 64 {
        panic!("REJENTT_BWRAP_SHA256 must contain exactly 64 hexadecimal characters");
    }
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[index * 2..index * 2 + 2], 16)
            .unwrap_or_else(|error| panic!("invalid REJENTT_BWRAP_SHA256: {error}"));
    }
    Some(digest)
}

fn verify_bubblewrap_sha256(file: &mut File, expected: [u8; 32], path: &Path) -> io::Result<()> {
    file.rewind()?;
    verify_bubblewrap_digest(file, expected, path)
}

fn verify_bubblewrap_digest(
    file: &mut impl Read,
    expected: [u8; 32],
    path: &Path,
) -> io::Result<()> {
    let mut hasher = Sha256::new();
    let mut buffer = [0; 8192];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let actual: [u8; 32] = hasher.finalize().into();
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bundled Bubblewrap SHA-256 mismatch for {}", path.display()),
        ));
    }
    Ok(())
}

fn system_search_paths() -> Vec<PathBuf> {
    let mut search_paths = std::env::var_os("PATH")
        .as_deref()
        .map(std::env::split_paths)
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    for path in SYSTEM_PATHS {
        let path = PathBuf::from(path);
        if !search_paths.contains(&path) {
            search_paths.push(path);
        }
    }
    search_paths
}

fn system_bubblewrap_supports_general_exec(path: &Path) -> bool {
    let Ok(output) = std::process::Command::new(path)
        .arg("--help")
        .env_clear()
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let help = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    GENERAL_EXEC_BWRAP_FLAGS
        .iter()
        .all(|flag| help.contains(flag))
}

#[cfg(test)]
fn find_trusted_executable(
    program: &str,
    search_paths: impl IntoIterator<Item = PathBuf>,
    cwd: &Path,
) -> Option<PathBuf> {
    find_trusted_executable_with_policy(program, search_paths, cwd, None)
}

fn find_trusted_executable_with_policy(
    program: &str,
    search_paths: impl IntoIterator<Item = PathBuf>,
    cwd: &Path,
    policy: Option<ExecBubblewrapPolicy<'_>>,
) -> Option<PathBuf> {
    let cwd = std::fs::canonicalize(cwd).ok()?;
    let cwd_is_root = cwd.parent().is_none();

    search_paths.into_iter().find_map(|search_path| {
        let search_path = if search_path.is_absolute() {
            search_path
        } else {
            cwd.join(search_path)
        };
        let candidate = search_path.join(program);
        let resolved = std::fs::canonicalize(candidate).ok()?;
        let metadata = std::fs::metadata(&resolved).ok()?;
        if !metadata.is_file()
            || metadata.permissions().mode() & 0o111 == 0
            || (!cwd_is_root && resolved.starts_with(&cwd))
            || current_user_can_modify(&resolved).unwrap_or(true)
            || path_is_replaceable_with_policy(&search_path.join(program), policy)
            || path_is_replaceable_with_policy(&resolved, policy)
            || policy.is_some_and(|policy| {
                !filesystem_policy_trusts_helper(&search_path.join(program), policy)
                    || !filesystem_policy_trusts_helper(&resolved, policy)
            })
        {
            return None;
        }
        Some(resolved)
    })
}

fn filesystem_policy_trusts_helper(path: &Path, policy: ExecBubblewrapPolicy<'_>) -> bool {
    if policy.filesystem == crate::ExecFilesystemAccess::ReadOnly {
        return true;
    }
    let Ok(relative) = path.strip_prefix(policy.workspace_root) else {
        return true;
    };
    policy
        .read_only_paths
        .iter()
        .any(|protected| relative == protected || relative.starts_with(protected))
}

fn path_is_replaceable(path: &Path) -> bool {
    path.ancestors().any(|child| {
        let Some(file_name) = child.file_name() else {
            return false;
        };
        let Some(parent) = child.parent() else {
            return false;
        };
        let Ok(parent) = std::fs::canonicalize(parent) else {
            return true;
        };
        let child = parent.join(file_name);
        current_user_can_modify(&parent).unwrap_or(true)
            && sticky_directory_allows_replacement(&parent, &child).unwrap_or(true)
    })
}

fn path_is_replaceable_with_policy(path: &Path, policy: Option<ExecBubblewrapPolicy<'_>>) -> bool {
    let Some(policy) = policy else {
        return path_is_replaceable(path);
    };

    path.ancestors().any(|child| {
        let Some(file_name) = child.file_name() else {
            return false;
        };
        let Some(parent) = child.parent() else {
            return false;
        };
        let Ok(parent) = std::fs::canonicalize(parent) else {
            return true;
        };
        let child = parent.join(file_name);
        let path_is_protected_mount = policy.read_only_paths.iter().any(|protected| {
            child
                .strip_prefix(policy.workspace_root)
                .is_ok_and(|relative| relative == protected)
        });
        let policy_allows_replacement =
            !filesystem_policy_trusts_helper(&parent, policy) && !path_is_protected_mount;
        policy_allows_replacement
            && current_user_can_modify(&parent).unwrap_or(true)
            && sticky_directory_allows_replacement(&parent, &child).unwrap_or(true)
    })
}

fn current_user_can_modify(path: &Path) -> io::Result<bool> {
    let metadata = std::fs::metadata(path)?;
    // The owner can change mode bits before replacing an otherwise read-only path.
    // SAFETY: geteuid has no preconditions.
    if metadata.uid() == unsafe { libc::geteuid() } {
        return Ok(true);
    }
    access_with_effective_ids(path, libc::W_OK)
}

fn sticky_directory_allows_replacement(parent: &Path, child: &Path) -> io::Result<bool> {
    // SAFETY: geteuid has no preconditions.
    let effective_uid = unsafe { libc::geteuid() };
    if effective_uid == 0 {
        return Ok(true);
    }
    let parent_metadata = std::fs::metadata(parent)?;
    if parent_metadata.mode() & libc::S_ISVTX == 0 || parent_metadata.uid() == effective_uid {
        return Ok(true);
    }
    Ok(std::fs::symlink_metadata(child)?.uid() == effective_uid)
}

fn access_with_effective_ids(path: &Path, mode: libc::c_int) -> io::Result<bool> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `path` is NUL-terminated and remains alive for the syscall; the
    // call does not retain the pointer. AT_EACCESS checks the current effective IDs.
    let result = unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            mode,
            libc::AT_EACCESS,
        )
    };
    if result == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::PermissionDenied {
        Ok(false)
    } else {
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        filesystem_policy_trusts_helper, find_trusted_executable,
        system_bubblewrap_supports_general_exec, verify_bubblewrap_sha256, ExecBubblewrapPolicy,
    };
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use uuid::Uuid;

    #[test]
    fn skips_user_replaceable_path_candidates_and_selects_trusted_system_executable() {
        let root = std::env::temp_dir().join(format!("rejentt-bwrap-path-{}", Uuid::new_v4()));
        let untrusted = root.join("untrusted");
        fs::create_dir_all(&untrusted).unwrap();
        let payload = untrusted.join("true");
        fs::write(&payload, b"untrusted executable candidate").unwrap();
        fs::set_permissions(&payload, fs::Permissions::from_mode(0o755)).unwrap();

        let selected = find_trusted_executable(
            "true",
            [untrusted, PathBuf::from("/usr/bin")],
            Path::new("/"),
        )
        .expect("the trusted system candidate should be selected");

        assert_eq!(selected, fs::canonicalize("/usr/bin/true").unwrap());
        assert_ne!(selected, payload);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_candidates_from_the_current_workspace_even_when_resolved() {
        let root = std::env::temp_dir().join(format!("rejentt-bwrap-cwd-{}", Uuid::new_v4()));
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let executable = bin.join("probe");
        fs::write(&executable, b"workspace executable candidate").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();

        let selected = find_trusted_executable("probe", [bin], &root);

        assert!(selected.is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn canonicalizes_system_aliases_before_launch_selection() {
        let alias = [PathBuf::from("/bin"), PathBuf::from("/usr/bin")]
            .into_iter()
            .find(|path| path.join("true").is_file())
            .expect("a standard Linux path should provide true for this path-resolution test");

        let selected = find_trusted_executable("true", [alias], Path::new("/")).unwrap();

        assert_eq!(selected, fs::canonicalize("/usr/bin/true").unwrap());
    }

    #[test]
    fn system_helper_selection_requires_the_full_general_exec_contract() {
        let root =
            std::env::temp_dir().join(format!("rejentt-bwrap-features-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let executable = root.join("bwrap");
        fs::write(
            &executable,
            format!(
                "#!/bin/sh\nprintf '%s\\n' '{}'\n",
                super::GENERAL_EXEC_BWRAP_FLAGS.join("' '")
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(system_bubblewrap_supports_general_exec(&executable));

        fs::write(
            &executable,
            "#!/bin/sh\nprintf '%s\\n' '--bind-fd --seccomp'\n",
        )
        .unwrap();
        assert!(!system_bubblewrap_supports_general_exec(&executable));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn system_helper_trust_follows_the_selected_workspace_filesystem_policy() {
        let root = std::env::temp_dir().join(format!("rejentt-bwrap-policy-{}", Uuid::new_v4()));
        let workspace = root.join("workspace");
        fs::create_dir_all(workspace.join(".git/tools")).unwrap();
        fs::create_dir_all(workspace.join("bin")).unwrap();
        fs::write(workspace.join(".git/tools/bwrap"), b"protected helper").unwrap();
        fs::write(workspace.join("bin/bwrap"), b"writable helper").unwrap();
        let protected = [PathBuf::from(".git")];
        let writable = ExecBubblewrapPolicy {
            workspace_root: &workspace,
            filesystem: crate::ExecFilesystemAccess::WorkspaceWrite,
            read_only_paths: &protected,
        };
        let read_only = ExecBubblewrapPolicy {
            filesystem: crate::ExecFilesystemAccess::ReadOnly,
            ..writable
        };

        assert!(!filesystem_policy_trusts_helper(
            &workspace.join("bin/bwrap"),
            writable
        ));
        assert!(filesystem_policy_trusts_helper(
            &workspace.join(".git/tools/bwrap"),
            writable
        ));
        assert!(filesystem_policy_trusts_helper(
            &workspace.join("bin/bwrap"),
            read_only
        ));
        assert!(filesystem_policy_trusts_helper(
            Path::new("/usr/bin/bwrap"),
            writable
        ));
        assert!(!super::path_is_replaceable_with_policy(
            &workspace.join(".git/tools/bwrap"),
            Some(writable)
        ));
        assert!(super::path_is_replaceable_with_policy(
            &workspace.join("bin/bwrap"),
            Some(writable)
        ));
        assert!(!super::path_is_replaceable_with_policy(
            &workspace.join("bin/bwrap"),
            Some(read_only)
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bundled_helper_rejects_a_fifo_without_waiting_for_a_writer() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::mpsc;
        use std::time::Duration;

        let root = std::env::temp_dir().join(format!("rejentt-bwrap-fifo-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("rejentt-bwrap");
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: the path is NUL-terminated and identifies the unique test fixture.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let (tx, rx) = mpsc::channel();
        let candidate = path.clone();
        let worker = std::thread::spawn(move || {
            let result = super::open_bundled_bubblewrap_candidate(&candidate);
            tx.send(result.map_err(|error| error.kind())).unwrap();
        });
        let response = rx.recv_timeout(Duration::from_secs(2));
        // If the regression reappears, unblock the reader and reap the test thread
        // before failing. Opening a Linux FIFO read/write does not require a peer.
        let _release = if response.is_err() {
            Some(
                fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
                    .open(&path)
                    .unwrap(),
            )
        } else {
            None
        };
        worker.join().unwrap();
        fs::remove_dir_all(root).unwrap();
        assert!(
            matches!(response, Ok(Err(std::io::ErrorKind::InvalidData))),
            "{response:?}"
        );
    }

    #[test]
    fn bundled_helper_descriptor_cannot_collide_with_fixed_launch_descriptors() {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        use std::os::fd::AsRawFd;

        let root = std::env::temp_dir().join(format!("rejentt-bwrap-fd-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("rejentt-bwrap");
        let bytes = b"verified helper bytes";
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let source = fs::File::open(&path).unwrap();
        let expected = Sha256::digest(bytes).into();
        let mut sealed =
            super::seal_bundled_bubblewrap_with_limit(&source, &path, expected, Some(1024))
                .unwrap();
        let fd = sealed.as_raw_fd();
        let mut copied = Vec::new();
        sealed.read_to_end(&mut copied).unwrap();
        fs::remove_dir_all(root).unwrap();
        assert_eq!(copied, bytes);
        // Both native launchers install fixed descriptors through 210 in pre_exec.
        // Keeping the executable above those destinations prevents dup2 from
        // replacing it after the digest was verified.
        assert!(
            fd >= crate::runner_contract::FIRST_PINNED_FD,
            "bundled helper descriptor {fd} is not pinned above the launch range"
        );
        // SAFETY: fd remains owned by sealed, and F_GETFD only reads its flags.
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }

    #[test]
    fn bundled_helper_requires_effective_execute_permission() {
        use sha2::{Digest, Sha256};
        let root = std::env::temp_dir().join(format!("rejentt-bwrap-noexec-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("rejentt-bwrap");
        let bytes = b"verified helper bytes";
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let file = fs::File::open(&path).unwrap();
        let expected = Sha256::digest(bytes).into();

        let error =
            super::seal_bundled_bubblewrap_with_limit(&file, &path, expected, Some(0)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bundled_helper_reports_low_file_size_limit_only_after_digest_verification() {
        use sha2::{Digest, Sha256};
        let root = std::env::temp_dir().join(format!("rejentt-bwrap-fsize-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("rejentt-bwrap");
        let bytes = b"verified helper bytes";
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let file = fs::File::open(&path).unwrap();
        let expected = Sha256::digest(bytes).into();

        let error =
            super::seal_bundled_bubblewrap_with_limit(&file, &path, expected, Some(0)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        let error =
            super::seal_bundled_bubblewrap_with_limit(&file, &path, [0; 32], Some(0)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bundled_helper_digest_is_checked_before_it_can_be_pinned() {
        use sha2::{Digest, Sha256};
        use std::io::Write;

        let root = std::env::temp_dir().join(format!("rejentt-bwrap-digest-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("rejentt-bwrap");
        let bytes = b"verified helper bytes";
        // The digest verifier reads the image; File::create opens write-only
        // on Unix and would exercise EBADF instead of the digest contract.
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        let expected: [u8; 32] = Sha256::digest(bytes).into();

        verify_bubblewrap_sha256(&mut file, expected, &path).expect("matching digest is accepted");
        assert_eq!(
            verify_bubblewrap_sha256(&mut file, [0; 32], &path)
                .expect_err("tampered helper digest is rejected")
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        fs::remove_dir_all(root).unwrap();
    }
}
