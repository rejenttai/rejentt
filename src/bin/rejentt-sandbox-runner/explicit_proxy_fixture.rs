//! Native qualification-only trusted inner activation. The production CLI has
//! no managed-route selector. Adapted from pinned Codex's inner activation and
//! explicit seccomp flow; keep the existing Rejentt namespace verifier.

use crate::loopback_verify::{parse_namespace, verify};
use rejentt_sandbox::runner_contract::RUNNER_MOUNT_PATH;
use rejentt_sandbox::runner_protocol::NETWORK_HANDOFF_FD;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

pub(super) const ENTRY: &str = "--rejentt-explicit-proxy-inner-fixture-v1";

pub(super) fn run(arguments: &[OsString]) -> io::Result<()> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid explicit native route fixture",
        )
    };
    let parent = arguments
        .get(2)
        .and_then(|arg| arg.to_str())
        .and_then(parse_namespace)
        .ok_or_else(invalid)?;
    let image = arguments
        .get(3)
        .and_then(|arg| arg.to_str())
        .and_then(parse_namespace)
        .ok_or_else(invalid)?;
    let workspace_write = match arguments.get(4).and_then(|arg| arg.to_str()) {
        Some("workspace-write") => true,
        Some("read-only") => false,
        _ => return Err(invalid()),
    };
    if arguments.get(5).map(OsString::as_os_str) != Some(OsStr::new("--")) {
        return Err(invalid());
    }
    let executable = arguments
        .get(6)
        .filter(|arg| !arg.is_empty())
        .ok_or_else(invalid)?;
    let cwd = std::env::current_dir()?;
    if !(cwd == Path::new("/workspace") || cwd.starts_with("/workspace/")) {
        return Err(invalid());
    }
    if std::env::current_exe()? != Path::new(RUNNER_MOUNT_PATH) {
        return Err(invalid());
    }
    let actual = std::fs::metadata("/proc/self/exe")?;
    if (actual.dev(), actual.ino()) != (image.0, image.1) {
        return Err(invalid());
    }
    let expected = std::collections::BTreeMap::from([
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        (OsString::from("HOME"), OsString::from("/tmp/home")),
        (OsString::from("TMPDIR"), OsString::from("/tmp")),
        (OsString::from("LANG"), OsString::from("C")),
        (OsString::from("PWD"), cwd.into_os_string()),
    ]);
    if std::env::vars_os().collect::<std::collections::BTreeMap<_, _>>() != expected {
        return Err(invalid());
    }
    // Existing verifier checks changed netns, non-root identity, loopback-only
    // interfaces, no default routes, zero effective/permitted/inheritable
    // caps, no-new-privs and active bootstrap seccomp.
    verify(parent)?;
    let flags = unsafe { libc::fcntl(NETWORK_HANDOFF_FD, libc::F_GETFD) };
    if flags < 0
        || unsafe { libc::fcntl(NETWORK_HANDOFF_FD, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // The fixed slot contains only the host-created exclusive bootstrap channel.
    let channel = unsafe { File::from_raw_fd(NETWORK_HANDOFF_FD) };
    let port = rejentt_sandbox::activate_explicit_proxy_fixture(channel)?;
    // No host filesystem or bootstrap descriptors may survive the literal exec.
    if unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) } != 0 {
        return Err(io::Error::last_os_error());
    }
    rejentt_sandbox::install_explicit_proxy_fixture_filter(workspace_write)?;
    // The fixture uses a local echo endpoint, not a real HTTP proxy transport.
    // This value describes the already-established private netns listener; it
    // does not grant or select any access.
    Err(Command::new(executable)
        .args(&arguments[7..])
        .env("REJENTT_EXPLICIT_PROXY_FIXTURE_PORT", port.to_string())
        .exec())
}
