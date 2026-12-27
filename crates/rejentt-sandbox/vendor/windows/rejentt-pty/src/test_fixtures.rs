//! Adapted from Codex `utils/cargo-bin/src/executable.rs` at commit
//! `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0) for local PTY tests.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub(crate) fn write_executable(path: &Path, script: &str) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // A separate writer prevents a sibling test from inheriting a
        // writable descriptor and temporarily blocking exec of this file.
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s' \"$1\" > \"$2\"")
            .arg("write-executable-fixture")
            .arg(script)
            .arg(path)
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "write executable test fixture {}: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr)
            )));
        }
    }
    #[cfg(not(target_os = "linux"))]
    fs::write(path, script)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}
