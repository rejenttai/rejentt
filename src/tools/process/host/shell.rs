//! Host shell selection adapted from `codex-rs/shell-command/src/shell_detect.rs`
//! and `codex-rs/core/src/shell.rs` at OpenAI Codex commit
//! `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0).
//!
//! Rejentt keeps Codex's supported shell kinds, default shell discovery, model
//! shell selection, login behavior and argv construction. A model-provided path
//! selects a supported shell kind; the executable is host-discovered.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ShellType {
    Zsh,
    Bash,
    Sh,
    PowerShell,
    Cmd,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Shell {
    kind: ShellType,
    path: PathBuf,
}

impl Shell {
    fn command(&self, script: &str, login: bool) -> Command {
        let mut command = Command::new(&self.path);
        match self.kind {
            ShellType::Zsh | ShellType::Bash | ShellType::Sh => {
                command.arg(if login { "-lc" } else { "-c" }).arg(script);
            }
            ShellType::PowerShell => {
                if !login {
                    command.arg("-NoProfile");
                }
                command.arg("-Command").arg(script);
            }
            ShellType::Cmd => {
                command.arg("/c").arg(script);
            }
        }
        command
    }
}

pub(super) fn command(
    requested_shell: Option<&str>,
    script: &str,
    login: bool,
) -> io::Result<Command> {
    let default_shell = default_user_shell().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "no supported host shell is available",
        )
    })?;
    let shell = match requested_shell {
        None => default_shell,
        Some(requested) => match detect_shell_type(requested) {
            Some(kind) if kind == default_shell.kind => default_shell,
            Some(kind) => resolve_type(kind).unwrap_or_else(ultimate_fallback_shell),
            None => ultimate_fallback_shell(),
        },
    };
    Ok(shell.command(script, login))
}

fn detect_shell_type(value: &str) -> Option<ShellType> {
    let path = Path::new(value);
    let name = path.file_stem()?.to_str()?.to_ascii_lowercase();
    match name.as_str() {
        "zsh" => Some(ShellType::Zsh),
        "bash" => Some(ShellType::Bash),
        "sh" => Some(ShellType::Sh),
        "pwsh" | "powershell" => Some(ShellType::PowerShell),
        "cmd" => Some(ShellType::Cmd),
        _ => None,
    }
}

pub(super) fn is_posix_shell(value: &str) -> bool {
    matches!(
        detect_shell_type(value),
        Some(ShellType::Zsh | ShellType::Bash | ShellType::Sh)
    )
}

fn resolve_type(kind: ShellType) -> Option<Shell> {
    let candidates: &[&str] = match kind {
        ShellType::Zsh => &["zsh", "/bin/zsh"],
        ShellType::Bash => &["bash", "/bin/bash", "/usr/bin/bash"],
        ShellType::Sh => &["sh", "/bin/sh"],
        ShellType::PowerShell => &[
            "pwsh",
            "powershell",
            "/usr/local/bin/pwsh",
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ],
        ShellType::Cmd => &["cmd.exe", "cmd"],
    };
    candidates.iter().find_map(|candidate| {
        let path = if Path::new(candidate).components().count() > 1
            || Path::new(candidate).is_absolute()
        {
            let path = PathBuf::from(candidate);
            is_executable_file(&path).then_some(path)
        } else {
            find_on_path(candidate)
        }?;
        Some(Shell { kind, path })
    })
}

fn default_user_shell() -> Option<Shell> {
    #[cfg(unix)]
    let user_shell = user_shell_path();
    #[cfg(windows)]
    let user_shell: Option<PathBuf> = None;
    #[cfg(not(any(unix, windows)))]
    let user_shell: Option<PathBuf> = None;

    if let Some(path) = user_shell.as_deref() {
        if let Some(shell) = shell_for_user_path(path) {
            return Some(shell);
        }
    }

    #[cfg(target_os = "macos")]
    let order = [ShellType::Zsh, ShellType::Bash];
    #[cfg(target_os = "linux")]
    let order = [ShellType::Bash, ShellType::Zsh];
    #[cfg(target_os = "windows")]
    let order = [ShellType::PowerShell];
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    let order = [];

    order
        .into_iter()
        .find_map(resolve_type)
        .or_else(|| Some(ultimate_fallback_shell()))
}

fn shell_for_user_path(path: &Path) -> Option<Shell> {
    let kind = detect_shell_type(path.to_str()?)?;
    if path.is_file() {
        return Some(Shell {
            kind,
            path: path.to_path_buf(),
        });
    }
    resolve_type(kind)
}

fn ultimate_fallback_shell() -> Shell {
    #[cfg(windows)]
    let (kind, path) = (ShellType::Cmd, PathBuf::from("cmd.exe"));
    #[cfg(not(windows))]
    let (kind, path) = (ShellType::Sh, PathBuf::from("/bin/sh"));
    Shell { kind, path }
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let path_names =
        executable_candidate_names(name, cfg!(windows), std::env::var_os("PATHEXT").as_deref());
    std::env::split_paths(&path).find_map(|directory| {
        path_names
            .iter()
            .map(|candidate| directory.join(candidate))
            .find(|candidate| is_executable_file(candidate))
    })
}

fn executable_candidate_names(
    name: &str,
    windows: bool,
    pathext: Option<&std::ffi::OsStr>,
) -> Vec<std::ffi::OsString> {
    if !windows || Path::new(name).extension().is_some() {
        return vec![name.into()];
    }

    let extensions = pathext
        .and_then(std::ffi::OsStr::to_str)
        .filter(|value| !value.is_empty())
        .unwrap_or(".COM;.EXE;.BAT;.CMD");
    let candidates: Vec<_> = extensions
        .split(';')
        .filter(|extension| !extension.is_empty())
        .map(|extension| {
            let extension = if extension.starts_with('.') {
                extension.to_owned()
            } else {
                format!(".{extension}")
            };
            std::ffi::OsString::from(format!("{name}{extension}"))
        })
        .collect();
    if candidates.is_empty() {
        vec![name.into()]
    } else {
        candidates
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(unix)]
fn user_shell_path() -> Option<PathBuf> {
    use std::ffi::CStr;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::ptr;

    // Adapted from Codex's reentrant passwd lookup so parallel shell discovery
    // does not read shared libc storage.
    // SAFETY: `getuid` takes no arguments and returns a scalar without a failure mode.
    let uid = unsafe { libc::getuid() };
    // SAFETY: `_SC_GETPW_R_SIZE_MAX` is a valid `sysconf` selector on Unix targets.
    let suggested = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    let size = usize::try_from(suggested)
        .ok()
        .filter(|size| *size > 0)
        .unwrap_or(1024);
    let mut buffer = vec![0_u8; size];
    loop {
        let mut passwd = MaybeUninit::<libc::passwd>::uninit();
        let mut result = ptr::null_mut();
        // SAFETY: all pointers refer to writable storage for the duration of the call; libc
        // initializes `passwd` and writes either null or a pointer into `buffer` to `result`.
        let status = unsafe {
            libc::getpwuid_r(
                uid,
                passwd.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if status == 0 {
            if result.is_null() {
                return None;
            }
            // SAFETY: a zero status and non-null `result` indicate that `getpwuid_r` initialized
            // the caller-owned passwd structure.
            let shell = unsafe { passwd.assume_init_ref() }.pw_shell;
            if shell.is_null() {
                return None;
            }
            // SAFETY: `pw_shell` points into the live caller-owned passwd buffer and is
            // NUL-terminated by the successful `getpwuid_r` call.
            let shell = unsafe { CStr::from_ptr(shell) };
            return Some(PathBuf::from(std::ffi::OsStr::from_bytes(shell.to_bytes())));
        }
        if status != libc::ERANGE {
            return None;
        }
        buffer.resize(buffer.len().checked_mul(2)?, 0);
        if buffer.len() > 1024 * 1024 {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{command, detect_shell_type, executable_candidate_names, ShellType};
    use std::ffi::OsStr;
    use std::path::Path;

    #[test]
    fn windows_shell_lookup_uses_pathext_and_keeps_explicit_extensions() {
        assert_eq!(
            executable_candidate_names("pwsh", true, Some(OsStr::new(".EXE;.CMD"))),
            vec![OsStr::new("pwsh.EXE"), OsStr::new("pwsh.CMD")]
        );
        assert_eq!(
            executable_candidate_names("pwsh.exe", true, Some(OsStr::new(".CMD"))),
            vec![OsStr::new("pwsh.exe")]
        );
        assert_eq!(
            executable_candidate_names("bash", false, None),
            vec![OsStr::new("bash")]
        );
    }

    #[test]
    fn shell_type_detection_matches_codex_supported_names() {
        for (path, expected) in [
            ("zsh", ShellType::Zsh),
            ("/opt/bin/bash", ShellType::Bash),
            ("/bin/sh", ShellType::Sh),
            ("pwsh", ShellType::PowerShell),
            ("powershell", ShellType::PowerShell),
            ("cmd", ShellType::Cmd),
        ] {
            assert_eq!(detect_shell_type(path), Some(expected));
        }
        assert_eq!(detect_shell_type("fish"), None);
    }

    #[test]
    fn an_unrecognized_requested_shell_uses_codex_ultimate_fallback() {
        let command = command(Some("/opt/bin/fish"), "exit 0", false)
            .expect("Unix fallback shell can be selected");
        #[cfg(unix)]
        assert_eq!(command.get_program(), Path::new("/bin/sh").as_os_str());
        #[cfg(windows)]
        assert_eq!(command.get_program(), Path::new("cmd.exe").as_os_str());
    }
}
