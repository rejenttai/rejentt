use std::io::{self, IsTerminal};

fn main() {
    #[cfg(windows)]
    if std::env::args_os().nth(1).is_some_and(|argument| {
        argument.as_os_str()
            == std::ffi::OsStr::new(rejentt_windows_mxc_sandbox::REJENTT_WINDOWS_MXC_ARG1)
    }) {
        rejentt_windows_mxc_sandbox::run_main();
    }
    #[cfg(all(
        feature = "opentui-launcher",
        any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "windows", target_arch = "x86_64")
        )
    ))]
    {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        let viewer = args
            .first()
            .is_some_and(|arg| arg == "--inspect-checkpoint")
            || (args.first().is_some_and(|arg| arg == "--take-terminal")
                && args.get(1).is_some_and(|arg| {
                    arg == "--view-events-fd"
                        || arg == "--follow-events-fd"
                        || arg == "--read-local"
                        || arg == "--chat"
                        || arg == "--pick-model"
                }));
        if viewer {
            if let Err(error) = launch_chat(&args) {
                eprintln!("rejentt: {error}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }
    }
    if std::env::args_os().len() == 1
        && io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && io::stderr().is_terminal()
    {
        if let Err(error) = open_chat() {
            eprintln!("rejentt: {error}");
            std::process::exit(if error.kind() == io::ErrorKind::Unsupported {
                2
            } else {
                1
            });
        }
        std::process::exit(0);
    }
    std::process::exit(rejentt::cli::run());
}

#[cfg(all(
    feature = "opentui-launcher",
    any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "windows", target_arch = "x86_64")
    )
))]
fn open_chat() -> io::Result<()> {
    launch_chat(&["--runtime-chat"])
}

#[cfg(all(
    feature = "opentui-launcher",
    any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "windows", target_arch = "x86_64")
    )
))]
fn launch_chat(args: &[impl AsRef<std::ffi::OsStr>]) -> io::Result<()> {
    #[cfg(unix)]
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    let exe = std::env::current_exe()?;
    let tui = exe.with_file_name(if cfg!(windows) {
        "rejentt-tui.exe"
    } else {
        "rejentt-tui"
    });
    // Only the installed sibling is eligible. Never look for a program in
    // PATH or in the workspace, and retain the native process/signal lifecycle.
    #[cfg(unix)]
    {
        let error = Command::new(tui).args(args).exec();
        Err(io::Error::new(
            error.kind(),
            format!("could not open interactive chat with the installed rejentt-tui: {error}"),
        ))
    }
    #[cfg(windows)]
    {
        let status = Command::new(tui).args(args).status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "interactive chat exited with {status}"
            )))
        }
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos", target_os = "windows"),
    not(all(
        feature = "opentui-launcher",
        any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "windows", target_arch = "x86_64")
        )
    ))
))]
fn open_chat() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "this build has no interactive chat; install a CLI/TUI bundle or use rejentt --help",
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn open_chat() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interactive chat is not available on this platform; use rejentt --help",
    ))
}
