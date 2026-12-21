use std::io::{self, IsTerminal};

fn main() {
    #[cfg(windows)]
    if std::env::args_os().nth(1).is_some_and(|argument| {
        argument.as_os_str()
            == std::ffi::OsStr::new(rejentt_windows_mxc_sandbox::REJENTT_WINDOWS_MXC_ARG1)
    }) {
        rejentt_windows_mxc_sandbox::run_main();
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
    }
    std::process::exit(rejentt::cli::run());
}

#[cfg(all(feature = "tui", any(target_os = "linux", target_os = "macos")))]
fn open_chat() -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    let exe = std::env::current_exe()?;
    let tui = exe.with_file_name("rejentt-tui");
    let workspace = std::env::current_dir()?;
    // Only the installed sibling is eligible. Never look for a program in
    // PATH or in the workspace, and retain the native process/signal lifecycle.
    let error = Command::new(tui)
        .arg("--take-terminal")
        .arg("--chat")
        .arg(workspace)
        .exec();
    Err(io::Error::new(
        error.kind(),
        format!("could not open interactive chat with the installed rejentt-tui: {error}"),
    ))
}

#[cfg(all(not(feature = "tui"), any(target_os = "linux", target_os = "macos")))]
fn open_chat() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "this build has no interactive chat; install a CLI/TUI bundle or use rejentt --help",
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn open_chat() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interactive chat is not available on this platform; use rejentt --help",
    ))
}
