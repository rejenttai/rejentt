//! Opt-in terminal preview, local read pilot, and read-only event views.

mod adapter;
mod capture;
mod editor;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod live;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod local_read;
mod modal;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod model_picker;
mod palette;
mod terminal_output;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod terminal_panic_tests;
mod view;
#[cfg(windows)]
mod windows_input;

use adapter::Run;
use capture::{EventCapture, EventStatus};
use crossterm::cursor::Show;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
use crossterm::execute;
use crossterm::terminal::{self, EnterAlternateScreen, LeaveAlternateScreen};
use editor::Editor;
use ratatui::backend::CrosstermBackend;
use ratatui::text::Text;
use ratatui::Terminal;
use rejentt::cli::{ChatSession, LocalReadWorkspace};
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

const STEP: Duration = Duration::from_millis(300);
#[cfg(unix)]
const SHUTDOWN_POLL: Duration = Duration::from_millis(200);

fn main() -> ExitCode {
    entry()
}

pub fn entry() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            terminal_output::report_error(&error);
            ExitCode::FAILURE
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
fn hold_model_fixture_listener(fd: std::os::fd::RawFd) -> io::Result<std::net::TcpListener> {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    // SAFETY: fcntl validates the integer descriptor and returns a new descriptor.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl just returned a new, exclusively owned descriptor.
    let listener = TcpListener::from(unsafe { OwnedFd::from_raw_fd(copy) });
    let mut listening: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&listening) as libc::socklen_t;
    // SAFETY: the option output and length refer to writable local values.
    let result = unsafe {
        libc::getsockopt(
            listener.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&mut listening as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    const EXPECTED: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 11434);
    if listening != 1 || listener.local_addr()? != EXPECTED {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected the inherited synthetic provider listener",
        ));
    }
    Ok(listener)
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[test]
fn local_model_fixture_rejects_a_missing_or_unrelated_descriptor() {
    use std::os::fd::AsRawFd;

    assert!(hold_model_fixture_listener(-1).is_err());
    let unrelated = std::fs::File::open("/dev/null").unwrap();
    assert!(hold_model_fixture_listener(unrelated.as_raw_fd()).is_err());
}

// This entrypoint exists only in Rust's test binary. Normal TUI builds never
// dispatch interactive drafts or workspace contents to the local HTTP host.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[test]
#[ignore = "run through the synthetic provider PTY smoke script"]
fn local_model_composer_fixture() {
    let fd = std::env::var("REJENTT_TUI_FIXTURE_LISTENER_FD")
        .expect("the PTY smoke script must pass its bound listener")
        .parse()
        .expect("expected an inherited socket descriptor");
    // Keep this listener bound even if the Python launcher exits unexpectedly.
    // Only the harness accepts requests; this process merely retains the socket.
    let _fixture_listener = hold_model_fixture_listener(fd).unwrap();
    let root = std::env::var_os("REJENTT_TUI_FIXTURE_WORKSPACE")
        .expect("the PTY smoke script supplies a disposable fixture workspace");
    let workspace = LocalReadWorkspace::capture(Path::new(&root)).unwrap();
    assert_eq!(
        run_interactive(Some(EventInput::LocalModelFixture(workspace))).unwrap(),
        ExitCode::SUCCESS
    );
}

fn run() -> io::Result<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next(), args.next(), args.next()) {
        (Some(option), None, None, None) if option == "--help" || option == "-h" => {
            write_help(io::stdout().lock())?;
            Ok(ExitCode::SUCCESS)
        }
        (Some(option), None, None, None) if option == "--version" => {
            let mut output = io::stdout().lock();
            writeln!(output, "rejentt-tui {}", env!("CARGO_PKG_VERSION"))?;
            output.flush()?;
            Ok(ExitCode::SUCCESS)
        }
        (Some(option), Some(path), None, None) if option == "--inspect-checkpoint" => {
            let saved = rejentt::cli::inspect_local_saved_task(Path::new(&path))?;
            let mut output = io::stdout().lock();
            writeln!(output, "Session ID: {}", saved.session_id)?;
            writeln!(output, "Task ID: {}", saved.task_id)?;
            writeln!(output, "Recorded state: {} (saved; not resumed)", saved.state)?;
            output.flush()?;
            Ok(ExitCode::SUCCESS)
        }
        (Some(option), None, None, None) if option == "--take-terminal" => run_interactive(None),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        (Some(take), Some(picker), None, None)
            if take == "--take-terminal" && picker == "--pick-model" =>
        {
            model_picker::run()
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        (Some(take), Some(mode), Some(root), None)
            if take == "--take-terminal" && mode == "--chat" =>
        {
            let chat = ChatSession::new(Path::new(&root))?;
            run_interactive(Some(EventInput::SessionChat(chat)))
        }
        (Some(take), Some(mode), Some(root), None)
            if take == "--take-terminal" && mode == "--read-local" =>
        {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                let root = LocalReadWorkspace::capture(Path::new(&root))?;
                run_interactive(Some(EventInput::LocalRead(root)))
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                let _ = root;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    concat!(
                        "local read is available only on Linux and macOS; ",
                        "use rejentt-tui --take-terminal in a standalone terminal ",
                        "for the scripted preview (no model or workspace access)",
                    ),
                ))
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        (Some(take), Some(view), Some(fd), Some(ready))
            if take == "--take-terminal"
                && view == "--follow-events-fd"
                && ready == "--ready-fd" =>
        {
            let ready = args.next();
            let (events, ready) = (
                fd.to_str().and_then(|value| value.parse::<i32>().ok()),
                ready
                    .as_deref()
                    .and_then(|value| value.to_str())
                    .and_then(|value| value.parse::<i32>().ok()),
            );
            match (events, ready) {
                (Some(events), Some(ready))
                    if events >= 3 && ready >= 3 && ready != events && args.next().is_none() =>
                {
                    let ready = live::readiness_pipe(ready)?;
                    run_interactive_with_ready(Some(EventInput::Live(events)), Some(ready))
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected distinct live event and readiness descriptors >= 3",
                )),
            }
        }
        (Some(take), Some(view), Some(fd), tail)
            if take == "--take-terminal"
                && (view == "--view-events-fd"
                    && (tail.is_none()
                        || tail.as_deref() == Some(std::ffi::OsStr::new("--recover-incomplete-tail")))
                    || view == "--follow-events-fd" && tail.is_none())
                && args.next().is_none() =>
        {
            let fd = fd.to_str().and_then(|text| text.parse::<i32>().ok());
            let fd = fd.filter(|fd| *fd >= 3).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "expected a capture descriptor >= 3 (or a live event descriptor >= 3)")
            })?;
            if view == "--view-events-fd" {
                return run_interactive(Some(EventInput::Recorded { fd, recover_tail: tail.is_some() }));
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                run_interactive(Some(EventInput::Live(fd)))
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "live event view is available only on Linux and macOS",
                ))
            }
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            concat!(
                "use rejentt-tui --help for modes available on this platform; ",
                "start the preview with rejentt-tui --take-terminal in a standalone terminal you control",
            ),
        )),
    }
}

fn write_help(mut output: impl Write) -> io::Result<()> {
    writeln!(
        output,
        "Rejentt TUI\n\n\
         Usage:\n  \
         rejentt-tui --help\n  \
         rejentt-tui --version\n  \
         rejentt-tui --take-terminal\n\n\
         The interactive preview uses scripted replies and does not connect a model.\n\
         Use --take-terminal only in a standalone terminal you control."
    )?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    writeln!(
        output,
        "\nRead-only modes (Linux and macOS):\n  \
         rejentt-tui --take-terminal --pick-model\n  \
         rejentt-tui --take-terminal --view-events-fd FD [--recover-incomplete-tail]\n  \
         rejentt-tui --take-terminal --follow-events-fd FD\n  \
         rejentt-tui --inspect-checkpoint FILE\n\n\
         Use an inherited read-only descriptor (FD >= 3): a regular file for\n\
         recorded events or a nonblocking pipe for live events. Checkpoint\n\
         inspection prints saved identity and state without resuming the task.\n\
         Use --recover-incomplete-tail only to inspect the complete prefix of a\n\
         truncated recording; this never infers a task outcome.\n\n\
         Local task pilot (Linux and macOS):\n  \
         rejentt-tui --take-terminal --read-local WORKSPACE\n\n\
         Submit one relative file path at a time from an absolute workspace.\n\
         No model, file contents, or workspace changes.\n\
         Set REJENTT_TUI_REDUCED_MOTION=1 to hide the local working dot\n\
         while keeping the task status visible."
    )?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    writeln!(
        output,
        "\nSession chat (Linux, macOS, and Windows):\n  \
         rejentt-tui --take-terminal --chat WORKSPACE\n\n\
         It uses the saved manual model and the Ask workspace-read-only policy.\n\
         The selected task runs through the shared Runtime and host sandbox."
    )?;
    output.flush()
}

enum EventInput {
    Recorded {
        fd: i32,
        recover_tail: bool,
    },
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Live(i32),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    LocalRead(LocalReadWorkspace),
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    SessionChat(ChatSession),
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    SessionChatFixture(LocalReadWorkspace),
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    LocalModelFixture(LocalReadWorkspace),
}

enum EventView {
    Recorded(EventCapture),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Live(live::LiveEvents),
}

impl EventView {
    fn update(&mut self) -> io::Result<bool> {
        match self {
            Self::Recorded(_) => Ok(false),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Live(source) => source.update(),
        }
    }

    fn next_poll(&self) -> Option<Instant> {
        match self {
            Self::Recorded(_) => None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Live(source) => source.next_poll(),
        }
    }

    fn presentation(
        &self,
        fold_diffs: bool,
    ) -> (
        &'static str,
        EventStatus,
        Text<'_>,
        Vec<std::ops::Range<usize>>,
    ) {
        match self {
            Self::Recorded(capture) => {
                // Use recorded item boundaries before hiding any display rows.
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                let (text, folded) = if fold_diffs {
                    view::live_reply_text_with_fold_ranges(
                        capture.text(),
                        capture.reply_ranges(),
                        capture.normalized_tab_offsets(),
                        true,
                        true,
                    )
                } else {
                    (
                        view::recorded_reply_text(
                            capture.text(),
                            capture.normalized_tab_offsets(),
                            false,
                        ),
                        Vec::new(),
                    )
                };
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let (text, folded) = {
                    let _ = fold_diffs;
                    (
                        view::recorded_reply_text(
                            capture.text(),
                            capture.normalized_tab_offsets(),
                            false,
                        ),
                        Vec::new(),
                    )
                };
                (
                    "Captured events (read-only)",
                    capture.recorded_status(),
                    text,
                    folded,
                )
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Live(source) => {
                let (heading, status, text) = source.presentation();
                (
                    heading,
                    status,
                    view::live_reply_text(
                        text,
                        source.reply_ranges(),
                        source.normalized_tab_offsets(),
                        source.reply_finished(),
                        fold_diffs,
                    ),
                    Vec::new(),
                )
            }
        }
    }
}

fn run_interactive(event_input: Option<EventInput>) -> io::Result<ExitCode> {
    run_interactive_with_ready(event_input, None)
}

fn run_interactive_with_ready(
    event_input: Option<EventInput>,
    ready: Option<std::fs::File>,
) -> io::Result<ExitCode> {
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    if matches!(event_input, Some(EventInput::Recorded { .. })) {
        // An interactive terminal cannot make the descriptor backend available.
        return Err(capture::unsupported_capture_view());
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "rejentt-tui requires an interactive terminal",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let mut local = None;
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let local: Option<LocalReadWorkspace> = None;
    let mut events = match event_input {
        Some(EventInput::Recorded { fd, recover_tail }) => Some(EventView::Recorded(
            EventCapture::from_fd(fd, recover_tail)?,
        )),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Some(EventInput::Live(fd)) => Some(EventView::Live(live::LiveEvents::from_fd(fd)?)),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Some(EventInput::LocalRead(root)) => {
            local = Some(local_read::LocalTask::Read(root));
            None
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        Some(EventInput::SessionChat(root)) => {
            let default = rejentt::cli::session_model_default()?;
            local = Some(local_read::LocalTask::SessionChat(
                Arc::new(Mutex::new(root)),
                rejentt::frontend::session_model::SessionModelSelection::new(default),
            ));
            None
        }
        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
        Some(EventInput::SessionChatFixture(workspace)) => {
            let default = rejentt::cli::session_model_default()?;
            local = Some(local_read::LocalTask::SessionChatFixture(
                workspace,
                rejentt::frontend::session_model::SessionModelSelection::new(default),
            ));
            None
        }
        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
        Some(EventInput::LocalModelFixture(workspace)) => {
            local = Some(local_read::LocalTask::ModelFixture(workspace));
            None
        }
        None => None,
    };
    // The caller explicitly grants exclusive use of an ordinary terminal screen.
    // Terminal handles alone cannot tell us whether a launcher owns its display.
    let shutdown = Shutdown::install()?;
    let (mut display, cleanup) = terminal_output::open()?;
    if let Some(code) = shutdown.exit_code() {
        return Ok(code);
    }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let paste_mode = events.is_none();
    let guard = TerminalGuard::enable_raw_mode(cleanup)?;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let mut guard = guard;
    let started = execute!(display, EnterAlternateScreen).and_then(|()| {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if paste_mode {
            // Remember the attempt before writing; even partial writes need cleanup.
            guard.paste_mode = true;
            execute!(display, EnableBracketedPaste)?;
        }
        Ok(())
    });
    run_terminal_session(
        || started,
        || {
            let mut terminal = Terminal::new(CrosstermBackend::new(display))?;
            match &mut events {
                Some(events) => view_events(&mut terminal, &shutdown, events, ready),
                None => {
                    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                    let local = local.as_mut();
                    #[cfg(not(any(
                        target_os = "linux",
                        target_os = "macos",
                        target_os = "windows"
                    )))]
                    let local = local.as_ref();
                    interact(&mut terminal, &shutdown, local)
                }
            }
        },
        || guard.finish(),
    )
}

#[cfg(unix)]
const SHUTDOWN_SIGNALS: [libc::c_int; 7] = [
    signal_hook::consts::SIGHUP,
    signal_hook::consts::SIGINT,
    signal_hook::consts::SIGQUIT,
    signal_hook::consts::SIGTERM,
    // The offline fixture returns terminal ownership via exit, not suspension.
    signal_hook::consts::SIGTSTP,
    signal_hook::consts::SIGTTIN,
    signal_hook::consts::SIGTTOU,
];

#[cfg(unix)]
fn require_unblocked_shutdown_signals() -> io::Result<()> {
    let mut mask = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: A null new-mask pointer makes this a read-only query. The old
    // mask points to writable storage, initialized by pthread_sigmask on success.
    let result =
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), mask.as_mut_ptr()) };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result));
    }
    // SAFETY: The successful query initialized the mask.
    let mask = unsafe { mask.assume_init() };
    for signal in SHUTDOWN_SIGNALS {
        // SAFETY: mask is initialized and signal is a native signal constant.
        match unsafe { libc::sigismember(&mask, signal) } {
            0 => {}
            1 => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                    "launcher blocks required shutdown signal {signal}; refusing terminal takeover"
                ),
                ))
            }
            _ => return Err(io::Error::last_os_error()),
        }
    }
    Ok(())
}

struct Shutdown(Arc<AtomicUsize>);

impl Shutdown {
    fn install() -> io::Result<Self> {
        let requested = Arc::new(AtomicUsize::new(0));
        #[cfg(unix)]
        {
            require_unblocked_shutdown_signals()?;
            for signal in SHUTDOWN_SIGNALS {
                signal_hook::flag::register_usize(
                    signal,
                    Arc::clone(&requested),
                    128 + signal as usize,
                )?;
            }
        }
        Ok(Self(requested))
    }

    fn requested(&self) -> bool {
        self.exit_code().is_some()
    }

    fn exit_code(&self) -> Option<ExitCode> {
        let code = self.0.load(Ordering::Relaxed);
        if code == 0 {
            None
        } else {
            Some(ExitCode::from(code as u8))
        }
    }

    fn wait_for_event(&self, next_step: Option<Instant>) -> io::Result<bool> {
        let timeout = next_step.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        // On Unix the signal handler only sets a flag. Bound the input wait so
        // the event loop observes it even when no keys or frames are pending.
        #[cfg(unix)]
        let timeout = Some(timeout.map_or(SHUTDOWN_POLL, |delay| delay.min(SHUTDOWN_POLL)));
        let result = match timeout {
            Some(delay) => event::poll(delay),
            None => Ok(true),
        };
        match result {
            Err(error) if error.kind() == io::ErrorKind::Interrupted && self.requested() => {
                Ok(false)
            }
            result => result,
        }
    }
}

fn run_terminal_session<T>(
    enter_screen: impl FnOnce() -> io::Result<()>,
    interact: impl FnOnce() -> io::Result<T>,
    restore: impl FnOnce() -> io::Result<()>,
) -> io::Result<T> {
    let run = enter_screen().and_then(|()| interact());
    session_result(run, restore())
}

struct TerminalGuard {
    active: bool,
    output: terminal_output::TerminalOutput,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    paste_mode: bool,
    #[cfg(windows)]
    input_mode: windows_input::InputMode,
}

impl TerminalGuard {
    fn enable_raw_mode(output: terminal_output::TerminalOutput) -> io::Result<Self> {
        #[cfg(windows)]
        let input_mode = windows_input::InputMode::capture()?;
        terminal::enable_raw_mode()?;
        Ok(Self {
            active: true,
            output,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            paste_mode: false,
            #[cfg(windows)]
            input_mode,
        })
    }

    fn finish(mut self) -> io::Result<()> {
        let restoration = self.restore();
        self.active = false;
        restoration
    }

    fn restore(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        let restore_input = || self.input_mode.restore();
        #[cfg(not(windows))]
        let restore_input = terminal::disable_raw_mode;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let paste_mode = self.paste_mode;
        restore_steps(
            &mut self.output,
            restore_input,
            |output| {
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                let paste = if paste_mode {
                    execute!(output, DisableBracketedPaste)
                } else {
                    Ok(())
                };
                #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
                let paste = Ok(());
                let screen = execute!(output, LeaveAlternateScreen);
                paste.and(screen)
            },
            |output| execute!(output, Show),
        )
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        // Partial setup and unwinding still get best-effort restoration.
        if self.active {
            let _ = self.restore();
        }
    }
}

fn restore_steps<W>(
    output: &mut W,
    disable_raw: impl FnOnce() -> io::Result<()>,
    leave_screen: impl FnOnce(&mut W) -> io::Result<()>,
    show_cursor: impl FnOnce(&mut W) -> io::Result<()>,
) -> io::Result<()> {
    // Restore keyboard input first; a stalled or broken display must not keep it raw.
    let raw_mode = disable_raw();
    let screen = leave_screen(output);
    let cursor = show_cursor(output);
    raw_mode.and(screen).and(cursor)
}

fn session_result<T>(run: io::Result<T>, restoration: io::Result<()>) -> io::Result<T> {
    match (run, restoration) {
        (result, Ok(())) => result,
        (Ok(_), Err(restoration)) => Err(io::Error::new(
            restoration.kind(),
            format!("failed to restore terminal: {restoration}"),
        )),
        (Err(error), Err(restoration)) => Err(io::Error::new(
            error.kind(),
            format!("{error}; additionally failed to restore terminal: {restoration}"),
        )),
    }
}

fn requests_line_break(key: KeyEvent) -> bool {
    key.kind == KeyEventKind::Press
        && matches!(
            (key.code, key.modifiers),
            (KeyCode::Enter, KeyModifiers::SHIFT)
                | (KeyCode::Char('o' | 'O'), KeyModifiers::CONTROL)
        )
}

fn requests_composer_submit(key: KeyEvent) -> bool {
    key.kind == KeyEventKind::Press && key.code == KeyCode::Enter && key.modifiers.is_empty()
}

fn view_events(
    terminal: &mut Terminal<CrosstermBackend<terminal_output::TerminalOutput>>,
    shutdown: &Shutdown,
    events: &mut EventView,
    mut ready: Option<std::fs::File>,
) -> io::Result<ExitCode> {
    let mut viewport = match events {
        EventView::Recorded(_) => view::ReplyViewport::start_at_top(),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        EventView::Live(_) => view::ReplyViewport::default(),
    };
    let mut fold_diffs = false;
    let mut redraw = true;
    loop {
        if let Some(code) = shutdown.exit_code() {
            return Ok(code);
        }
        redraw |= events.update()?;
        if redraw {
            let (heading, status, text, folded) = events.presentation(fold_diffs);
            viewport.set_recorded_fold_ranges(folded);
            terminal.draw(|frame| {
                view::render_events(frame, heading, status, text, &mut viewport, fold_diffs)
            })?;
            if let Some(mut pipe) = ready.take() {
                if let Some(code) = shutdown.exit_code() {
                    return Ok(code);
                }
                // Terminal::draw has flushed the first frame by this point.
                pipe.write_all(b"R")?;
            }
            redraw = false;
        }
        if !shutdown.wait_for_event(events.next_poll())? || shutdown.requested() {
            continue;
        }
        match event::read() {
            Ok(Event::Resize(..)) => redraw = true,
            Ok(Event::Key(key))
                if key.kind == KeyEventKind::Press
                    && key.modifiers == KeyModifiers::CONTROL
                    && matches!(key.code, KeyCode::Char('c' | 'C')) =>
            {
                // This terminal owns only the viewer, not the producer.
                return Ok(ExitCode::from(130));
            }
            Ok(Event::Key(key)) if key.modifiers.is_empty() => match key.code {
                KeyCode::Esc if key.kind == KeyEventKind::Press => return Ok(ExitCode::SUCCESS),
                KeyCode::Char('d') if key.kind == KeyEventKind::Press => {
                    fold_diffs = !fold_diffs;
                    redraw = true;
                }
                KeyCode::Up if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
                    redraw = viewport.line_up();
                }
                KeyCode::Down if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
                    redraw = viewport.line_down();
                }
                KeyCode::PageUp
                    if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                {
                    redraw = viewport.page_up();
                }
                KeyCode::PageDown
                    if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                {
                    redraw = viewport.page_down();
                }
                KeyCode::Home if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
                    redraw = viewport.jump_to_start();
                }
                KeyCode::End if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
                    redraw = viewport.follow_tail();
                }
                _ => {}
            },
            Err(error) if error.kind() == io::ErrorKind::Interrupted && shutdown.requested() => {}
            Err(error) => return Err(error),
            _ => {}
        }
    }
}

const MODAL_ACTIVATION_BUDGET: usize = 32;

#[derive(Debug, PartialEq, Eq)]
enum ModalActivation {
    Drained(Option<Event>),
    Pending,
}

/// In a legacy PTY, a held Enter may arrive as multiple Press events. Once
/// Enter changes the active surface, drain the ready Enter burst without
/// dispatching it to the new surface. Yield after a bounded batch so a
/// continuously ready stream cannot starve shutdown, runtime work, or redraw.
fn finish_modal_activation(
    mut next_ready: impl FnMut() -> io::Result<Option<Event>>,
) -> io::Result<(ModalActivation, bool)> {
    let mut resized = false;
    for _ in 0..MODAL_ACTIVATION_BUDGET {
        match next_ready()? {
            None => return Ok((ModalActivation::Drained(None), resized)),
            // Passive notifications do not break the key burst. A resize
            // still needs a frame, including after a prior batch drew.
            Some(Event::Resize(..)) => resized = true,
            Some(Event::FocusGained | Event::FocusLost) => {}
            Some(Event::Key(key)) if key.code == KeyCode::Enter && key.modifiers.is_empty() => {}
            Some(event) => return Ok((ModalActivation::Drained(Some(event)), resized)),
        }
    }
    Ok((ModalActivation::Pending, resized))
}

#[cfg(test)]
#[test]
fn modal_boundary_yields_after_a_burst_batch_and_does_not_replay_leftovers() {
    let enter = || Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    let paste = || Event::Paste("keep this draft".into());
    let mut reads = 0;
    assert_eq!(
        finish_modal_activation(|| {
            reads += 1;
            Ok(Some(enter()))
        })
        .unwrap(),
        (ModalActivation::Pending, false)
    );
    assert_eq!(reads, MODAL_ACTIVATION_BUDGET);

    let mut queue = std::iter::repeat_with(enter)
        .take(MODAL_ACTIVATION_BUDGET + 1)
        .chain([
            Event::Resize(81, 24),
            enter(),
            Event::Resize(82, 24),
            paste(),
            enter(),
        ]);
    assert_eq!(
        finish_modal_activation(|| Ok(queue.next())).unwrap(),
        (ModalActivation::Pending, false)
    );
    assert_eq!(
        finish_modal_activation(|| Ok(queue.next())).unwrap(),
        (ModalActivation::Drained(Some(paste())), true)
    );
    assert_eq!(queue.next(), Some(enter()));
    assert_eq!(
        finish_modal_activation(|| Ok(None)).unwrap(),
        (ModalActivation::Drained(None), false)
    );
}

fn interact(
    terminal: &mut Terminal<CrosstermBackend<terminal_output::TerminalOutput>>,
    shutdown: &Shutdown,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    mut local_task: Option<&mut local_read::LocalTask>,
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    _local_task: Option<&LocalReadWorkspace>,
) -> io::Result<ExitCode> {
    let mut input = Editor::default();
    let mut palette = None::<palette::Palette>;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let mut model_menu = None::<model_picker::ModelMenu>;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let allow_models = local_task
        .as_deref()
        .and_then(local_read::LocalTask::session_model)
        .is_some();
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let allow_models = false;
    let mut reply = view::ReplyViewport::default();
    let mut prompt = String::new();
    let mut history = view::PreviewHistory::default();
    let mut run: Option<Run> = None;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let mut local_result: Option<local_read::ReadResult> = None;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let mut local_warning: Option<&'static str> = None;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let mut pending_local: Option<local_read::RunningRead> = None;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let mut local_activity = None;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let mut local_started = false;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let mut working_pulse = local_read::WorkingPulse::default();
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let reduced_motion =
        std::env::var_os("REJENTT_TUI_REDUCED_MOTION").is_some_and(|value| value == "1");
    let mut next_step = None;
    let mut redraw = true;
    let mut finishes_activation = false;
    let mut deferred_input = None;

    loop {
        if let Some(code) = shutdown.exit_code() {
            if let Some(active) = run.as_mut() {
                active.cancel()?;
            }
            return Ok(code);
        }
        if std::mem::take(&mut finishes_activation) {
            let (activation, resized) = finish_modal_activation(|| {
                if shutdown.requested() {
                    return Ok(None);
                }
                match event::poll(Duration::ZERO) {
                    Ok(true) => {}
                    Ok(false) => return Ok(None),
                    Err(error)
                        if error.kind() == io::ErrorKind::Interrupted && shutdown.requested() =>
                    {
                        return Ok(None)
                    }
                    Err(error) => return Err(error),
                }
                match event::read() {
                    Err(error)
                        if error.kind() == io::ErrorKind::Interrupted && shutdown.requested() =>
                    {
                        Ok(None)
                    }
                    result => result.map(Some),
                }
            })?;
            redraw |= resized;
            match activation {
                ModalActivation::Drained(event) => deferred_input = event,
                ModalActivation::Pending => finishes_activation = true,
            }
        }
        if next_step.is_some_and(|deadline| Instant::now() >= deadline) {
            if let Some(active) = run.as_mut() {
                active.step()?;
                next_step = active.running()?.then(|| Instant::now() + STEP);
            }
            redraw = true;
        }

        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        while let Some(progress) = pending_local
            .as_ref()
            .and_then(local_read::RunningRead::poll_progress)
        {
            match progress {
                local_read::ReadProgress::Started => local_started = true,
                local_read::ReadProgress::Activity(activity) => local_activity = Some(activity),
            }
            redraw = true;
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(result) = pending_local
            .as_ref()
            .and_then(local_read::RunningRead::poll)
        {
            pending_local = None;
            local_started = false;
            local_activity = None;
            local_result = Some(result);
            redraw = true;
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let local_busy = pending_local.is_some();
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            let show_pulse = local_started
                && !reduced_motion
                && pending_local
                    .as_ref()
                    .is_some_and(|read| !read.cancellation_requested());
            redraw |= working_pulse.update(Instant::now(), show_pulse);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        let local_busy = false;
        let accepts_input = next_step.is_none() && !local_busy;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(menu) = model_menu.as_mut() {
            redraw |= menu.poll();
        }

        if redraw {
            let snapshot = run.as_ref().map(Run::snapshot).transpose()?;
            let transcript = run.as_ref().map(Run::text);
            terminal.draw(|frame| {
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                if let Some(task) = local_task.as_deref() {
                    let previous = local_result.as_ref().map_or_else(
                        || local_activity.map_or("", local_read::ReadActivity::label),
                        |result| result.text.as_str(),
                    );
                    let conversation = if let Some(selection) =
                        task.session_model().filter(|_| prompt.is_empty())
                    {
                        let mut lines = vec![if selection.active_route().is_some() {
                            "Commands: Ctrl+P or /help"
                        } else {
                            "No manual model selected. /connect or rejentt setup."
                        }];
                        if let Some(warning) = local_warning {
                            lines.push(warning);
                        }
                        Text::from(lines.join("\n"))
                    } else if task.is_model() && prompt.is_empty() {
                        let mut lines = vec![
                            "Rejentt local model fixture",
                            "Read-only task using synthetic Ollama.",
                            "Commands: Ctrl+P or /help",
                        ];
                        if let Some(warning) = local_warning {
                            lines.push(warning);
                        }
                        Text::from(lines.join("\n"))
                    } else {
                        local_read::conversation(&history, &prompt, previous, local_warning)
                    };
                    let cancelling = pending_local
                        .as_ref()
                        .is_some_and(local_read::RunningRead::cancellation_requested);
                    view::render_state(
                        frame,
                        input.text(),
                        input.cursor(),
                        conversation,
                        if cancelling {
                            view::ComposerStatus::LocalCancellationPending
                        } else if local_busy && !local_started {
                            view::ComposerStatus::Starting
                        } else if let Some(bright) = working_pulse.bright() {
                            view::ComposerStatus::LocalWorking { bright }
                        } else {
                            view::ComposerStatus::Task(if local_busy {
                                Some(rejentt::task_lifecycle::TaskState::Running)
                            } else if local_warning.is_some() {
                                None
                            } else {
                                local_result.as_ref().and_then(|result| result.state)
                            })
                        },
                        task.composer_mode(),
                        &mut reply,
                    );
                    if let Some(menu) = model_menu.as_mut() {
                        menu.draw_in_chat(frame);
                    } else if let Some(menu) = &palette {
                        menu.render(frame);
                    }
                    return;
                }
                view::render(
                    frame,
                    input.text(),
                    input.cursor(),
                    history.conversation(&prompt, transcript.as_deref().unwrap_or("")),
                    snapshot,
                    &mut reply,
                );
                if let Some(menu) = &palette {
                    menu.render(frame);
                }
            })?;
            redraw = false;
        }

        if finishes_activation {
            // A full batch may have left more queued Enter events. Let the
            // next turn continue draining rather than routing one to input.
            continue;
        }

        let next_poll =
            next_step.or_else(|| local_busy.then(|| Instant::now() + Duration::from_millis(40)));
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let next_poll = next_poll.or_else(|| {
            model_menu
                .as_ref()
                .and_then(model_picker::ModelMenu::deadline)
        });
        let event = if let Some(event) = deferred_input.take() {
            event
        } else {
            if !shutdown.wait_for_event(next_poll)? || shutdown.requested() {
                continue;
            }
            match event::read() {
                Err(error)
                    if error.kind() == io::ErrorKind::Interrupted && shutdown.requested() =>
                {
                    continue;
                }
                result => result?,
            }
        };
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(menu) = model_menu.as_mut() {
            let size = terminal.size()?;
            let back = matches!(
                event,
                Event::Key(key)
                    if key.code == KeyCode::Esc
                        && key.modifiers.is_empty()
                        && key.kind == KeyEventKind::Press
            );
            let enter = matches!(event, Event::Key(key) if requests_composer_submit(key));
            match menu.handle_in_chat(event, (size.width, size.height)) {
                model_picker::MenuEffect::Unchanged => {}
                model_picker::MenuEffect::Redraw => {
                    redraw = true;
                    finishes_activation = enter;
                }
                model_picker::MenuEffect::Close => {
                    model_menu = None;
                    if !back {
                        palette = None;
                    }
                    redraw = true;
                }
                model_picker::MenuEffect::Notice(message) => {
                    finishes_activation = true;
                    model_menu = None;
                    palette = None;
                    local_warning = Some(message);
                    redraw = true;
                }
                model_picker::MenuEffect::Select(provider, model) => {
                    if let Some(selection) = local_task
                        .as_deref_mut()
                        .and_then(local_read::LocalTask::session_model_mut)
                    {
                        if selection.select(menu.groups(), &provider, model) {
                            finishes_activation = true;
                            model_menu = None;
                            palette = None;
                            local_warning = None;
                            redraw = true;
                        }
                    }
                }
            }
            continue;
        }
        if let Some(menu) = &mut palette {
            match event {
                Event::Resize(..) => redraw = true,
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                Event::Paste(text) => {
                    menu.paste(&text);
                    redraw = true;
                }
                Event::Key(key) => {
                    match menu.key(key) {
                        palette::Effect::Stay => {}
                        palette::Effect::Close => palette = None,
                        palette::Effect::Select(command) => {
                            let size = terminal.size()?;
                            if !palette::Palette::entries_fit(size.width, size.height) {
                                continue;
                            }
                            finishes_activation = true;
                            match command {
                                palette::Command::FirstReply => {
                                    reply.jump_to_start();
                                }
                                palette::Command::LatestReply => {
                                    reply.follow_tail();
                                }
                                palette::Command::PageUp => {
                                    reply.page_up();
                                }
                                palette::Command::PageDown => {
                                    reply.page_down();
                                }
                                palette::Command::Models | palette::Command::Connect => {
                                    #[cfg(any(
                                        target_os = "linux",
                                        target_os = "macos",
                                        target_os = "windows"
                                    ))]
                                    match model_picker::ModelMenu::open_for_chat(
                                        command == palette::Command::Connect,
                                    ) {
                                        Ok(menu) => {
                                            // Keep the exact palette state as the parent. Only
                                            // the picker renders or handles input until it closes.
                                            model_menu = Some(menu);
                                            redraw = true;
                                            continue;
                                        }
                                        Err(_) => {
                                            local_warning = Some("Could not open model picker.")
                                        }
                                    }
                                }
                            }
                            palette = None;
                        }
                    }
                    redraw = true;
                }
                _ => {}
            }
            continue;
        }
        match event {
            Event::Resize(..) => redraw = true,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            Event::Paste(text) if accepts_input => redraw |= input.paste(&text),
            Event::Key(key) if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
                match key.code {
                    KeyCode::Char('p' | 'P')
                        if accepts_input
                            && key.kind == KeyEventKind::Press
                            && key.modifiers == KeyModifiers::CONTROL =>
                    {
                        palette = Some(palette::Palette::for_chat(allow_models));
                        redraw = true;
                    }
                    KeyCode::Esc if key.kind == KeyEventKind::Press => {
                        if let Some(active) = run.as_mut() {
                            active.cancel()?;
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                    KeyCode::Char('c')
                        if key.modifiers.contains(KeyModifiers::CONTROL)
                            && key.kind == KeyEventKind::Press =>
                    {
                        #[cfg(any(
                            target_os = "linux",
                            target_os = "macos",
                            target_os = "windows"
                        ))]
                        if let Some(active) = pending_local.as_ref() {
                            active.request_cancel();
                            redraw = true;
                            continue;
                        }
                        if let Some(active) = run.as_mut() {
                            active.cancel()?;
                        }
                        next_step = None;
                        redraw = true;
                    }
                    KeyCode::PageUp if key.modifiers.is_empty() => redraw |= reply.page_up(),
                    KeyCode::PageDown if key.modifiers.is_empty() => redraw |= reply.page_down(),
                    KeyCode::Home if key.modifiers == KeyModifiers::CONTROL => {
                        redraw |= reply.jump_to_start();
                    }
                    KeyCode::End if key.modifiers == KeyModifiers::CONTROL => {
                        redraw |= reply.follow_tail();
                    }
                    _ if requests_line_break(key) => {
                        if accepts_input {
                            redraw |= input.insert('\n');
                        }
                    }
                    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                    _ if accepts_input
                        && allow_models
                        && requests_composer_submit(key)
                        && matches!(input.text(), "/model" | "/connect") =>
                    {
                        match model_picker::ModelMenu::open_for_chat(input.text() == "/connect") {
                            Ok(menu) => {
                                input.take();
                                model_menu = Some(menu);
                                finishes_activation = true;
                            }
                            Err(_) => local_warning = Some("Could not open model picker."),
                        }
                        redraw = true;
                    }
                    _ if accepts_input
                        && requests_composer_submit(key)
                        && input.text() == palette::HELP_COMMAND =>
                    {
                        input.take();
                        finishes_activation = true;
                        palette = Some(palette::Palette::for_chat(allow_models));
                        redraw = true;
                    }
                    _ if accepts_input
                        && requests_composer_submit(key)
                        && !input.text().trim().is_empty() =>
                    {
                        #[cfg(any(
                            target_os = "linux",
                            target_os = "macos",
                            target_os = "windows"
                        ))]
                        if let Some(task) = local_task.as_deref() {
                            match task.start(input.text()) {
                                Ok(pending) => {
                                    if let Some(previous) = local_result.take() {
                                        if let Some(state) = previous.state {
                                            history.record(&prompt, &previous.text, state);
                                        }
                                    }
                                    prompt = input.take();
                                    reply = view::ReplyViewport::default();
                                    pending_local = Some(pending);
                                    local_warning = None;
                                }
                                Err(error)
                                    if error.get_ref().is_some_and(|cause| {
                                        cause.is::<local_read::IncompatibleSessionModel>()
                                    }) =>
                                {
                                    local_warning = Some(
                                        "Selected model cannot run this chat. Choose another model.",
                                    );
                                    if let Ok(menu) = model_picker::ModelMenu::open_for_chat(false)
                                    {
                                        model_menu = Some(menu);
                                        finishes_activation = true;
                                    }
                                }
                                Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                                    local_warning = Some(if task.is_model() {
                                        "Enter a valid local model goal."
                                    } else {
                                        "Enter one relative file path."
                                    });
                                }
                                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                                    local_warning = Some("No manual model is selected.");
                                }
                                Err(_) => local_warning = Some("Could not start the task."),
                            }
                            redraw = true;
                            continue;
                        }
                        if let Some(previous) = run.as_ref() {
                            history.record(&prompt, &previous.text(), previous.snapshot()?.state);
                        }
                        prompt = input.take();
                        reply = view::ReplyViewport::default();
                        run = Some(Run::start()?);
                        next_step = Some(Instant::now() + STEP);
                        redraw = true;
                    }
                    KeyCode::Char(ch)
                        if accepts_input
                            && !key
                                .modifiers
                                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                            && !ch.is_control() =>
                    {
                        redraw |= input.insert(ch);
                    }
                    KeyCode::Tab
                        if accepts_input
                            && key.kind == KeyEventKind::Press
                            && key.modifiers.is_empty()
                            && palette::help_discovery(input.text()) =>
                    {
                        let start = input.text().len();
                        input.end();
                        for ch in palette::HELP_COMMAND[start..].chars() {
                            input.insert(ch);
                        }
                        redraw = true;
                    }
                    KeyCode::Backspace if accepts_input => redraw |= input.backspace(),
                    key_code if accepts_input && key.modifiers.is_empty() => {
                        redraw |= match key_code {
                            KeyCode::Left => input.left(),
                            KeyCode::Right => input.right(),
                            KeyCode::Up => input.up(),
                            KeyCode::Down => input.down(),
                            KeyCode::Home => input.home(),
                            KeyCode::End => input.end(),
                            KeyCode::Delete => input.delete(),
                            _ => false,
                        };
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn recorded_folding_never_hides_text_between_distinct_item_ids() {
        use rejentt::streaming::{StreamEnvelope, StreamEvent};
        let mut capture = capture::EventCapture::default();
        for (index, (id, fragment)) in [
            ("first", "~~~diff\n-not-a-patch"),
            ("second", "second item\n~~~"),
        ]
        .into_iter()
        .enumerate()
        {
            capture
                .apply(StreamEnvelope {
                    version: 1,
                    sequence: (index + 1) as u64,
                    event: StreamEvent::TextDelta {
                        item_id: id.into(),
                        text: fragment.into(),
                    },
                })
                .unwrap();
        }
        let events = EventView::Recorded(capture);
        let expanded = events.presentation(false).2;
        let folded = events.presentation(true).2;
        assert_eq!(expanded.lines.len(), folded.lines.len());
        for (line, expected) in
            folded
                .lines
                .iter()
                .zip(["~~~diff", "-not-a-patch", "second item", "~~~"])
        {
            assert_eq!(line.to_string(), expected);
        }
    }

    #[test]
    fn line_break_keys_do_not_capture_bare_enter_or_unrelated_modifiers() {
        assert!(requests_line_break(KeyEvent::new(
            KeyCode::Enter,
            KeyModifiers::SHIFT
        )));
        assert!(requests_line_break(KeyEvent::new(
            KeyCode::Char('o'),
            KeyModifiers::CONTROL
        )));
        assert!(requests_line_break(KeyEvent::new(
            KeyCode::Char('O'),
            KeyModifiers::CONTROL
        )));
        assert!(!requests_line_break(KeyEvent::new(
            KeyCode::Char('O'),
            KeyModifiers::NONE
        )));
        assert!(!requests_line_break(KeyEvent::new(
            KeyCode::Enter,
            KeyModifiers::NONE
        )));
        assert!(!requests_line_break(KeyEvent::new(
            KeyCode::Enter,
            KeyModifiers::ALT
        )));
    }

    #[test]
    fn composer_submission_only_accepts_an_unmodified_enter_press() {
        let enter = |modifiers| KeyEvent::new(KeyCode::Enter, modifiers);
        assert!(requests_composer_submit(enter(KeyModifiers::NONE)));
        for modifiers in [
            KeyModifiers::ALT,
            KeyModifiers::CONTROL,
            KeyModifiers::SHIFT,
            KeyModifiers::SHIFT | KeyModifiers::CONTROL,
        ] {
            assert!(!requests_composer_submit(enter(modifiers)));
        }
        let mut repeat = enter(KeyModifiers::NONE);
        repeat.kind = KeyEventKind::Repeat;
        assert!(!requests_composer_submit(repeat));
    }

    #[test]
    fn terminal_restoration_tries_all_steps_and_reports_failure_after_normal_exit() {
        for failed in 0..3 {
            let steps = Cell::new(0);
            let step = |step_number| {
                assert_eq!(steps.get(), step_number);
                steps.set(step_number + 1);
                if step_number == failed {
                    Err(io::Error::other("fixture cleanup failure"))
                } else {
                    Ok(())
                }
            };
            let result = restore_steps(&mut (), || step(0), |_| step(1), |_| step(2));
            assert_eq!(steps.get(), 3);
            let error = session_result(Ok(()), result).unwrap_err();
            assert!(error.to_string().contains("failed to restore terminal"));
            assert!(error.to_string().contains("fixture cleanup failure"));
        }
    }

    #[test]
    fn terminal_setup_failure_is_reported_with_failed_rollback() {
        let error = run_terminal_session::<()>(
            || {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "enter screen failed",
                ))
            },
            || panic!("interaction must not start after failed setup"),
            || Err(io::Error::other("raw mode rollback failed")),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(error.to_string().contains("enter screen failed"));
        assert!(error.to_string().contains("raw mode rollback failed"));
    }

    #[test]
    fn terminal_restoration_failure_does_not_hide_an_interaction_error() {
        let result = session_result::<()>(
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "fixture interaction failure",
            )),
            Err(io::Error::other("fixture cleanup failure")),
        );
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(error.to_string().contains("fixture interaction failure"));
        assert!(error.to_string().contains("fixture cleanup failure"));
    }
}
