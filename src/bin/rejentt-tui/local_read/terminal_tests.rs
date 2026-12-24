use super::*;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

// Exercise the normal session worker without giving the test binary a hosted transport.
// Emit only fixed receipt labels, never the actual draft or configuration.
pub(super) fn capture_session_turn(
    _workspace: &LocalReadWorkspace,
    route: &rejentt::frontend::session_model::SessionModelRoute,
    goal: &str,
    _events: &mut dyn Write,
    _cancellation: &LocalReadCancellation,
) -> io::Result<rejentt::cli::TuiSessionTurn> {
    let receipt = match (route.provider.as_str(), route.model.as_str(), goal) {
        ("openai", "gpt-4.1", "abXcd") => "palette\n",
        ("openai", "gpt-4.1", "X") => "slash\n",
        _ => "unexpected\n",
    };
    io::stderr().write_all(receipt.as_bytes())?;
    Err(io::Error::other("dispatch captured without a provider"))
}

#[test]
#[ignore = "run through the synthetic provider PTY smoke script"]
fn selected_session_dispatch_fixture() {
    let workspace = LocalReadWorkspace::capture(&std::env::current_dir().unwrap()).unwrap();
    assert_eq!(
        crate::run_interactive(Some(crate::EventInput::SessionChatFixture(workspace))).unwrap(),
        std::process::ExitCode::SUCCESS
    );
}

#[test]
fn known_incompatible_saved_model_is_rejected_before_dispatch() {
    use rejentt::frontend::session_model::{SessionModelDefault, SessionModelRoute};

    let workspace = LocalReadWorkspace::capture(&std::env::current_dir().unwrap()).unwrap();
    let task = LocalTask::SessionChatFixture(
        workspace,
        SessionModelSelection::new(SessionModelDefault::Manual(SessionModelRoute {
            provider: "gemini".into(),
            model: "gemini-3.1-flash-tts-preview".into(),
            connection_binding: None,
        })),
    );
    let error = task
        .start("fixture draft")
        .err()
        .expect("must fail before worker spawn");
    assert!(error
        .get_ref()
        .is_some_and(|cause| cause.is::<IncompatibleSessionModel>()));
}

fn isolate_local_fixture_state(command: &mut Command, root: &std::path::Path) {
    // The standalone host uses a durable workspace-identity claim even for
    // an offline pinned read. Keep both its stable HOME state and selected
    // settings outside the disposable workspace and every other fixture.
    command
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("xdg-config"))
        .env("REJENTT_CONFIG", root.join("config.toml"));
}

#[test]
fn local_read_fixture_does_not_inherit_unsettled_workspace_state() {
    const PROBE: &str = "REJENTT_TEST_LOCAL_READ_STATE_PROBE";
    const TEST: &str =
        "local_read::terminal_tests::local_read_fixture_does_not_inherit_unsettled_workspace_state";
    if let Some(probe) = std::env::var_os(PROBE) {
        let workspace = LocalReadWorkspace::capture(&std::env::current_dir().unwrap()).unwrap();
        if probe == "stale" {
            let mut events = Vec::new();
            let cancellation = LocalReadCancellation::default();
            let error = rejentt::cli::run_tui_local_read_cancellable(
                &workspace,
                PENDING_PATH,
                &mut events,
                &cancellation,
            )
            .unwrap_err();
            assert!(
                error
                    .get_ref()
                    .is_some_and(|cause| cause.is::<rejentt::cli::ChatProcessCleanupPending>()),
                "{error}"
            );
            assert!(cancellation.task_was_bound());
            assert!(
                events.is_empty(),
                "no task events before lifetime admission"
            );
        }
        let (progress, observed) = mpsc::sync_channel(4);
        let result = submit(
            &workspace,
            PENDING_PATH,
            progress,
            &LocalReadCancellation::default(),
        );
        if probe == "stale" {
            assert_eq!(result.state, None);
            assert_eq!(result.text, "No task outcome available.");
            assert!(observed.try_recv().is_err());
        } else {
            assert_eq!(probe, "fresh");
            assert_eq!(result.state, Some(TaskState::Succeeded), "{}", result.text);
            assert!(result.text.contains("[File read]"));
            assert!(!result.text.contains("not rendered"));
            assert_eq!(observed.try_recv().unwrap(), ReadProgress::Started);
            assert_eq!(
                observed.try_recv().unwrap(),
                ReadProgress::Activity(ReadActivity::FileRead)
            );
        }
        return;
    }

    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    let workspace = tempfile::tempdir().unwrap();
    std::fs::write(workspace.path().join(PENDING_PATH), "not rendered").unwrap();
    let inherited = tempfile::tempdir().unwrap();
    let fresh = tempfile::tempdir().unwrap();
    let directory = inherited.path().join("home/.config/rejentt/sessions");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&directory)
        .unwrap();
    // Model a previous interrupted fixture holding this same device/inode.
    // The real host must refuse it, not infer recovery from a new caller.
    let metadata = std::fs::metadata(workspace.path()).unwrap();
    let marker = directory.join(format!(
        "workspace-{:016x}-{:016x}.process-workspace",
        metadata.dev(),
        metadata.ino()
    ));
    let pending = b"REJENTT_WORKSPACE_PROCESS_PENDING_V1 00000000-0000-0000-0000-000000000001\n";
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&marker)
        .unwrap()
        .write_all(pending)
        .unwrap();

    for probe in ["stale", "fresh"] {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--quiet", "--exact", TEST])
            .current_dir(workspace.path())
            .env(PROBE, probe)
            .env_remove(BLOCKED_CHILD);
        isolate_local_fixture_state(&mut command, inherited.path());
        if probe == "fresh" {
            // Exactly the same isolation applied to each real PTY child.
            isolate_local_fixture_state(&mut command, fresh.path());
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{probe}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read(&marker).unwrap(), pending);
        if probe == "fresh" {
            let fresh_marker = fresh
                .path()
                .join("home/.config/rejentt/sessions")
                .join(marker.file_name().unwrap());
            assert_eq!(
                std::fs::read(&fresh_marker).unwrap(),
                b"REJENTT_PROCESS_LIFETIME_CLEAR_V1\n"
            );
            let lock = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(fresh_marker.with_extension("process-workspace-lock"))
                .unwrap();
            assert_eq!(lock.metadata().unwrap().len(), 0);
            // The lock file is intentionally retained, but the actual owner
            // must have released its exclusive admission lock after settling.
            fs2::FileExt::try_lock_exclusive(&lock).unwrap();
            fs2::FileExt::unlock(&lock).unwrap();
        }
    }
}

pub(super) const BLOCKED_CHILD: &str = "REJENTT_TEST_LOCAL_READ_BLOCKED_CHILD";
pub(super) const PENDING_PATH: &str = "pending.txt";
const WARMUP_PATHS: [&str; 2] = ["first.txt", "second.txt"];

pub(super) fn release_path(name: &str) -> Option<String> {
    (name == PENDING_PATH || WARMUP_PATHS.contains(&name)).then(|| format!("release-{name}"))
}

#[test]
fn shutdown_restores_pty_while_local_worker_is_pending() {
    exercise_local_control(
        "local_read::terminal_tests::shutdown_restores_pty_while_local_worker_is_pending",
        LocalControl::Signal,
    );
}

#[test]
fn ctrl_c_cancels_one_local_task_and_allows_the_next() {
    exercise_local_control(
        "local_read::terminal_tests::ctrl_c_cancels_one_local_task_and_allows_the_next",
        LocalControl::Cancel,
    );
}

#[test]
fn resize_keeps_local_activity_and_cancel_hint_while_worker_is_pending() {
    exercise_local_control(
        "local_read::terminal_tests::resize_keeps_local_activity_and_cancel_hint_while_worker_is_pending",
        LocalControl::Resize,
    );
}

#[test]
fn local_completion_does_not_pull_a_pinned_reader_to_the_tail() {
    exercise_local_control(
        "local_read::terminal_tests::local_completion_does_not_pull_a_pinned_reader_to_the_tail",
        LocalControl::Scrollback,
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LocalControl {
    Signal,
    Cancel,
    Resize,
    Scrollback,
}

fn exercise_local_control(name: &str, control: LocalControl) {
    let cancel = control == LocalControl::Cancel;
    if std::env::var_os(BLOCKED_CHILD).is_some() {
        let workspace = LocalReadWorkspace::capture(&std::env::current_dir().unwrap()).unwrap();
        let code = crate::run_interactive(Some(crate::EventInput::LocalRead(workspace))).unwrap();
        let expected = if control == LocalControl::Signal {
            std::process::ExitCode::from(143)
        } else {
            std::process::ExitCode::SUCCESS
        };
        std::process::exit(if code == expected { 0 } else { 1 });
    }

    let (mut master_fd, mut slave_fd) = (-1, -1);
    // SAFETY: the descriptor slots are valid and all optional pointers are null.
    let opened = unsafe {
        libc::openpty(
            &mut master_fd,
            &mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(opened, 0, "openpty: {}", io::Error::last_os_error());
    // SAFETY: successful openpty returned two distinct, owned descriptors.
    let (mut master, slave) =
        unsafe { (File::from_raw_fd(master_fd), File::from_raw_fd(slave_fd)) };
    for fd in [master_fd, slave_fd] {
        // SAFETY: both descriptors are live for the duration of the test.
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
            0
        );
    }
    let (rows, cols) = if control == LocalControl::Scrollback {
        (9, 32)
    } else {
        (24, 80)
    };
    set_pty_size(slave_fd, rows, cols).unwrap();
    let mode = || {
        let mut t = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: tcgetattr writes the initialized termios into writable storage on success.
        unsafe {
            assert_eq!(libc::tcgetattr(slave_fd, t.as_mut_ptr()), 0);
            t.assume_init()
        }
    };
    let before = mode();
    let temp = tempfile::tempdir().unwrap();
    // A shutdown/resize fixture intentionally exits with its worker still
    // pending. Own its private admission state until that child is reaped;
    // never leave a pending identity claim in another fixture's HOME.
    let private_state = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join(PENDING_PATH), "not rendered").unwrap();
    if cancel {
        std::fs::write(temp.path().join("next.txt"), "not rendered either").unwrap();
    }
    if control == LocalControl::Scrollback {
        for name in WARMUP_PATHS {
            std::fs::write(temp.path().join(name), "not rendered either").unwrap();
        }
    }
    let mut command = Command::new(std::env::current_exe().unwrap());
    isolate_local_fixture_state(&mut command, private_state.path());
    let mut child = command
        .args(["--quiet", "--exact", name])
        .current_dir(temp.path())
        .env(
            BLOCKED_CHILD,
            match control {
                LocalControl::Cancel => "cancel-before-bind",
                LocalControl::Scrollback => "release-after-activity",
                LocalControl::Signal | LocalControl::Resize => "after-activity",
            },
        )
        .env("TERM", "xterm-256color")
        .env(
            "REJENTT_TUI_REDUCED_MOTION",
            if matches!(control, LocalControl::Resize | LocalControl::Scrollback) {
                "1"
            } else {
                "0"
            },
        )
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave.try_clone().unwrap()))
        .spawn()
        .unwrap();
    let result = (|| -> io::Result<()> {
        wait_for_bytes(&mut master, b"local")?;
        if !private_state.path().is_dir() {
            return Err(io::Error::other(
                "private state must outlive the live PTY child",
            ));
        }
        if control == LocalControl::Scrollback {
            for name in WARMUP_PATHS {
                write!(master, "{name}\r")?;
                // Observe a distinct running frame before releasing each
                // worker. A fast result can otherwise retain succeeded
                // unchanged, so the renderer would emit no such bytes.
                wait_for_markers(&mut master, &[name.as_bytes(), b"running"])?;
                std::fs::write(temp.path().join(release_path(name).unwrap()), b"")?;
                wait_for_bytes(&mut master, b"succeeded")?;
            }
        }
        write!(master, "{PENDING_PATH}\r")?;
        if control == LocalControl::Scrollback {
            wait_for_markers(&mut master, &[b"running", b"[File"])?;
            master.write_all(b"\x1b[1;5H")?;
            wait_for_bytes(&mut master, b"\x1b[1;6Hfirst.txt")?;
            std::fs::write(temp.path().join(release_path(PENDING_PATH).unwrap()), b"")?;
            wait_for_bytes(&mut master, b"succeeded")?;
            // If completion had already jumped to the latest turn, its
            // transcript would have been drawn before the succeeded status.
            // Ctrl+End must still produce the pending filename now.
            master.write_all(b"\x1b[1;5F")?;
            // Only the changed cells are painted; the shared second
            // letter 'e' does not appear in the cursor-addressed patch.
            wait_for_markers(
                &mut master,
                &[b"\x1b[1;6Hsecond.txt", b"\x1b[5;6Hp", b"\x1b[5;8Hnding.txt"],
            )?;
            master.write_all(b"\x1b")?;
        } else if cancel {
            // The worker waits before the task starts. Ctrl+C queues one
            // request; the real host handles it when the TaskSession binds.
            wait_for_markers(&mut master, &[b"starting", b"Ctrl+C:"])?;
            master.write_all(b"\x03")?;
            wait_for_bytes(&mut master, b"cancelled")?;
            // The fixture delays only the first path. The same PTY can
            // submit a real new read, without the first task's cancel flag.
            master.write_all(b"next.txt\r")?;
            wait_for_markers(&mut master, &[b"[Cancelled]", b"[File", b"succeeded"])?;
            master.write_all(b"\x1b")?;
        } else if control == LocalControl::Resize {
            // Reduced motion must keep a real running status and the
            // activity visible without drawing the colored working dot.
            wait_for_markers_without(&mut master, &[b"[File", b"running"], "●".as_bytes())?;
            for (rows, cols, cancel_hint, exit_hint) in [
                (
                    9,
                    32,
                    b"\x1b[9;9Hcancel".as_slice(),
                    b"\x1b[9;18HEsc:".as_slice(),
                ),
                (
                    24,
                    80,
                    b"\x1b[23;10Hcancel".as_slice(),
                    b"\x1b[23;19HEsc:".as_slice(),
                ),
            ] {
                set_pty_size(slave_fd, rows, cols)?;
                // The test child does not own the PTY's foreground process group.
                // SAFETY: the child is live and owned by this test.
                if unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGWINCH) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                // Spaces can be cursor jumps in the backend's output.
                // Require a fresh clear and both hints at the new row,
                // not just words left over in bytes from the prior frame.
                wait_for_markers_without(
                    &mut master,
                    &[
                        b"\x1b[2J",
                        b"[File",
                        b"read]",
                        b"running",
                        cancel_hint,
                        exit_hint,
                    ],
                    "●".as_bytes(),
                )?;
            }
            // The worker is still held before reporting a terminal result.
            // The request belongs on the status row even if its transcript
            // line is not visible, and Escape remains available.
            master.write_all(b"\x03")?;
            // The unchanged 'n' in column 4 is not emitted in a diff.
            wait_for_markers(&mut master, &[b"\x1b[21;2H", b"\x1b[21;5Hcelling"])?;
            master.write_all(b"\x1b")?;
        } else {
            // The real task host read a file, but its sink has not returned.
            // The pilot must still show the activity and remain exitable.
            wait_for_markers(&mut master, &[b"running", b"[File", "●".as_bytes()])?;
            // A later repaint while the same host task is still running
            // changes the dot's appearance without rewriting its label.
            wait_for_bytes(&mut master, "●".as_bytes())?;
            // SAFETY: child is still owned by the test and has installed the handler.
            if unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        wait_for_bytes(&mut master, b"\x1b[?1049l")?;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("local pilot child failed"))
                };
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other(
                    "local pilot waited for the worker on exit",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert!(
        private_state.path().is_dir(),
        "private state remains owned through child reaping"
    );
    result.unwrap();
    #[cfg(target_os = "macos")]
    {
        // macOS may set PENDIN until its next empty-input queue inspection.
        let mut available: libc::c_int = -1;
        // SAFETY: live PTY; FIONREAD writes one int without consuming input.
        assert_eq!(
            unsafe { libc::ioctl(slave_fd, libc::FIONREAD, &raw mut available) },
            0
        );
        assert_eq!(available, 0);
    }
    let after = mode();
    assert_eq!(
        (
            after.c_iflag,
            after.c_oflag,
            after.c_cflag,
            after.c_lflag,
            after.c_cc
        ),
        (
            before.c_iflag,
            before.c_oflag,
            before.c_cflag,
            before.c_lflag,
            before.c_cc
        )
    );
}

fn set_pty_size(slave_fd: libc::c_int, ws_row: u16, ws_col: u16) -> io::Result<()> {
    let size = libc::winsize {
        ws_row,
        ws_col,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: size points to an initialized winsize and slave_fd is a live PTY.
    if unsafe { libc::ioctl(slave_fd, libc::TIOCSWINSZ, &size) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn wait_for_bytes(master: &mut File, marker: &[u8]) -> io::Result<()> {
    wait_for_markers(master, &[marker])
}

fn wait_for_markers(master: &mut File, markers: &[&[u8]]) -> io::Result<()> {
    wait_for_output(master, markers, None)
}

fn wait_for_markers_without(
    master: &mut File,
    markers: &[&[u8]],
    forbidden: &[u8],
) -> io::Result<()> {
    wait_for_output(master, markers, Some(forbidden))
}

fn wait_for_output(
    master: &mut File,
    markers: &[&[u8]],
    forbidden: Option<&[u8]>,
) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut collected = Vec::new();
    let mut buf = [0; 4096];
    while Instant::now() < deadline && collected.len() < 32768 {
        let mut fd = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: fd points to a single pollfd for the live master.
        let ready = unsafe { libc::poll(&mut fd, 1, 50) };
        if ready < 0 {
            return Err(io::Error::last_os_error());
        }
        if ready == 0 {
            continue;
        }
        let received = master.read(&mut buf)?;
        if received == 0 {
            break;
        }
        collected.extend_from_slice(&buf[..received]);
        if forbidden.is_some_and(|forbidden| {
            collected
                .windows(forbidden.len())
                .any(|bytes| bytes == forbidden)
        }) {
            return Err(io::Error::other(
                "unexpected working dot with reduced motion",
            ));
        }
        if markers.iter().all(|marker| {
            collected
                .windows(marker.len())
                .any(|bytes| bytes == *marker)
        }) {
            return Ok(());
        }
    }
    let tail_start = collected.len().saturating_sub(2048);
    let output_tail = String::from_utf8_lossy(&collected[tail_start..]);
    Err(io::Error::other(format!(
        "timeout waiting for {:?}; terminal output tail: {:?}",
        markers
            .iter()
            .map(|marker| String::from_utf8_lossy(marker))
            .collect::<Vec<_>>(),
        output_tail
    )))
}
