use super::*;

#[test]
fn task_requires_action_limit_before_loading_saved_selection() {
    let args = [
        "--permission-mode",
        "ask",
        "--goal",
        "Create the requested output",
        "--verified",
        "--verify-file",
        "expected.txt",
    ]
    .map(OsString::from);
    let selection_loads = Cell::new(0);
    let mut input = Cursor::new(Vec::<u8>::new());
    let mut output = Vec::new();
    let mut error = Vec::new();

    let code = run_task_with_selection_loader(
        &args,
        &mut input,
        &mut output,
        &mut error,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        true,
        |_| {
            selection_loads.set(selection_loads.get() + 1);
            Ok(None)
        },
    )
    .expect("report the missing action limit");

    assert_eq!(code, 2);
    assert!(output.is_empty());
    assert!(String::from_utf8(error)
        .unwrap()
        .contains("the following argument is required: --max-actions"));
    assert_eq!(selection_loads.get(), 0);
}

#[test]
fn task_parser_keeps_help_precedence_and_usage_diagnostics() {
    let endpoint = SocketAddr::from(([127, 0, 0, 1], 0));
    let args = ["--unsupported", "--help"].map(OsString::from);
    let (code, output, error) = run(&args, "", endpoint);
    assert_eq!(code, 0);
    assert!(output.contains("--max-actions"));
    assert!(error.is_empty());

    for (argument, message) in [
        ("--goal", "the following argument is required: --goal"),
        ("--unsupported", "unrecognized arguments: --unsupported"),
    ] {
        let (code, output, error) = run(&[OsString::from(argument)], "", endpoint);
        assert_eq!(code, 2);
        assert!(output.is_empty());
        assert!(error.starts_with("usage: rejentt task "));
        assert!(error.ends_with(&format!("rejentt task: error: {message}\n")));
    }
}

#[test]
fn task_history_stream_disconnect_preserves_accepted_pause_checkpoint() {
    struct RejectHistory<'a> {
        checkpoint: &'a Path,
        delivered: Vec<u8>,
        rejected: bool,
    }

    impl Write for RejectHistory<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let event: Value = serde_json::from_slice(bytes).expect("one JSONL record");
            if event["type"] == "task_lifecycle_changed" {
                assert!(
                    self.checkpoint.is_file(),
                    "save accepted pause before history output"
                );
                self.rejected = true;
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "history consumer disconnected",
                ));
            }
            self.delivered.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let fixture = TempWorkspace::new();
    let checkpoint = fixture.root.join("history-pause.json");
    let endpoint = SocketAddr::from(([127, 0, 0, 1], 0));
    let args = [
        OsString::from("--json"),
        OsString::from("--task-history-events"),
        OsString::from("--task-outcome-events"),
        OsString::from("--no-config"),
        OsString::from("--goal"),
        OsString::from("checkpoint after activity"),
        OsString::from("--max-actions"),
        OsString::from("3"),
        OsString::from("--workspace"),
        fixture.path().as_os_str().to_owned(),
        OsString::from("--checkpoint-out"),
        checkpoint.as_os_str().to_owned(),
    ];
    let mut writer = RejectHistory {
        checkpoint: &checkpoint,
        delivered: Vec::new(),
        rejected: false,
    };
    let error = run_task_with_endpoint(
        &args,
        &mut Cursor::new(b"create first.txt original\ncontinue\n"),
        &mut writer,
        &mut Vec::new(),
        endpoint,
    )
    .expect_err("history sink rejection reaches the caller");
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert!(writer.rejected);
    let delivered: Value = serde_json::from_slice(&writer.delivered).unwrap();
    assert_eq!(delivered["type"], "activity_position_updated");

    let saved: Value = serde_json::from_slice(&fs::read(&checkpoint).unwrap()).unwrap();
    let id = saved["tasks"][0]["id"].as_str().expect("saved task ID");
    let first = fixture.path().join("first.txt");
    assert_eq!(fs::read_to_string(&first).unwrap(), "original");
    fs::write(&first, "modified before resume").unwrap();
    let resume_args = [
        OsString::from("--json"),
        OsString::from("--task-history-events"),
        OsString::from("--task-outcome-events"),
        OsString::from("--no-config"),
        OsString::from("--resume"),
        checkpoint.as_os_str().to_owned(),
        OsString::from("--workspace"),
        fixture.path().as_os_str().to_owned(),
        OsString::from("--max-actions"),
        OsString::from("3"),
    ];
    let (code, resumed, diagnostics) = run(
        &resume_args,
        "create second.txt resumed\ncomplete done\n",
        endpoint,
    );
    assert_eq!(code, 0, "{diagnostics}");
    let outcome: Value = serde_json::from_str(resumed.lines().last().unwrap()).unwrap();
    assert_eq!(outcome["type"], "task_outcome");
    assert_eq!(outcome["task_id"], id);
    assert_eq!(outcome["outcome"], "succeeded");
    assert_eq!(
        fs::read_to_string(&first).unwrap(),
        "modified before resume"
    );
    assert_eq!(
        fs::read_to_string(fixture.path().join("second.txt")).unwrap(),
        "resumed"
    );
}

#[test]
fn task_parser_accepts_stream_text_jsonl_with_json() {
    let args = ["--json", "--stream-text-jsonl"].map(OsString::from);

    let parsed = super::options::parse_task_arguments(&args);

    assert!(parsed.is_ok());
    let parsed = parsed.unwrap();
    assert!(parsed.json);
    assert!(parsed.stream_text_jsonl);
}

#[test]
fn task_parser_keeps_text_streaming_and_saved_history_cursor_options_independent() {
    let args = [
        "--json",
        "--stream-text-jsonl",
        "--task-history-events",
        "--task-history-after",
        "cursor",
        "--resume",
        "checkpoint.json",
    ]
    .map(OsString::from);
    let parsed = super::options::parse_task_arguments(&args).unwrap();
    assert!(parsed.json && parsed.stream_text_jsonl && parsed.task_history_events);
    assert_eq!(parsed.task_history_after.as_deref(), Some("cursor"));
}

#[test]
fn task_parser_rejects_stream_text_jsonl_without_json() {
    let args = ["--stream-text-jsonl"].map(OsString::from);

    let error = super::options::parse_task_arguments(&args)
        .err()
        .expect("text streaming needs JSON output");

    assert_eq!(error, "--stream-text-jsonl requires --json");
}

#[test]
fn task_parser_rejects_duplicate_stream_text_jsonl() {
    let args = ["--json", "--stream-text-jsonl", "--stream-text-jsonl"].map(OsString::from);

    let error = super::options::parse_task_arguments(&args)
        .err()
        .expect("text streaming option must be unique");

    assert_eq!(error, "--stream-text-jsonl may be provided only once");
}

#[test]
fn task_session_setup_reports_a_missing_checkpoint_as_usage_error() {
    let fixture = TempWorkspace::new();
    let path = fixture.path().join("missing.checkpoint");
    let args = [
        OsString::from("--resume"),
        path.as_os_str().to_owned(),
        OsString::from("--max-actions"),
        OsString::from("1"),
        OsString::from("--workspace"),
        fixture.path().as_os_str().to_owned(),
        OsString::from("--no-config"),
    ];
    let (code, output, error) = run(&args, "", SocketAddr::from(([127, 0, 0, 1], 0)));
    assert_eq!(code, 2, "{error}");
    assert!(output.is_empty());
    assert!(error.contains(&format!(
        "rejentt task: error: cannot read checkpoint '{}': ",
        path.display()
    )));
}

#[test]
fn task_completion_does_not_save_a_continue_checkpoint() {
    let fixture = TempWorkspace::new();
    let checkpoint = fixture.root.join("unused.checkpoint");
    let args = [
        OsString::from("--goal"),
        OsString::from("Complete the task"),
        OsString::from("--max-actions"),
        OsString::from("1"),
        OsString::from("--workspace"),
        fixture.path().as_os_str().to_owned(),
        OsString::from("--checkpoint-out"),
        checkpoint.as_os_str().to_owned(),
        OsString::from("--no-config"),
    ];
    let (code, output, error) = run(
        &args,
        "complete finished\n",
        SocketAddr::from(([127, 0, 0, 1], 0)),
    );
    assert_eq!(code, 0, "{error}");
    assert!(output.contains("Task outcome: succeeded"));
    assert!(!output.contains("Checkpoint saved:"));
    assert!(!checkpoint.exists());
}

#[test]
fn task_turn_output_failure_stops_before_checkpoint_and_report() {
    struct RejectObservations(Vec<u8>);

    impl Write for RejectObservations {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.starts_with(b"Observation ") {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "observation sink closed",
                ));
            }
            self.0.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let fixture = TempWorkspace::new();
    let checkpoint = fixture.root.join("unused.checkpoint");
    let args = [
        OsString::from("--goal"),
        OsString::from("Create one output file"),
        OsString::from("--max-actions"),
        OsString::from("3"),
        OsString::from("--workspace"),
        fixture.path().as_os_str().to_owned(),
        OsString::from("--checkpoint-out"),
        checkpoint.as_os_str().to_owned(),
        OsString::from("--no-config"),
    ];
    let mut input = Cursor::new(b"create output.txt kept effect\ncontinue\n");
    let mut output = RejectObservations(Vec::new());
    let mut diagnostics = Vec::new();
    let failure = run_task_with_endpoint(
        &args,
        &mut input,
        &mut output,
        &mut diagnostics,
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .expect_err("the observation error reaches the caller");

    assert_eq!(failure.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(failure.to_string(), "observation sink closed");
    assert_eq!(
        fs::read(fixture.path().join("output.txt")).expect("completed action remains"),
        b"kept effect"
    );
    assert!(!checkpoint.exists());
    assert!(!String::from_utf8_lossy(&output.0).contains("Task outcome:"));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn pinned_frontend_model_task_keeps_goal_data_and_cancellation_scoped() {
    use crate::streaming::{JsonlEventReader, StreamEvent, TaskInvocationOutcome};
    use crate::task_lifecycle::{TaskActivityKind, TaskCancellationBinding};
    use std::num::NonZeroUsize;
    use std::sync::Arc;

    const FILE: &str = "private-fixture-path.txt";
    const CONTENT: &str = "private-fixture-file-data";
    const GOAL: &str = "frontend fixture prompt\n/help is text, not a command";
    const ABORTED_GOAL: &str = "do not dispatch this cancelled fixture";
    const DENIED_FILE: &str = "nested/fixture-must-not-be-created.txt";
    const ROOT_GUIDANCE: &str = "root guidance fixture marker";
    const NESTED_GUIDANCE: &str = "nested guidance fixture marker";
    const DENIED_GOAL: &str = "--help";
    const STDIN: &str = "unused-direct-turn-input";

    let fixture = TempWorkspace::new();
    let file = fixture.path().join(FILE);
    fs::write(&file, CONTENT).unwrap();
    fs::write(fixture.path().join("AGENTS.md"), ROOT_GUIDANCE).unwrap();
    fs::create_dir(fixture.path().join("nested")).unwrap();
    fs::write(fixture.path().join("nested/AGENTS.md"), NESTED_GUIDANCE).unwrap();
    let root = Arc::new(crate::tools::capture_workspace_root_at(fixture.path()).unwrap());
    let response = |name, arguments| {
        let mut response: Value = serde_json::from_str(&model_tool(name, arguments)).unwrap();
        response["done"] = json!(true);
        format!("{response}\n")
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut requests = Vec::new();
        for body in [
            response("read_file", json!({"path": FILE})),
            response("complete_task", json!({"result": "fixture complete"})),
            response(
                "create_file",
                json!({"path": DENIED_FILE, "contents":"fixture write"}),
            ),
        ] {
            let mut stream = loop {
                assert!(
                    Instant::now() < deadline,
                    "no fixture request before deadline"
                );
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("accept fixture request: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            requests.push(read_request(&mut stream));
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        assert!(
            matches!(listener.accept(), Err(ref error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        requests
    });

    let run = |goal: &str, expected: TaskInvocationOutcome| {
        let cancelled = expected == TaskInvocationOutcome::Cancelled;
        let binding = Cell::new(None::<TaskCancellationBinding>);
        let args: Vec<OsString> = [
            "--no-config",
            "--permission-mode",
            "ask",
            "--provider",
            "ollama",
            "--model",
            "fixture-model",
            "--goal",
            goal,
            "--max-actions",
            "2",
            "--json",
            "--task-start-event",
            "--task-history-events",
            "--task-outcome-events",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        let bind = |request: TaskCancellationBinding| {
            assert!(binding.take().is_none(), "one bind per invocation");
            if cancelled {
                request.request();
            }
            binding.set(Some(request));
            Ok(())
        };
        let mut output = Vec::new();
        let mut error = Vec::new();
        let mut input = Cursor::new(STDIN.as_bytes());
        let session = TaskSession::with_workspace_root(Arc::clone(&root));
        let session_id = session.id();
        let answer = std::cell::RefCell::new(None);
        let deliver = |session, task, turn, text: &str| {
            assert!(answer
                .borrow_mut()
                .replace((session, task, turn, text.to_owned()))
                .is_none());
        };
        let result = super::runner::run_task_impl(
            &args,
            &mut input,
            &mut output,
            &mut error,
            endpoint,
            super::TaskHost {
                pinned_setup_source: None,
                use_config: false,
                private_lifetime_directory: Some(&fixture.root.join("lifetime")),
                workspace_reads_only: true,
                #[cfg(feature = "interactive-host")]
                reasoning: None,
                auto_workspace_build: false,
                workspace_build_prompt: None,
                question_prompt: None,
                pinned_session: Some(session),
                retained_chat: None,
                bind_cancellation: Some(&bind),
                on_answer: Some(&deliver),
                frontend_usage: false,
                frontend_answers: false,
            },
            |_| panic!("explicit pinned fixture must not load saved routing settings"),
        );
        assert_eq!(
            input.position(),
            0,
            "model-backed work does not read composer input as CLI commands"
        );
        let diagnostic = std::str::from_utf8(&error).unwrap();
        let captured = std::str::from_utf8(&output).unwrap();
        for private in [
            FILE,
            CONTENT,
            "fixture prompt",
            ABORTED_GOAL,
            DENIED_FILE,
            "fixture write",
            STDIN,
        ] {
            assert!(
                !captured.contains(private),
                "{private} leaked into frontend events"
            );
        }
        assert!(!diagnostic.contains(STDIN));
        let mut reader =
            JsonlEventReader::new(output.as_slice(), NonZeroUsize::new(65536).unwrap());
        let mut ids = None;
        let mut file_reads = 0;
        let mut outcome = None;
        while let Some(frame) = reader.next_event().unwrap() {
            assert!(
                outcome.is_none(),
                "terminal outcome must be singular and last"
            );
            match frame.event {
                StreamEvent::TurnStarted { task_id, turn_id } => {
                    assert!(ids.replace((task_id, turn_id)).is_none());
                }
                StreamEvent::TaskActivityRecorded {
                    task_id,
                    turn_id,
                    kind: TaskActivityKind::FileRead,
                    ..
                } => {
                    assert_eq!(ids.as_ref(), Some(&(task_id, turn_id)));
                    file_reads += 1;
                }
                StreamEvent::TaskOutcome {
                    task_id,
                    turn_id,
                    outcome: value,
                } => {
                    assert_eq!(ids.as_ref(), Some(&(task_id, turn_id)));
                    outcome = Some(value);
                }
                _ => {}
            }
        }
        let answer = answer.into_inner();
        if expected == TaskInvocationOutcome::Succeeded {
            let (session, task, turn, text) = answer.expect("host delivered canonical reply");
            assert_eq!(session, session_id);
            assert_eq!(ids.as_ref(), Some(&(task.to_string(), turn.to_string())));
            assert_eq!(text, "fixture complete");
        } else {
            assert!(answer.is_none());
        }
        match expected {
            TaskInvocationOutcome::Failed => {
                let cause = result.expect_err("workspace mutation must be denied");
                assert!(matches!(
                    cause
                        .get_ref()
                        .and_then(|error| error
                            .downcast_ref::<crate::contracts::goal_turn::GoalTurnError>()),
                    Some(
                        crate::contracts::goal_turn::GoalTurnError::PermissionDenied {
                            action: "create_file"
                        }
                    )
                ));
                // A host-policy error must never be reported as task success.
                assert!(outcome.is_none() || outcome == Some(TaskInvocationOutcome::Failed));
            }
            TaskInvocationOutcome::Cancelled => {
                assert_eq!(result.unwrap(), 130, "{diagnostic}");
                assert_eq!(outcome, Some(TaskInvocationOutcome::Cancelled));
            }
            TaskInvocationOutcome::Succeeded => {
                assert_eq!(result.unwrap(), 0, "{diagnostic}");
                assert_eq!(outcome, Some(TaskInvocationOutcome::Succeeded));
            }
            TaskInvocationOutcome::Paused => unreachable!(),
        }
        assert_eq!(
            file_reads,
            usize::from(expected == TaskInvocationOutcome::Succeeded)
        );
        (ids.unwrap(), binding.take().unwrap())
    };

    let (cancelled_ids, cancelled_flag) = run(ABORTED_GOAL, TaskInvocationOutcome::Cancelled);
    let (fresh_ids, fresh_flag) = run(GOAL, TaskInvocationOutcome::Succeeded);
    let (denied_ids, _) = run(DENIED_GOAL, TaskInvocationOutcome::Failed);
    assert_ne!(denied_ids.0, fresh_ids.0);
    assert!(!fixture.path().join(DENIED_FILE).exists());
    assert_ne!(cancelled_ids.0, fresh_ids.0);
    assert_ne!(cancelled_ids.1, fresh_ids.1);
    assert!(!Arc::ptr_eq(&cancelled_flag.flag, &fresh_flag.flag));

    let requests = server.join().expect("finish fixture requests");
    assert_eq!(requests.len(), 3);
    for (index, request) in requests.into_iter().enumerate() {
        let literal_goal = if index < 2 { GOAL } else { DENIED_GOAL };
        let header_end = request
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .unwrap();
        let body: Value = serde_json::from_slice(&request[header_end + 4..]).unwrap();
        assert_eq!(body["model"], "fixture-model");
        assert!(
            body["messages"].as_array().unwrap().iter().any(|message| {
                message["content"]
                    .as_str()
                    .is_some_and(|content| content.contains(literal_goal))
            }),
            "the multiline frontend goal must remain model data"
        );
        let serialized = body.to_string();
        assert!(!serialized.contains(ABORTED_GOAL));
        assert!(!serialized.contains(ROOT_GUIDANCE));
        assert!(!serialized.contains(NESTED_GUIDANCE));
        assert_eq!(serialized.contains(CONTENT), index == 1);
    }
    assert_eq!(fs::read_to_string(&file).unwrap(), CONTENT);
    assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 3);
    assert_eq!(
        fs::read_dir(fixture.path().join("nested")).unwrap().count(),
        1
    );
}

#[test]
fn task_without_verified_mode_keeps_the_existing_caller_directed_flow() {
    let fixture = TempWorkspace::new();
    let mut args = vec![
        "--goal",
        "Create one output file",
        "--max-actions",
        "2",
        "--workspace",
    ]
    .into_iter()
    .map(OsString::from)
    .collect::<Vec<_>>();
    args.push(fixture.path().as_os_str().to_owned());

    let (code, output, error) = run(
        &args,
        "create output.txt original behavior\ncomplete output created\n",
        SocketAddr::from(([127, 0, 0, 1], 0)),
    );

    assert_eq!(code, 0, "{error}");
    assert!(output.contains("Task outcome: succeeded"));
    assert!(output.contains("Actions: 2/2"));
    let report_sections = [
        "Task state:",
        "Task outcome:",
        "Turn state:",
        "Turn outcome:",
        "Actions: 2/2",
        "Task lifecycle history (metadata only):",
        "Turn lifecycle history (metadata only):",
        "Activity history (metadata only):",
    ];
    let positions = report_sections.map(|section| {
        output
            .find(section)
            .unwrap_or_else(|| panic!("missing {section} in {output}"))
    });
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(!output.contains("Verification:"));
    assert_eq!(
        fs::read(fixture.path().join("output.txt")).unwrap(),
        b"original behavior"
    );
}

#[cfg(unix)]
#[test]
fn repeated_task_cancellation_signal_only_sets_its_task_flag() {
    use crate::task_lifecycle::TaskCancellationBinding;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let cancellation = Arc::new(AtomicBool::new(false));
    let cancellation_for_request = Arc::clone(&cancellation);
    let request: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        cancellation_for_request.store(true, Ordering::SeqCst);
    });
    let _registration = TaskCancellationSignal::register_request_for(
        signal_hook::consts::SIGUSR1,
        TaskCancellationBinding {
            flag: Arc::clone(&cancellation),
            signal_pending: Arc::new(AtomicBool::new(false)),
            request,
        },
        false,
    )
    .expect("register task signal");

    for _ in 0..2 {
        // SAFETY: the live registration sends SIGUSR1 to the task cancellation dispatcher.
        unsafe {
            libc::raise(signal_hook::consts::SIGUSR1);
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        while !cancellation.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(cancellation.load(Ordering::SeqCst));
        cancellation.store(false, Ordering::SeqCst);
    }
}

#[cfg(unix)]
#[test]
fn task_cancellation_conditional_shutdown_exits_on_second_signal() {
    use crate::task_lifecycle::TaskCancellationBinding;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const CHILD_DIRECTORY: &str = "REJENTT_TASK_CANCEL_TEST_DIRECTORY";

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if !matches!(self.0.try_wait(), Ok(Some(_))) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    fn wait_for_marker(child: &mut Child, marker: &Path) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if marker.is_file() {
                return Ok(());
            }
            if let Some(status) = child.try_wait()? {
                return Err(io::Error::other(format!(
                    "signal child exited before writing {}: {status}",
                    marker.display()
                )));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("signal child did not write {}", marker.display()),
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    if let Some(directory) = std::env::var_os(CHILD_DIRECTORY) {
        let directory = PathBuf::from(directory);
        let cancellation = Arc::new(AtomicBool::new(false));
        let cancellation_for_request = Arc::clone(&cancellation);
        let request: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            cancellation_for_request.store(true, Ordering::SeqCst);
        });
        let _registration = TaskCancellationSignal::register_request_with_conditional_shutdown(
            TaskCancellationBinding {
                flag: Arc::clone(&cancellation),
                signal_pending: Arc::new(AtomicBool::new(false)),
                request,
            },
        )
        .expect("register first-signal cancellation and second-signal shutdown");
        fs::write(directory.join("ready"), b"ready").expect("publish child readiness");
        while !cancellation.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::write(directory.join("cancelled"), b"cancelled")
            .expect("publish graceful cancellation");
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    let control = crate::test_support::TempDir::with_prefix("rejentt-task-cancel-signals-");
    let directory = control.path();
    let executable = std::env::current_exe().expect("locate the task test executable");
    let child = Command::new(executable)
        .arg("task_cancellation_conditional_shutdown_exits_on_second_signal")
        .arg("--nocapture")
        .env(CHILD_DIRECTORY, directory)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start isolated signal child");
    let mut child = ChildGuard(child);

    wait_for_marker(&mut child.0, &directory.join("ready")).expect("wait for signal child");
    // SAFETY: the child remains alive and owns this PID until the guarded wait below.
    let first_signal = unsafe { libc::kill(child.0.id() as libc::pid_t, libc::SIGINT) };
    assert_eq!(first_signal, 0);
    wait_for_marker(&mut child.0, &directory.join("cancelled"))
        .expect("first SIGINT must request graceful task cancellation");

    // SAFETY: the same child remains alive after graceful cancellation and parks until this signal.
    let second_signal = unsafe { libc::kill(child.0.id() as libc::pid_t, libc::SIGINT) };
    assert_eq!(second_signal, 0);
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("poll signal child") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "second SIGINT did not force the documented exit"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.code(), Some(130));
}
