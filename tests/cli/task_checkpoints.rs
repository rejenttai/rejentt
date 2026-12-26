use super::*;
use rejentt::task_lifecycle::{TaskSession, TaskState};

#[test]
fn task_checkpoint_out_pauses_after_a_completed_turn_and_resume_does_not_replay_actions() {
    let temporary = TempDir::new();
    let workspace = temporary.path().join("task workspace");
    fs::create_dir(&workspace).unwrap();
    let checkpoint = temporary.path().join("task checkpoint.json");
    let checkpoint_arg = checkpoint.to_str().unwrap();
    let original_contents = "prior file contents stay outside the checkpoint";

    let save = run_with_input(
        &workspace,
        &[
            "task",
            "--goal",
            "Save this task",
            "--max-actions",
            "3",
            "--checkpoint-out",
            checkpoint_arg,
        ],
        format!("create \"first file.txt\" {original_contents}\ncontinue\n").as_bytes(),
    );

    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
    assert!(stdout(&save).contains("Task state: running"));
    assert!(stdout(&save).contains("Task outcome: paused (still running)"));
    assert!(!stdout(&save).contains("Task outcome: succeeded"));
    let checkpoint_bytes = fs::read(&checkpoint).unwrap();
    assert!(!checkpoint_bytes
        .windows(original_contents.len())
        .any(|window| window == original_contents.as_bytes()));
    assert_eq!(
        fs::read_to_string(workspace.join("first file.txt")).unwrap(),
        original_contents
    );

    let next_checkpoint = temporary.path().join("next task checkpoint.json");
    let next_checkpoint_arg = next_checkpoint.to_str().unwrap();
    let pause_again = run_with_input(
        &workspace,
        &[
            "task",
            "--resume",
            checkpoint_arg,
            "--max-actions",
            "2",
            "--checkpoint-out",
            next_checkpoint_arg,
        ],
        b"continue\n",
    );

    assert!(pause_again.status.success(), "{}", stderr(&pause_again));
    assert!(stdout(&pause_again).contains("Task outcome: paused (still running)"));
    let next_checkpoint_bytes = fs::read(&next_checkpoint).unwrap();
    assert_ne!(next_checkpoint_bytes, checkpoint_bytes);
    assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);

    let resume = run_with_input(
        &workspace,
        &[
            "task",
            "--resume",
            next_checkpoint_arg,
            "--max-actions",
            "2",
        ],
        b"create \"second file.txt\" fresh turn\ncomplete resumed task\n",
    );

    assert!(resume.status.success(), "{}", stderr(&resume));
    assert!(stdout(&resume).contains("Task outcome: succeeded"));
    assert_eq!(stdout(&resume).matches("TurnCreated {").count(), 3);
    assert_eq!(
        fs::read_to_string(workspace.join("first file.txt")).unwrap(),
        original_contents
    );
    assert_eq!(
        fs::read_to_string(workspace.join("second file.txt")).unwrap(),
        "fresh turn"
    );
    assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);
    assert_eq!(fs::read(&next_checkpoint).unwrap(), next_checkpoint_bytes);
}

#[test]
fn task_json_keeps_stdout_parseable_across_checkpoint_and_resume() {
    let temporary = TempDir::new();
    let workspace = temporary.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let checkpoint = temporary.path().join("checkpoint.json");
    let checkpoint = checkpoint.to_str().unwrap();

    let saved = run_with_input(
        &workspace,
        &[
            "task",
            "--json",
            "--no-config",
            "--goal",
            "private-goal-sentinel",
            "--max-actions",
            "3",
            "--checkpoint-out",
            checkpoint,
        ],
        b"create first.txt private-content-sentinel\ncontinue\n",
    );
    assert!(saved.status.success(), "{}", stderr(&saved));
    let saved_stderr = stderr(&saved);
    assert!(saved_stderr.contains("action 1/3>"));
    assert!(saved_stderr.contains("Task outcome: paused (still running)"));
    assert!(!saved_stderr.contains("activity_position_updated"));
    assert_eq!(
        fs::read_to_string(workspace.join("first.txt")).unwrap(),
        "private-content-sentinel"
    );

    // Distinguish a fresh workspace read from replay or reapplying the create.
    fs::write(workspace.join("first.txt"), "changed between invocations").unwrap();
    let resumed = run_with_input(
        &workspace,
        &[
            "task",
            "--json",
            "--no-config",
            "--resume",
            checkpoint,
            "--max-actions",
            "3",
        ],
        b"read first.txt\ncreate second.txt after resume\ncomplete done\n",
    );
    assert!(resumed.status.success(), "{}", stderr(&resumed));
    let resumed_stderr = stderr(&resumed);
    assert!(resumed_stderr.contains("action 1/3>"));
    assert!(resumed_stderr.contains("Task outcome: succeeded"));
    assert!(resumed_stderr.contains("changed between invocations"));
    assert!(!resumed_stderr.contains("activity_position_updated"));
    assert_eq!(
        fs::read_to_string(workspace.join("first.txt")).unwrap(),
        "changed between invocations"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("second.txt")).unwrap(),
        "after resume"
    );

    let events = |output: &Output| {
        let stdout = stdout(output);
        assert!(!stdout.contains("private-goal-sentinel"));
        assert!(!stdout.contains("private-content-sentinel"));
        assert!(!stdout.contains("changed between invocations"));
        let records: Vec<serde_json::Value> = stdout
            .lines()
            .map(|line| serde_json::from_str(line).expect("every stdout line is a JSON event"))
            .collect();
        assert_eq!(records.len(), 1, "{stdout}");
        let event = &records[0];
        assert!(event["task_id"].is_string());
        records.into_iter().next().unwrap()
    };
    let saved = events(&saved);
    let resumed = events(&resumed);
    let snapshot = |event: &serde_json::Value| {
        let mut normalized = event.clone();
        normalized["task_id"] = serde_json::json!("<task-id>");
        for field in ["lifecycle_position", "activity_position"] {
            assert!(normalized[field].as_u64().is_some());
            normalized[field] = serde_json::json!("<position>");
        }
        normalized
    };
    let expected_snapshot = serde_json::json!({
        "version": 1,
        "sequence": 1,
        "type": "activity_position_updated",
        "task_id": "<task-id>",
        "lifecycle_position": "<position>",
        "activity_position": "<position>",
    });
    assert_eq!(snapshot(&saved), expected_snapshot);
    assert_eq!(snapshot(&resumed), expected_snapshot);
    assert_eq!(saved["task_id"], resumed["task_id"]);
    for field in ["lifecycle_position", "activity_position"] {
        assert!(resumed[field].as_u64().unwrap() > saved[field].as_u64().unwrap());
    }
}

#[test]
fn task_json_outcome_distinguishes_saved_pause_from_resume_success() {
    let temporary = TempDir::new();
    let workspace = temporary.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let checkpoint = temporary.path().join("private-checkpoint-name.json");
    let checkpoint = checkpoint.to_str().unwrap();
    let common = [
        "task",
        "--json",
        "--task-outcome-events",
        "--no-config",
        "--max-actions",
        "3",
    ];
    let saved = run_with_input(
        &workspace,
        &[
            common.as_slice(),
            &["--goal", "private-goal", "--checkpoint-out", checkpoint],
        ]
        .concat(),
        b"create first.txt private-content\ncontinue\n",
    );
    assert!(saved.status.success(), "{}", stderr(&saved));
    assert!(Path::new(checkpoint).is_file());
    let saved_events = task_outcome_events(&saved, "paused");
    assert!(!stdout(&saved).contains("private-"));
    fs::write(workspace.join("first.txt"), "modified after pause").unwrap();
    let resumed = run_with_input(
        &workspace,
        &[common.as_slice(), &["--resume", checkpoint]].concat(),
        b"read first.txt\ncomplete done\n",
    );
    assert!(resumed.status.success(), "{}", stderr(&resumed));
    let resumed_events = task_outcome_events(&resumed, "succeeded");
    assert_eq!(
        saved_events.last().unwrap()["task_id"],
        resumed_events.last().unwrap()["task_id"]
    );
    assert_ne!(
        saved_events.last().unwrap()["turn_id"],
        resumed_events.last().unwrap()["turn_id"]
    );
    assert!(stderr(&resumed).contains("modified after pause"));
    assert!(!stdout(&resumed).contains("modified after pause"));
}

#[test]
fn task_json_outcome_reports_failure_and_cancellation_without_later_effects() {
    let workspace = TempDir::new();
    for (command, code, outcome) in [
        ("delete private-path", 1, "failed"),
        ("cancel", 130, "cancelled"),
    ] {
        let output = run_with_input(
            workspace.path(),
            &[
                "task",
                "--json",
                "--task-outcome-events",
                "--no-config",
                "--goal",
                "private-goal",
                "--max-actions",
                "2",
            ],
            format!("{command}\ncreate unexpected.txt should-not-run\n").as_bytes(),
        );
        assert_eq!(output.status.code(), Some(code), "{}", stderr(&output));
        task_outcome_events(&output, outcome);
        assert!(!stdout(&output).contains("private-"));
        assert!(!workspace.path().join("unexpected.txt").exists());
    }
}

#[test]
fn task_json_outcome_does_not_claim_pause_when_checkpoint_publication_fails() {
    let workspace = TempDir::new();
    let checkpoint = workspace.path().join("occupied-by-action.json");
    let output = run_with_input(
        workspace.path(),
        &[
            "task",
            "--json",
            "--task-outcome-events",
            "--no-config",
            "--goal",
            "Test checkpoint publication",
            "--max-actions",
            "3",
            "--checkpoint-out",
            checkpoint.to_str().unwrap(),
        ],
        b"create occupied-by-action.json keep existing file\ncontinue\n",
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("action 2/3>"));
    assert_eq!(
        fs::read_to_string(checkpoint).unwrap(),
        "keep existing file"
    );
    let stdout = stdout(&output);
    let events: Vec<serde_json::Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("every stdout line is a JSON event"))
        .collect();
    assert!(!events.is_empty());
    assert!(events
        .iter()
        .all(|event| event["type"] == "activity_position_updated"));
}

fn task_outcome_events(output: &Output, outcome: &str) -> Vec<serde_json::Value> {
    let stdout = stdout(output);
    let events: Vec<serde_json::Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("every stdout line is a JSON event"))
        .collect();
    assert!(events.len() >= 2, "{stdout}");
    let (last, positions) = events.split_last().unwrap();
    for (index, item) in events.iter().enumerate() {
        assert_eq!(item["version"], 1);
        assert_eq!(item["sequence"], index + 1);
        assert_eq!(item["task_id"], last["task_id"]);
    }
    assert!(positions
        .iter()
        .all(|value| value["type"] == "activity_position_updated"));
    assert_eq!(last["type"], "task_outcome");
    assert_eq!(last["outcome"], outcome);
    assert!(last["turn_id"].is_string());
    assert_eq!(last.as_object().unwrap().len(), 6);
    events
}

#[test]
fn task_json_is_opt_in_and_legacy_event_destination_is_unchanged() {
    let workspace = TempDir::new();
    let body = &[
        "task",
        "--no-config",
        "--goal",
        "Sample task",
        "--max-actions",
        "1",
    ];
    for extra in [vec![], vec!["--stream-events-jsonl"]] {
        let args = [body.as_slice(), &extra].concat();
        let output = run_with_input(workspace.path(), &args, b"complete done\n");
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(stdout(&output).contains("Task outcome: succeeded"));
        assert!(!stdout(&output).contains("activity_position_updated"));
        assert_eq!(
            stderr(&output).contains("activity_position_updated"),
            !extra.is_empty()
        );
    }

    let args = [body.as_slice(), &["--json", "--stream-events-jsonl"]].concat();
    let invalid = run_with_input(workspace.path(), &args, b"");
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
    assert!(stderr(&invalid).contains("--json cannot be combined"));

    let args = [body.as_slice(), &["--task-outcome-events"]].concat();
    let invalid = run_with_input(workspace.path(), &args, b"");
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
    assert!(stderr(&invalid).contains("--task-outcome-events requires --json"));
}

#[test]
fn task_checkpoint_out_failure_keeps_completed_workspace_actions_without_saving_checkpoint() {
    let temporary = TempDir::new();
    let workspace = temporary.path().join("task workspace");
    fs::create_dir(&workspace).unwrap();
    let checkpoint = temporary.path().join("running task checkpoint.json");
    let checkpoint_arg = checkpoint.to_str().unwrap();
    let save = run_with_input(
        &workspace,
        &[
            "task",
            "--goal",
            "Save a running task before the failed turn",
            "--max-actions",
            "3",
            "--checkpoint-out",
            checkpoint_arg,
        ],
        b"create \"first file.txt\" saved before resume\ncontinue\n",
    );

    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
    assert!(stdout(&save).contains("Task state: running"));
    assert!(stdout(&save).contains("Task outcome: paused (still running)"));
    let checkpoint_bytes = fs::read(&checkpoint).unwrap();

    let next_checkpoint = temporary.path().join("next task checkpoint.json");
    let failed = run_with_input(
        &workspace,
        &[
            "task",
            "--resume",
            checkpoint_arg,
            "--max-actions",
            "3",
            "--checkpoint-out",
            next_checkpoint.to_str().unwrap(),
        ],
        b"create \"completed before failure.txt\" remains in workspace\n",
    );

    assert_eq!(failed.status.code(), Some(1), "{}", stderr(&failed));
    assert!(stdout(&failed).contains("Task outcome: failed"));
    assert!(!stdout(&failed).contains("Task outcome: paused"));
    assert!(!stdout(&failed).contains("Task outcome: succeeded"));
    assert!(!stdout(&failed).contains("Checkpoint saved:"));
    assert_eq!(
        fs::read_to_string(workspace.join("completed before failure.txt")).unwrap(),
        "remains in workspace"
    );
    assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);
    assert!(!next_checkpoint.exists());
}

#[test]
fn task_resume_after_interrupted_file_creation_retries_from_the_original_checkpoint() {
    const FILE_NAME: &str = "interrupted effect.txt";
    const FILE_CONTENTS: &str = "interrupted workspace effect bytes café λ";

    let temporary = TempDir::new();
    let workspace = temporary.path().join("task workspace");
    fs::create_dir(&workspace).unwrap();
    let workspace_arg = workspace.to_str().unwrap();
    let checkpoint = temporary.path().join("original task checkpoint.json");
    let checkpoint_arg = checkpoint.to_str().unwrap();
    let next_checkpoint = temporary.path().join("later task checkpoint.json");
    let next_checkpoint_arg = next_checkpoint.to_str().unwrap();

    let save = run_with_input_before_deadline(
        temporary.path(),
        &[
            "task",
            "--goal",
            "Resume after an interrupted workspace effect",
            "--max-actions",
            "2",
            "--workspace",
            workspace_arg,
            "--checkpoint-out",
            checkpoint_arg,
        ],
        b"continue\n",
    );

    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
    assert!(stdout(&save).contains("Task outcome: paused (still running)"));
    assert!(!workspace.join(FILE_NAME).exists());
    let checkpoint_bytes = fs::read(&checkpoint).unwrap();
    assert!(!checkpoint_bytes
        .windows(FILE_CONTENTS.len())
        .any(|window| window == FILE_CONTENTS.as_bytes()));

    let mut child = KillOnDrop(
        command(
            Some(temporary.path()),
            &[
                "task",
                "--resume",
                checkpoint_arg,
                "--max-actions",
                "6",
                "--workspace",
                workspace_arg,
                "--checkpoint-out",
                next_checkpoint_arg,
            ],
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start interrupted checkpoint resume"),
    );
    let mut stdin = child.0.stdin.take().expect("piped stdin");
    let (receiver, reader_threads) = spawn_task_cli_output_readers(&mut child.0);

    let mut output = Vec::new();
    let mut error = Vec::new();
    read_task_cli_until_prompt(&receiver, &mut output, &mut error, 1, 0);
    writeln!(stdin, "create \"{FILE_NAME}\" {FILE_CONTENTS}").unwrap();
    stdin.flush().unwrap();

    let creation_observation = format!(
        "Observation 1: created {FILE_NAME} ({} bytes)\n",
        FILE_CONTENTS.len()
    );
    read_task_cli_until_prompt(&receiver, &mut output, &mut error, 2, 1);
    read_task_cli_until_stdout_contains(&receiver, &mut output, &mut error, &creation_observation);
    assert!(String::from_utf8_lossy(&output).ends_with(&creation_observation));
    assert_eq!(
        fs::read(workspace.join(FILE_NAME)).unwrap(),
        FILE_CONTENTS.as_bytes()
    );
    assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);
    assert!(!next_checkpoint.exists());

    child
        .0
        .kill()
        .expect("stop resumed process at the next action prompt");
    drop(stdin);
    let interrupted_status = child.0.wait().expect("reap interrupted process");
    assert!(!interrupted_status.success());
    for message in receiver {
        match message {
            TaskCliOutput::Stdout(bytes) => output.extend(bytes),
            TaskCliOutput::Stderr(bytes) => error.extend(bytes),
        }
    }
    for reader_thread in reader_threads {
        reader_thread.join().expect("join CLI stream reader");
    }

    let interrupted_output = String::from_utf8(output).unwrap();
    assert!(interrupted_output.contains(&creation_observation));
    assert!(!interrupted_output.contains("Task outcome:"));
    assert!(!interrupted_output.contains("Turn outcome:"));
    assert!(!next_checkpoint.exists());
    assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);

    let retry_action = format!("create \"{FILE_NAME}\" {FILE_CONTENTS}\n");
    let retry = run_with_input_before_deadline(
        temporary.path(),
        &[
            "task",
            "--resume",
            checkpoint_arg,
            "--max-actions",
            "3",
            "--workspace",
            workspace_arg,
        ],
        retry_action.as_bytes(),
    );

    assert_eq!(retry.status.code(), Some(1), "{}", stderr(&retry));
    let retry_output = stdout(&retry);
    assert!(retry_output.contains(&format!(
        "Observation 1: create {FILE_NAME} failed: workspace file creation failed: file already exists\n"
    )));
    assert!(retry_output.contains("Task state: failed"));
    assert!(retry_output.contains("Task outcome: failed"));
    assert!(retry_output.contains("Turn state: failed"));
    assert!(retry_output
        .contains("Turn outcome: failure: workspace file creation failed: file already exists"));
    assert!(!retry_output.contains("Task outcome: succeeded"));
    assert_eq!(
        fs::read(workspace.join(FILE_NAME)).unwrap(),
        FILE_CONTENTS.as_bytes()
    );
    assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);
    assert!(!next_checkpoint.exists());
}

#[test]
fn task_resume_after_interrupted_directory_creation_retries_from_the_original_checkpoint() {
    const DIRECTORY_NAME: &str = "interrupted directory";

    let temporary = TempDir::new();
    let workspace = temporary.path().join("task workspace");
    fs::create_dir(&workspace).unwrap();
    let directory = workspace.join(DIRECTORY_NAME);
    assert!(!directory.exists());

    let workspace_arg = workspace.to_str().unwrap();
    let checkpoint = temporary.path().join("original task checkpoint.json");
    let checkpoint_arg = checkpoint.to_str().unwrap();
    let next_checkpoint = temporary.path().join("later task checkpoint.json");
    let next_checkpoint_arg = next_checkpoint.to_str().unwrap();

    let save = run_with_input_before_deadline(
        temporary.path(),
        &[
            "task",
            "--goal",
            "Resume after an interrupted workspace effect",
            "--max-actions",
            "2",
            "--workspace",
            workspace_arg,
            "--checkpoint-out",
            checkpoint_arg,
        ],
        b"continue\n",
    );

    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
    assert!(stdout(&save).contains("Task outcome: paused (still running)"));
    assert!(!directory.exists());
    let checkpoint_bytes = fs::read(&checkpoint).unwrap();

    let mut child = KillOnDrop(
        command(
            Some(temporary.path()),
            &[
                "task",
                "--resume",
                checkpoint_arg,
                "--max-actions",
                "6",
                "--workspace",
                workspace_arg,
                "--checkpoint-out",
                next_checkpoint_arg,
            ],
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start interrupted checkpoint resume"),
    );
    let mut stdin = child.0.stdin.take().expect("piped stdin");
    let (receiver, reader_threads) = spawn_task_cli_output_readers(&mut child.0);

    let mut output = Vec::new();
    let mut error = Vec::new();
    read_task_cli_until_prompt(&receiver, &mut output, &mut error, 1, 0);
    writeln!(stdin, "mkdir \"{DIRECTORY_NAME}\"").unwrap();
    stdin.flush().unwrap();

    let creation_observation = format!("Observation 1: created directory {DIRECTORY_NAME}\n");
    read_task_cli_until_prompt(&receiver, &mut output, &mut error, 2, 1);
    read_task_cli_until_stdout_contains(&receiver, &mut output, &mut error, &creation_observation);
    assert!(String::from_utf8_lossy(&output).ends_with(&creation_observation));
    assert!(directory.is_dir());
    assert!(fs::read_dir(&directory).unwrap().next().is_none());
    assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);
    assert!(!next_checkpoint.exists());

    child
        .0
        .kill()
        .expect("stop resumed process at the next action prompt");
    drop(stdin);
    let interrupted_status = child.0.wait().expect("reap interrupted process");
    assert!(!interrupted_status.success());
    for message in receiver {
        match message {
            TaskCliOutput::Stdout(bytes) => output.extend(bytes),
            TaskCliOutput::Stderr(bytes) => error.extend(bytes),
        }
    }
    for reader_thread in reader_threads {
        reader_thread.join().expect("join CLI stream reader");
    }

    let interrupted_output = String::from_utf8(output).unwrap();
    assert!(interrupted_output.contains(&creation_observation));
    assert!(!interrupted_output.contains("Task outcome:"));
    assert!(!interrupted_output.contains("Turn outcome:"));
    assert!(!next_checkpoint.exists());
    assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);

    let retry = run_with_input_before_deadline(
        temporary.path(),
        &[
            "task",
            "--resume",
            checkpoint_arg,
            "--max-actions",
            "3",
            "--workspace",
            workspace_arg,
            "--checkpoint-out",
            next_checkpoint_arg,
        ],
        format!("mkdir \"{DIRECTORY_NAME}\"\n").as_bytes(),
    );

    assert_eq!(retry.status.code(), Some(1), "{}", stderr(&retry));
    let retry_output = stdout(&retry);
    assert!(retry_output.contains(&format!(
        "Observation 1: mkdir {DIRECTORY_NAME} failed: workspace directory creation failed: path already exists"
    )));
    assert!(retry_output.contains("Task state: failed"));
    assert!(retry_output.contains("Task outcome: failed"));
    assert!(retry_output.contains("Turn state: failed"));
    assert!(retry_output.contains(
        "Turn outcome: failure: workspace directory creation failed: path already exists"
    ));
    assert!(!retry_output.contains("Task outcome: succeeded"));
    assert!(directory.is_dir());
    assert!(fs::read_dir(&directory).unwrap().next().is_none());
    assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);
    assert!(!next_checkpoint.exists());
}

#[test]
fn task_resume_after_interrupted_text_replacement_retries_from_the_original_checkpoint() {
    const FILE_NAME: &str = "interrupted replacement.txt";
    const MATCH_TEXT: &str = "INTERRUPTED_REPLACE_MATCH_172";
    const REPLACEMENT_TEXT: &str = "INTERRUPTED_REPLACE_RESULT_172";

    let temporary = TempDir::new();
    let workspace = temporary.path().join("task workspace");
    fs::create_dir(&workspace).unwrap();
    let file_path = workspace.join(FILE_NAME);
    let workspace_arg = workspace.to_str().unwrap();
    let checkpoint = temporary.path().join("original task checkpoint.json");
    let checkpoint_arg = checkpoint.to_str().unwrap();
    let next_checkpoint = temporary.path().join("later task checkpoint.json");
    let next_checkpoint_arg = next_checkpoint.to_str().unwrap();
    let original_bytes = format!("before {MATCH_TEXT} after\n").into_bytes();
    let replaced_bytes = format!("before {REPLACEMENT_TEXT} after\n").into_bytes();
    fs::write(&file_path, &original_bytes).unwrap();

    let save = run_with_input_before_deadline(
        temporary.path(),
        &[
            "task",
            "--goal",
            "Resume after an interrupted text replacement",
            "--max-actions",
            "2",
            "--workspace",
            workspace_arg,
            "--checkpoint-out",
            checkpoint_arg,
        ],
        b"continue\n",
    );

    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
    assert!(stdout(&save).contains("Task state: running"));
    assert!(stdout(&save).contains("Task outcome: paused (still running)"));
    assert_eq!(fs::read(&file_path).unwrap(), original_bytes);
    let checkpoint_bytes = fs::read(&checkpoint).unwrap();
    assert!(!checkpoint_bytes
        .windows(MATCH_TEXT.len())
        .any(|window| window == MATCH_TEXT.as_bytes()));

    let mut child = KillOnDrop(
        command(
            Some(temporary.path()),
            &[
                "task",
                "--resume",
                checkpoint_arg,
                "--max-actions",
                "6",
                "--workspace",
                workspace_arg,
                "--checkpoint-out",
                next_checkpoint_arg,
            ],
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start interrupted checkpoint resume"),
    );
    let mut stdin = child.0.stdin.take().expect("piped stdin");
    let (receiver, reader_threads) = spawn_task_cli_output_readers(&mut child.0);

    let mut output = Vec::new();
    let mut error = Vec::new();
    read_task_cli_until_prompt(&receiver, &mut output, &mut error, 1, 0);
    writeln!(
        stdin,
        "replace \"{FILE_NAME}\" {MATCH_TEXT} => {REPLACEMENT_TEXT}"
    )
    .unwrap();
    stdin.flush().unwrap();

    read_task_cli_until_prompt(&receiver, &mut output, &mut error, 2, 1);
    let replacement_observation = format!("Observation 1: replaced text in {FILE_NAME}");
    read_task_cli_until_stdout_contains(
        &receiver,
        &mut output,
        &mut error,
        &replacement_observation,
    );
    assert!(String::from_utf8_lossy(&output).contains(&replacement_observation));
    assert_eq!(fs::read(&file_path).unwrap(), replaced_bytes);
    assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);
    assert!(!next_checkpoint.exists());

    child
        .0
        .kill()
        .expect("stop resumed process at the next action prompt");
    let interrupted_status = child.0.wait().expect("reap interrupted process");
    drop(stdin);
    assert!(!interrupted_status.success());
    for message in receiver {
        match message {
            TaskCliOutput::Stdout(bytes) => output.extend(bytes),
            TaskCliOutput::Stderr(bytes) => error.extend(bytes),
        }
    }
    for reader_thread in reader_threads {
        reader_thread.join().expect("join CLI stream reader");
    }

    let interrupted_output = String::from_utf8(output).unwrap();
    assert!(interrupted_output.contains(&replacement_observation));
    assert!(!interrupted_output.contains("Task outcome:"));
    assert!(!interrupted_output.contains("Turn outcome:"));
    assert!(!next_checkpoint.exists());
    assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);
    let bytes_before_retry = fs::read(&file_path).unwrap();
    assert_eq!(bytes_before_retry, replaced_bytes);

    let retry_action = format!("replace \"{FILE_NAME}\" {MATCH_TEXT} => {REPLACEMENT_TEXT}\n");
    let retry = run_with_input_before_deadline(
        temporary.path(),
        &[
            "task",
            "--resume",
            checkpoint_arg,
            "--max-actions",
            "3",
            "--workspace",
            workspace_arg,
            "--checkpoint-out",
            next_checkpoint_arg,
        ],
        retry_action.as_bytes(),
    );

    assert_eq!(retry.status.code(), Some(1), "{}", stderr(&retry));
    let retry_output = stdout(&retry);
    assert!(retry_output.contains(&format!(
        "Observation 1: replacement in {FILE_NAME} failed: workspace text replacement failed: match text was not found"
    )));
    assert!(retry_output.contains("Task state: failed"));
    assert!(retry_output.contains("Task outcome: failed"));
    assert!(retry_output.contains("Turn state: failed"));
    assert!(retry_output.contains(
        "Turn outcome: failure: workspace text replacement failed: match text was not found"
    ));
    assert!(!retry_output.contains("Task outcome: succeeded"));
    assert_eq!(fs::read(&file_path).unwrap(), bytes_before_retry);
    assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);
    assert!(!next_checkpoint.exists());
}

#[test]
fn task_checkpoint_output_collision_is_rejected_before_workspace_actions() {
    let temporary = TempDir::new();
    let workspace = temporary.path().join("task workspace");
    fs::create_dir(&workspace).unwrap();
    let checkpoint = temporary.path().join("existing checkpoint.json");
    fs::write(&checkpoint, b"keep existing checkpoint").unwrap();

    let output = run(
        Some(&workspace),
        &[
            "task",
            "--goal",
            "Do not run before checkpoint collision is found",
            "--max-actions",
            "2",
            "--checkpoint-out",
            checkpoint.to_str().unwrap(),
        ],
    );

    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("already exists"));
    assert!(!workspace.join("must-not-exist.txt").exists());
    assert_eq!(fs::read(&checkpoint).unwrap(), b"keep existing checkpoint");
}

#[test]
fn task_resume_rejects_malformed_and_oversized_checkpoints_before_actions() {
    for (name, bytes, expected_error) in [
        (
            "malformed.json",
            b"not a checkpoint".to_vec(),
            "invalid TaskSession checkpoint",
        ),
        (
            "oversized.json",
            vec![b' '; 1_048_577],
            "checkpoint exceeds 1048576 bytes",
        ),
    ] {
        let temporary = TempDir::new();
        let workspace = temporary.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let checkpoint = temporary.path().join(name);
        fs::write(&checkpoint, bytes).unwrap();

        let output = run(
            Some(&workspace),
            &[
                "task",
                "--resume",
                checkpoint.to_str().unwrap(),
                "--max-actions",
                "2",
            ],
        );

        assert_eq!(output.status.code(), Some(2));
        assert!(stderr(&output).contains(expected_error));
        assert!(stdout(&output).is_empty());
        assert!(!workspace.join("must-not-exist.txt").exists());
    }
}

#[test]
fn task_resume_rejects_a_directory_without_producing_task_output() {
    let temporary = TempDir::new();
    let workspace = temporary.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let checkpoint = temporary.path().join("checkpoint");
    fs::create_dir(&checkpoint).unwrap();

    let output = run(
        Some(&workspace),
        &[
            "task",
            "--resume",
            checkpoint.to_str().unwrap(),
            "--max-actions",
            "2",
            "--json",
        ],
    );

    assert_eq!(output.status.code(), Some(2));
    assert!(stdout(&output).is_empty());
    assert!(stderr(&output).contains("cannot read checkpoint"));
    #[cfg(unix)]
    assert!(stderr(&output).contains("checkpoint must be a regular file"));
    assert_eq!(fs::read_dir(&workspace).unwrap().count(), 0);
}

#[test]
fn task_resume_rejects_unsupported_terminal_and_ambiguous_checkpoints() {
    let temporary = TempDir::new();
    let workspace = temporary.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let running = checkpoint_with_tasks(&workspace, 1, false);

    let mut unsupported: serde_json::Value = serde_json::from_slice(&running).unwrap();
    unsupported["version"] = serde_json::json!(4);
    let terminal = checkpoint_with_tasks(&workspace, 1, true);
    let ambiguous = checkpoint_with_tasks(&workspace, 2, false);
    let cases = [
        (
            "unsupported.json",
            serde_json::to_vec(&unsupported).unwrap(),
            "unsupported TaskSession checkpoint version 4",
        ),
        (
            "terminal.json",
            terminal,
            "checkpoint task must be running, found succeeded",
        ),
        (
            "ambiguous.json",
            ambiguous,
            "checkpoint must contain exactly one task, found 2",
        ),
    ];

    for (name, bytes, expected_error) in cases {
        let checkpoint = temporary.path().join(name);
        fs::write(&checkpoint, bytes).unwrap();
        let output = run(
            Some(&workspace),
            &[
                "task",
                "--resume",
                checkpoint.to_str().unwrap(),
                "--max-actions",
                "2",
            ],
        );

        assert_eq!(output.status.code(), Some(2));
        assert!(stderr(&output).contains(expected_error));
        assert!(stdout(&output).is_empty());
        assert!(!workspace.join("must-not-exist.txt").exists());
    }
}

#[test]
fn task_resume_uses_explicit_workspace_without_changing_the_caller_directory() {
    let temporary = TempDir::new();
    let workspace = temporary.path().join("saved workspace");
    let caller_directory = temporary.path().join("different caller directory");
    fs::create_dir(&workspace).unwrap();
    fs::create_dir(&caller_directory).unwrap();
    let checkpoint = temporary.path().join("saved task.json");
    fs::write(&checkpoint, checkpoint_with_tasks(&workspace, 1, false)).unwrap();

    let mismatch = run(
        Some(&caller_directory),
        &[
            "task",
            "--resume",
            checkpoint.to_str().unwrap(),
            "--max-actions",
            "1",
        ],
    );
    assert_eq!(mismatch.status.code(), Some(2));
    assert!(stderr(&mismatch).contains("workspace binding"));
    assert!(stdout(&mismatch).is_empty());

    let resumed = run_with_input(
        &caller_directory,
        &[
            "task",
            "--resume",
            checkpoint.to_str().unwrap(),
            "--max-actions",
            "1",
            "--workspace",
            workspace.to_str().unwrap(),
        ],
        b"complete restored task\n",
    );

    assert!(resumed.status.success(), "{}", stderr(&resumed));
    assert!(stdout(&resumed).contains("Task outcome: succeeded"));
    assert!(!caller_directory.join("result.txt").exists());
}

fn checkpoint_with_tasks(workspace: &Path, task_count: usize, terminal_first: bool) -> Vec<u8> {
    let mut session = TaskSession::new_in_workspace(workspace).unwrap();
    for index in 0..task_count {
        let task = session.create_task(format!("stored task {index}"));
        task.transition(TaskState::Running).unwrap();
        if terminal_first && index == 0 {
            task.transition(TaskState::Succeeded).unwrap();
        }
    }
    session.export_checkpoint().unwrap()
}
