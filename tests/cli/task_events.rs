use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

#[test]
fn task_json_history_events_advance_through_a_live_invocations_turns() {
    let workspace = TempDir::new();
    let mut child = KillOnDrop::spawn(command(
        Some(workspace.path()),
        &[
            "task",
            "--json",
            "--task-history-events",
            "--task-outcome-events",
            "--no-config",
            "--goal",
            "private-history-goal",
            "--max-actions",
            "4",
        ],
    ))
    .expect("start live Rejentt task");
    let config_root = child._config_root.path().to_owned();
    let mut input = child.child.stdin.take().expect("piped task input");
    let (receiver, readers) = spawn_task_cli_output_readers(&mut child.child);
    let mut output = Vec::new();
    let mut error = Vec::new();
    input
        .write_all(b"create first.txt private-history-content\ncontinue\n")
        .unwrap();
    read_task_cli_until_stdout_contains(
        &receiver,
        &mut output,
        &mut error,
        "task_activity_recorded",
    );
    assert!(
        child.child.try_wait().unwrap().is_none(),
        "first page must be live"
    );
    assert!(
        config_root.is_dir(),
        "private state owner must outlive the live child"
    );
    input.write_all(b"read first.txt\ncomplete done\n").unwrap();
    drop(input);
    read_task_cli_until_stdout_contains(&receiver, &mut output, &mut error, "task_outcome");
    let status = child.child.wait().expect("reap completed Rejentt task");
    for message in receiver {
        match message {
            TaskCliOutput::Stdout(bytes) => output.extend(bytes),
            TaskCliOutput::Stderr(bytes) => error.extend(bytes),
        }
    }
    for reader in readers {
        reader.join().expect("join CLI output reader");
    }
    assert!(status.success(), "{}", String::from_utf8_lossy(&error));
    assert!(
        config_root.is_dir(),
        "private state remains owned through actual child settlement"
    );
    drop(child);
    assert!(
        !config_root.exists(),
        "reaped interactive fixture removes its private state"
    );
    let raw = String::from_utf8(output).unwrap();
    assert!(!raw.contains("private-history"));
    assert!(!raw.contains("first.txt"));
    let events: Vec<serde_json::Value> = raw
        .lines()
        .map(|line| serde_json::from_str(line).expect("only JSON on stdout"))
        .collect();
    assert!(events.iter().enumerate().all(|(index, event)| {
        event["version"].as_u64() == Some(1) && event["sequence"].as_u64() == Some(index as u64 + 1)
    }));
    let positions = |kind: &str, field: &str| {
        events
            .iter()
            .filter(move |event| event["type"] == kind)
            .map(|event| {
                event[field]
                    .as_u64()
                    .expect("authoritative history position")
            })
            .collect::<Vec<_>>()
    };
    for log in [
        positions("task_lifecycle_changed", "history_position"),
        positions("task_activity_recorded", "activity_position"),
    ] {
        assert!(log.len() >= 2);
        assert_eq!(log, (1..=log.len() as u64).collect::<Vec<_>>());
    }
    let snapshots: Vec<_> = events
        .iter()
        .enumerate()
        .filter(|(_, e)| e["type"] == "activity_position_updated")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(snapshots.len(), 2);
    assert!(events[snapshots[0] + 1..snapshots[1]]
        .iter()
        .any(|event| event["type"] == "task_activity_recorded"));
    assert_eq!(events.last().unwrap()["type"], "task_outcome");
    assert_eq!(events.last().unwrap()["outcome"], "succeeded");
    assert_eq!(
        fs::read_to_string(workspace.path().join("first.txt")).unwrap(),
        "private-history-content"
    );
}

#[test]
fn task_history_event_flag_requires_json_and_rejects_duplicates() {
    let workspace = TempDir::new();
    let args = [
        "task",
        "--no-config",
        "--goal",
        "goal",
        "--max-actions",
        "1",
    ];
    for (flags, expected) in [
        (
            &["--task-history-events"][..],
            "--task-history-events requires --json",
        ),
        (
            &["--json", "--task-history-events", "--task-history-events"][..],
            "--task-history-events may be provided only once",
        ),
    ] {
        let output = run_with_input(workspace.path(), &[args.as_slice(), flags].concat(), b"");
        assert!(!output.status.success());
        assert!(stderr(&output).contains(expected), "{}", stderr(&output));
        assert!(stdout(&output).is_empty());
    }
}

#[test]
fn task_history_reports_opt_in_cursor_errors_without_replaying_effects() {
    let workspace = TempDir::new();
    let saved = workspace.path().join("saved-checkpoint.json");
    let other = workspace.path().join("unrelated-checkpoint.json");
    let saved_path = saved.to_str().unwrap();
    let other_path = other.to_str().unwrap();
    for (goal, path, file) in [
        ("private-first-task", saved_path, "first.txt"),
        ("private-second-task", other_path, "second.txt"),
    ] {
        let pause = run_with_input(
            workspace.path(),
            &[
                "task",
                "--no-config",
                "--goal",
                goal,
                "--max-actions",
                "3",
                "--checkpoint-out",
                path,
            ],
            format!("create {file} original\ncontinue\n").as_bytes(),
        );
        assert!(pause.status.success(), "{}", stderr(&pause));
    }

    let original = run(Some(workspace.path()), &["task-history", saved_path]);
    assert!(original.status.success(), "{}", stderr(&original));
    let initial: serde_json::Value = serde_json::from_slice(&original.stdout).unwrap();
    let cursor = initial["next_cursor"].as_str().unwrap();
    let checkpoint_bytes = fs::read(&other).unwrap();
    fs::write(workspace.path().join("second.txt"), "preserve this edit").unwrap();
    for (candidate, code) in [
        ("private-invalid-cursor", "invalid_cursor"),
        (cursor, "expired_cursor"),
    ] {
        let output = run(
            Some(workspace.path()),
            &[
                "task-history",
                other_path,
                "--after",
                candidate,
                "--cursor-errors",
                "json",
            ],
        );
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let record: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(
            record,
            serde_json::json!({
                "version": 1,
                "type": "task_history_cursor_error",
                "code": code,
                "recovery": "read_without_cursor",
            })
        );
        let default = run(
            Some(workspace.path()),
            &["task-history", other_path, "--after", candidate],
        );
        assert_eq!(default.status.code(), Some(2));
        assert!(default.stdout.is_empty());
        let diagnostic = if code == "invalid_cursor" {
            "invalid checkpoint history cursor"
        } else {
            "cursor expired"
        };
        assert!(stderr(&default).contains(diagnostic));
    }
    let rebuilt = run(
        Some(workspace.path()),
        &["task-history", other_path, "--cursor-errors", "json"],
    );
    let default = run(Some(workspace.path()), &["task-history", other_path]);
    assert!(rebuilt.status.success());
    assert!(rebuilt.stderr.is_empty());
    assert_eq!(
        rebuilt.stdout, default.stdout,
        "success format is unchanged"
    );
    let rebuilt: serde_json::Value = serde_json::from_slice(&rebuilt.stdout).unwrap();
    assert_ne!(rebuilt["task_id"], initial["task_id"]);
    assert_eq!(
        fs::read_to_string(workspace.path().join("second.txt")).unwrap(),
        "preserve this edit"
    );
    assert_eq!(fs::read(other).unwrap(), checkpoint_bytes);
}

#[cfg(unix)]
#[test]
fn task_history_recovers_disconnected_stdout_from_saved_pause_without_replay() {
    let temporary = TempDir::new();
    let workspace = temporary.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let checkpoint = temporary.path().join("saved.json");
    let path = checkpoint.to_str().unwrap();
    let mut first_process = command(
        Some(&workspace),
        &[
            "task",
            "--json",
            "--task-outcome-events",
            "--task-history-events",
            "--no-config",
            "--goal",
            "private-goal-sentinel",
            "--max-actions",
            "3",
            "--checkpoint-out",
            path,
        ],
    );
    let (frontend, task_stdout) = std::os::unix::net::UnixStream::pair().unwrap();
    let task_stdout = std::os::fd::OwnedFd::from(task_stdout);
    let mut child = first_process
        .stdin(Stdio::piped())
        .stdout(Stdio::from(task_stdout))
        .stderr(Stdio::piped())
        .spawn()
        .expect("start task with a listening frontend");
    // Shut down the frontend before sending input. Unlike closing one pipe
    // descriptor, this disconnect is shared by any transient copies in
    // other processes the parallel test runner is spawning.
    frontend.shutdown(std::net::Shutdown::Both).unwrap();
    drop(frontend);
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"create first.txt private-content-sentinel\ncontinue\n")
        .unwrap();
    let disconnected = child.wait_with_output().unwrap();
    match disconnected.status.code() {
        Some(1) => assert!(stderr(&disconnected).contains("rejentt: error:")),
        Some(0) => {
            // Some Unix socket implementations accept a small write into the
            // local buffer after the peer shuts down. Without a wire-level
            // acknowledgement, the sender cannot distinguish that from a
            // delivered event; the checkpoint and task report still must be
            // preserved and the disconnected client must not replay effects.
            assert!(stderr(&disconnected).contains("Task outcome: paused (still running)"));
        }
        status => panic!("unexpected exit after stdout disconnect: {status:?}"),
    }
    assert!(disconnected.stdout.is_empty());
    let saved_bytes = fs::read(&checkpoint).expect("pause survived the disconnected stdout");
    let first = workspace.join("first.txt");
    assert_eq!(
        fs::read_to_string(&first).unwrap(),
        "private-content-sentinel"
    );
    fs::write(&first, "edited while disconnected").unwrap();

    // A frontend reconnecting to the saved task may still hold a validly
    // encoded cursor for another task from the same workspace.
    let previous_checkpoint = temporary.path().join("previous.json");
    let previous_path = previous_checkpoint.to_str().unwrap();
    let previous = run_with_input_before_deadline(
        &workspace,
        &[
            "task",
            "--no-config",
            "--goal",
            "private-previous-task",
            "--max-actions",
            "3",
            "--checkpoint-out",
            previous_path,
        ],
        b"continue\n",
    );
    assert!(previous.status.success(), "{}", stderr(&previous));
    let previous = run(Some(&workspace), &["task-history", previous_path]);
    assert!(previous.status.success(), "{}", stderr(&previous));
    let previous: serde_json::Value = serde_json::from_slice(&previous.stdout).unwrap();
    let previous_cursor = previous["next_cursor"].as_str().unwrap();
    let rejected = run(
        Some(&workspace),
        &[
            "task-history",
            path,
            "--format",
            "events",
            "--limit",
            "1",
            "--after",
            previous_cursor,
            "--cursor-errors",
            "json",
        ],
    );
    assert_eq!(rejected.status.code(), Some(2));
    assert!(rejected.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&rejected.stderr).unwrap(),
        serde_json::json!({
            "version": 1,
            "type": "task_history_cursor_error",
            "code": "expired_cursor",
            "recovery": "read_without_cursor",
        })
    );
    assert_eq!(fs::read(&checkpoint).unwrap(), saved_bytes);
    assert_eq!(
        fs::read_to_string(&first).unwrap(),
        "edited while disconnected"
    );
    assert!(!workspace.join("second.txt").exists());

    let mut cursor = String::new();
    let mut expected_id = None;
    let mut lifecycle_position = 0;
    let mut activity_position = 0;
    let mut activity_kinds = Vec::new();
    // Consume small read-only pages before using their final cursor to resume.
    for _ in 0..16 {
        let mut args = vec!["task-history", path, "--format", "events", "--limit", "1"];
        if !cursor.is_empty() {
            args.extend(["--after", cursor.as_str()]);
        }
        let output = run(Some(&workspace), &args);
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(!stdout(&output).contains("private-"));
        let page: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let id = page["task_id"].as_str().unwrap();
        assert_eq!(expected_id.get_or_insert_with(|| id.to_owned()), id);
        assert_ne!(page["task_id"], previous["task_id"]);
        assert_eq!(page["task_state"], "running");
        let events = page["events"].as_array().unwrap();
        assert!(
            events
                .iter()
                .filter(|event| event["history_position"].is_u64())
                .count()
                <= 1,
            "one lifecycle record per requested page"
        );
        assert!(
            events
                .iter()
                .filter(|event| event["activity_position"].is_u64())
                .count()
                <= 1,
            "one activity record per requested page"
        );
        for event in events {
            assert_eq!(event["task_id"], id);
            if let Some(position) = event["history_position"].as_u64() {
                assert_eq!(position, lifecycle_position + 1);
                lifecycle_position = position;
            } else {
                activity_kinds.push(event["kind"].as_str().unwrap().to_owned());
                let position = event["activity_position"].as_u64().unwrap();
                assert_eq!(position, activity_position + 1);
                activity_position = position;
            }
        }
        let next = page["next_cursor"].as_str().unwrap();
        assert_ne!(next, cursor);
        cursor = next.to_owned();
        if page["has_more"] == false {
            break;
        }
    }
    let last = run(
        Some(&workspace),
        &[
            "task-history",
            path,
            "--format",
            "events",
            "--after",
            &cursor,
        ],
    );
    assert!(last.status.success(), "{}", stderr(&last));
    assert!(!stdout(&last).contains("private-"));
    let last: serde_json::Value = serde_json::from_slice(&last.stdout).unwrap();
    assert_eq!(last["has_more"], false);
    assert!(
        last["events"].as_array().unwrap().is_empty(),
        "must reach end of history"
    );
    assert!(lifecycle_position > 0 && activity_position > 0);
    assert_eq!(activity_kinds, ["file_created", "continued"]);

    let resumed = run_with_input_before_deadline(
        &workspace,
        &[
            "task",
            "--json",
            "--task-outcome-events",
            "--task-history-events",
            "--no-config",
            "--resume",
            path,
            "--task-history-after",
            &cursor,
            "--max-actions",
            "3",
        ],
        b"create second.txt new\ncomplete done\n",
    );
    assert!(resumed.status.success(), "{}", stderr(&resumed));
    assert!(!stdout(&resumed).contains("private-"));
    let records: Vec<serde_json::Value> = stdout(&resumed)
        .lines()
        .map(|line| serde_json::from_str(line).expect("every resumed stdout line is JSON"))
        .collect();
    let id = expected_id.unwrap();
    assert!(records.iter().all(|event| event["task_id"] == id));
    let mut resumed_lifecycle_position = lifecycle_position;
    let mut resumed_activity_position = activity_position;
    for event in &records {
        if let Some(position) = event["history_position"].as_u64() {
            assert_eq!(position, resumed_lifecycle_position + 1);
            resumed_lifecycle_position = position;
        } else if event["type"] == "task_activity_recorded" {
            let position = event["activity_position"].as_u64().unwrap();
            assert_eq!(position, resumed_activity_position + 1);
            resumed_activity_position = position;
        }
    }
    assert!(resumed_lifecycle_position > lifecycle_position);
    assert!(resumed_activity_position > activity_position);
    let outcome = records.last().unwrap();
    assert_eq!(outcome["type"], "task_outcome");
    assert_eq!(outcome["outcome"], "succeeded");
    assert_eq!(
        fs::read_to_string(first).unwrap(),
        "edited while disconnected"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("second.txt")).unwrap(),
        "new"
    );
    assert_eq!(fs::read(checkpoint).unwrap(), saved_bytes);
}

#[test]
fn task_history_resume_cancellation_is_terminal_without_replay() {
    let temporary = TempDir::new();
    let workspace = temporary.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let checkpoint = temporary.path().join("private-checkpoint.json");
    let path = checkpoint.to_str().unwrap();
    let common = [
        "task",
        "--json",
        "--task-outcome-events",
        "--task-history-events",
        "--no-config",
        "--max-actions",
        "3",
    ];
    let paused = run_with_input_before_deadline(
        &workspace,
        &[
            common.as_slice(),
            &["--goal", "private-task", "--checkpoint-out", path],
        ]
        .concat(),
        b"create first.txt private-content\ncontinue\n",
    );
    assert_eq!(paused.status.code(), Some(0), "{}", stderr(&paused));
    let paused_outcome: serde_json::Value =
        serde_json::from_str(stdout(&paused).lines().last().unwrap()).unwrap();
    assert_eq!(paused_outcome["type"], "task_outcome");
    assert_eq!(paused_outcome["outcome"], "paused");

    let read = run(
        Some(&workspace),
        &["task-history", path, "--format", "events"],
    );
    assert!(read.status.success(), "{}", stderr(&read));
    let page: serde_json::Value = serde_json::from_slice(&read.stdout).unwrap();
    assert_eq!(page["task_id"], paused_outcome["task_id"]);
    assert_eq!(page["has_more"], false);
    let cursor = page["next_cursor"].as_str().unwrap();
    let saved_position = |field: &str| {
        page["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|event| event[field].as_u64())
            .max()
            .unwrap()
    };
    let checkpoint_before = fs::read(&checkpoint).unwrap();
    let first = workspace.join("first.txt");
    fs::write(&first, "edited after pause").unwrap();

    let cancelled = run_with_input_allowing_early_close(
        &workspace,
        &[
            common.as_slice(),
            &["--resume", path, "--task-history-after", cursor],
        ]
        .concat(),
        b"cancel\ncreate after-cancel.txt should-not-run\n",
    );
    assert_eq!(cancelled.status.code(), Some(130), "{}", stderr(&cancelled));
    let output = stdout(&cancelled);
    assert!(!output.contains("private-"));
    let events: Vec<serde_json::Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).expect("every resumed line is JSON"))
        .collect();
    assert!(events
        .iter()
        .all(|event| event["task_id"] == page["task_id"]));
    for (kind, field) in [
        ("task_lifecycle_changed", "history_position"),
        ("task_activity_recorded", "activity_position"),
    ] {
        let positions: Vec<_> = events
            .iter()
            .filter(|event| event["type"] == kind)
            .map(|event| event[field].as_u64().unwrap())
            .collect();
        assert!(!positions.is_empty(), "missing {kind}");
        let start = saved_position(field) + 1;
        assert_eq!(
            positions,
            (start..start + positions.len() as u64).collect::<Vec<_>>()
        );
    }
    assert_eq!(
        events
            .iter()
            .filter(|event| event["type"] == "task_outcome")
            .count(),
        1
    );
    let outcome = events.last().unwrap();
    assert_eq!(outcome["type"], "task_outcome");
    assert_eq!(outcome["outcome"], "cancelled");
    assert_ne!(outcome["turn_id"], paused_outcome["turn_id"]);
    assert_eq!(fs::read_to_string(first).unwrap(), "edited after pause");
    assert!(!workspace.join("after-cancel.txt").exists());
    assert_eq!(fs::read(checkpoint).unwrap(), checkpoint_before);
}

#[test]
fn task_history_resume_starts_after_a_verified_saved_prefix() {
    let temporary = TempDir::new();
    let workspace = temporary.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let checkpoint = temporary.path().join("saved.json");
    let path = checkpoint.to_str().unwrap();
    let paused = run_with_input(
        &workspace,
        &[
            "task",
            "--no-config",
            "--goal",
            "saved prefix",
            "--max-actions",
            "3",
            "--checkpoint-out",
            path,
        ],
        b"create first.txt original\ncontinue\n",
    );
    assert!(paused.status.success(), "{}", stderr(&paused));
    let history = run(
        Some(&workspace),
        &["task-history", path, "--format", "events"],
    );
    assert!(history.status.success(), "{}", stderr(&history));
    let page: serde_json::Value = serde_json::from_slice(&history.stdout).unwrap();
    let cursor = page["next_cursor"].as_str().unwrap();
    let positions = |field: &str| {
        page["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|event| event[field].as_u64())
            .max()
            .unwrap()
    };
    let expected_lifecycle = positions("history_position");
    let expected_activity = positions("activity_position");
    let checkpoint_bytes = fs::read(&checkpoint).unwrap();
    let checkpoint_digest = ring::digest::digest(&ring::digest::SHA256, &checkpoint_bytes);
    let mut legacy_cursor_bytes = Vec::with_capacity(49);
    legacy_cursor_bytes.push(1);
    legacy_cursor_bytes.extend_from_slice(checkpoint_digest.as_ref());
    legacy_cursor_bytes.extend_from_slice(&expected_lifecycle.to_be_bytes());
    legacy_cursor_bytes.extend_from_slice(&expected_activity.to_be_bytes());
    let legacy_cursor = URL_SAFE_NO_PAD.encode(legacy_cursor_bytes);
    let legacy_page = run(
        Some(&workspace),
        &[
            "task-history",
            path,
            "--format",
            "events",
            "--after",
            &legacy_cursor,
        ],
    );
    assert!(legacy_page.status.success(), "{}", stderr(&legacy_page));
    let legacy_page: serde_json::Value = serde_json::from_slice(&legacy_page.stdout).unwrap();
    assert!(legacy_page["events"].as_array().unwrap().is_empty());
    assert_eq!(legacy_page["has_more"], false);

    let args = [
        "task",
        "--json",
        "--task-history-events",
        "--no-config",
        "--resume",
        path,
        "--max-actions",
        "3",
        "--task-history-after",
    ];
    let mut invalid_cursors = vec![legacy_cursor];
    invalid_cursors.push("not-a-cursor".to_owned());
    for index in [17, 80] {
        let mut invalid = URL_SAFE_NO_PAD.decode(cursor).unwrap();
        invalid[index] ^= 1;
        invalid_cursors.push(URL_SAFE_NO_PAD.encode(invalid));
    }
    let mut ahead_of_checkpoint = URL_SAFE_NO_PAD.decode(cursor).unwrap();
    ahead_of_checkpoint[33..41]
        .copy_from_slice(&expected_lifecycle.saturating_add(1).to_be_bytes());
    invalid_cursors.push(URL_SAFE_NO_PAD.encode(ahead_of_checkpoint));
    let mut activity_ahead_of_checkpoint = URL_SAFE_NO_PAD.decode(cursor).unwrap();
    activity_ahead_of_checkpoint[41..49]
        .copy_from_slice(&expected_activity.saturating_add(1).to_be_bytes());
    invalid_cursors.push(URL_SAFE_NO_PAD.encode(activity_ahead_of_checkpoint));
    for invalid in invalid_cursors {
        let denied = run_with_input_allowing_early_close(
            &workspace,
            &[args.as_slice(), &[&invalid]].concat(),
            b"create denied.txt unexpected\ncomplete done\n",
        );
        assert!(!denied.status.success());
        assert!(stderr(&denied).contains("invalid or expired"));
        assert!(denied.stdout.is_empty());
        assert!(!workspace.join("denied.txt").exists());
    }

    let mut stale_cursor = URL_SAFE_NO_PAD.decode(cursor).unwrap();
    stale_cursor[80] ^= 1;
    let stale_cursor = URL_SAFE_NO_PAD.encode(stale_cursor);
    for (value, code) in [
        ("private-malformed", "invalid_cursor"),
        (&stale_cursor, "expired_cursor"),
    ] {
        let denied = run_with_input_allowing_early_close(
            &workspace,
            &[args.as_slice(), &[value, "--cursor-errors", "json"]].concat(),
            b"create denied.txt unexpected\ncomplete done\n",
        );
        assert_eq!(denied.status.code(), Some(2));
        assert!(denied.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&denied.stderr).unwrap(),
            serde_json::json!({
                "version": 1,
                "type": "task_history_cursor_error",
                "code": code,
                "recovery": "read_without_cursor",
            })
        );
        assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);
        assert!(!workspace.join("denied.txt").exists());
    }

    if cfg!(target_os = "linux") {
        let mut invalid = URL_SAFE_NO_PAD.decode(cursor).unwrap();
        invalid[80] ^= 1;
        let invalid = URL_SAFE_NO_PAD.encode(invalid);
        let full_access = run_with_input_allowing_early_close(
            &workspace,
            &[
                "task",
                "--sandbox-mode",
                "danger-full-access",
                "--json",
                "--task-history-events",
                "--no-config",
                "--resume",
                path,
                "--max-actions",
                "3",
                "--task-history-after",
                &invalid,
            ],
            b"create full-access-denied.txt unexpected\ncomplete done\n",
        );
        assert!(!full_access.status.success());
        assert!(stderr(&full_access).contains("invalid or expired"));
        assert!(!stderr(&full_access).contains("controlling-terminal"));
        assert!(full_access.stdout.is_empty());
        assert!(!workspace.join("full-access-denied.txt").exists());
    }

    let mut changed_checkpoint: serde_json::Value =
        serde_json::from_slice(&checkpoint_bytes).unwrap();
    let stale_summary = serde_json::json!({"kind": "file_read", "bytes_read": 1});
    changed_checkpoint["tasks"][0]["activity_history"][0]["summary"] = stale_summary.clone();
    changed_checkpoint["tasks"][0]["turns"][0]["activity_history"][0] = stale_summary;
    let changed_checkpoint_path = temporary.path().join("changed.json");
    fs::write(
        &changed_checkpoint_path,
        serde_json::to_vec(&changed_checkpoint).unwrap(),
    )
    .unwrap();
    let changed_path = changed_checkpoint_path.to_str().unwrap();
    let mut changed_args = args;
    changed_args[5] = changed_path;
    let stale = run_with_input_allowing_early_close(
        &workspace,
        &[changed_args.as_slice(), &[cursor]].concat(),
        b"create stale.txt unexpected\ncomplete done\n",
    );
    assert!(!stale.status.success());
    assert!(stderr(&stale).contains("invalid or expired"));
    assert!(stale.stdout.is_empty());
    assert!(!workspace.join("stale.txt").exists());

    let changed_checkpoint = run(
        Some(&workspace),
        &["task-history", changed_path, "--format", "snapshot"],
    );
    assert!(
        changed_checkpoint.status.success(),
        "{}",
        stderr(&changed_checkpoint)
    );

    let mut lifecycle_changed_checkpoint: serde_json::Value =
        serde_json::from_slice(&checkpoint_bytes).unwrap();
    {
        let history = lifecycle_changed_checkpoint["tasks"][0]["history"]
            .as_array_mut()
            .unwrap();
        let transition = &mut history.last_mut().unwrap()["transition"];
        assert_eq!(transition["kind"], "turn");
        assert_eq!(transition["previous_state"], "running");
        assert_eq!(transition["new_state"], "succeeded");
        transition["new_state"] = serde_json::json!("cancelled");
    }
    {
        let turn = &mut lifecycle_changed_checkpoint["tasks"][0]["turns"][0];
        let last_event = turn["events"].as_array_mut().unwrap().last_mut().unwrap();
        assert_eq!(last_event["previous_state"], "running");
        assert_eq!(last_event["new_state"], "succeeded");
        last_event["new_state"] = serde_json::json!("cancelled");
        turn["state"] = serde_json::json!("cancelled");
        turn["outcome"] = serde_json::Value::Null;
    }
    let lifecycle_changed_path = temporary.path().join("lifecycle-changed.json");
    fs::write(
        &lifecycle_changed_path,
        serde_json::to_vec(&lifecycle_changed_checkpoint).unwrap(),
    )
    .unwrap();
    let lifecycle_path = lifecycle_changed_path.to_str().unwrap();
    let lifecycle_checkpoint = run(
        Some(&workspace),
        &["task-history", lifecycle_path, "--format", "snapshot"],
    );
    assert!(
        lifecycle_checkpoint.status.success(),
        "{}",
        stderr(&lifecycle_checkpoint)
    );
    let mut lifecycle_changed_args = args;
    lifecycle_changed_args[5] = lifecycle_path;
    let stale_lifecycle = run_with_input_allowing_early_close(
        &workspace,
        &[lifecycle_changed_args.as_slice(), &[cursor]].concat(),
        b"create stale-lifecycle.txt unexpected\ncomplete done\n",
    );
    assert!(!stale_lifecycle.status.success());
    assert!(stderr(&stale_lifecycle).contains("invalid or expired"));
    assert!(stale_lifecycle.stdout.is_empty());
    assert!(!workspace.join("stale-lifecycle.txt").exists());

    fs::write(workspace.join("first.txt"), "unchanged on resume").unwrap();
    let resumed = run_with_input(
        &workspace,
        &[args.as_slice(), &[cursor]].concat(),
        b"create second.txt new\ncomplete done\n",
    );
    assert!(resumed.status.success(), "{}", stderr(&resumed));
    let events: Vec<serde_json::Value> = stdout(&resumed)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        events
            .iter()
            .find_map(|event| event["history_position"].as_u64()),
        Some(expected_lifecycle + 1)
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event["type"] == "task_activity_recorded")
            .find_map(|event| event["activity_position"].as_u64()),
        Some(expected_activity + 1)
    );
    assert_eq!(
        fs::read_to_string(workspace.join("first.txt")).unwrap(),
        "unchanged on resume"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("second.txt")).unwrap(),
        "new"
    );
}
