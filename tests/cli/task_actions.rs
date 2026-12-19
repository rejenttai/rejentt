use super::*;

fn assert_lifecycle_transitions(output: &str, terminal_state: &str) {
    let task_history_start = output
        .find("Task lifecycle history (metadata only):")
        .unwrap();
    let turn_history_start = output
        .find("Turn lifecycle history (metadata only):")
        .unwrap();
    let activity_history_start = output.find("Activity history (metadata only):").unwrap();

    assert!(task_history_start < turn_history_start);
    assert!(turn_history_start < activity_history_start);
    assert_eq!(
        &output[task_history_start..turn_history_start],
        format!(
            "Task lifecycle history (metadata only):\n\
- sequence 1: task_transition pending -> running\n\
- sequence 2: task_transition running -> {terminal_state}\n"
        )
    );
    assert_eq!(
        &output[turn_history_start..activity_history_start],
        format!(
            "Turn lifecycle history (metadata only):\n\
- sequence 1: turn_transition pending -> running\n\
- sequence 2: turn_transition running -> {terminal_state}\n"
        )
    );
}

#[test]
fn task_shows_ordered_observations_completion_and_metadata_history() {
    let directory = TempDir::new();
    fs::write(directory.path().join("brief.txt"), "brief contents").unwrap();

    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Summarize the brief",
            "--max-actions",
            "4",
        ],
        b"read brief.txt\nlist .\ncreate summary.txt saved summary\ncomplete saved\n",
    );

    assert!(output.status.success(), "{}", stderr(&output));
    let output = stdout(&output);
    let read = output.find("Observation 1: read brief.txt").unwrap();
    let listed = output.find("Observation 2: listed .").unwrap();
    let created = output.find("Observation 3: created summary.txt").unwrap();
    let state = output.find("Turn state: succeeded").unwrap();
    assert!(read < listed && listed < created && created < state);
    assert!(output.contains("brief contents"));
    assert!(output.contains("Turn outcome: success: saved"));
    assert!(output.contains("Actions: 4/4"));
    assert!(output.contains("Task state: succeeded"));
    assert_lifecycle_transitions(output, "succeeded");
    let history = output
        .split("Activity history (metadata only):")
        .nth(1)
        .unwrap();
    assert!(history.contains("FileRead { bytes_read: 14 }"));
    assert!(history.contains("DirectoryListed { entry_count: 1 }"));
    assert!(history.contains("FileCreated { bytes_written: 13 }"));
    assert!(history.contains("Completed"));
    assert!(!history.contains("brief contents"));
    assert_eq!(
        fs::read_to_string(directory.path().join("summary.txt")).unwrap(),
        "saved summary"
    );
}

#[test]
fn task_cli_uses_the_selected_workspace_path() {
    let directory = TempDir::new();
    let caller_directory = directory.path().join("caller directory");
    let workspace = directory.path().join("selected workspace");
    fs::create_dir(&caller_directory).unwrap();
    fs::create_dir(&workspace).unwrap();
    let workspace_argument = workspace.to_str().expect("UTF-8 workspace path");

    let output = run_with_input(
        &caller_directory,
        &[
            "task",
            "--goal",
            "Create a file in the selected workspace",
            "--max-actions",
            "2",
            "--workspace",
            workspace_argument,
        ],
        b"create selected.txt created\ncomplete saved\n",
    );

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("Task outcome: succeeded"));
    assert_eq!(
        fs::read_to_string(workspace.join("selected.txt")).unwrap(),
        "created"
    );
    assert!(!caller_directory.join("selected.txt").exists());
}

#[test]
fn task_mkdir_creates_one_directory_for_existing_file_actions() {
    let directory = TempDir::new();
    let payload = "private directory payload";
    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Prepare a workspace",
            "--max-actions",
            "3",
        ],
        b"mkdir generated\ncreate generated/note.txt private directory payload\ncomplete done\n",
    );

    assert!(output.status.success(), "{}", stderr(&output));
    let output_text = stdout(&output);
    let created_directory = output_text
        .find("Observation 1: created directory generated")
        .unwrap();
    let created_file = output_text
        .find("Observation 2: created generated/note.txt")
        .unwrap();
    let completed = output_text.find("Task state: succeeded").unwrap();
    assert!(created_directory < created_file && created_file < completed);
    assert!(output_text.contains("Actions: 3/3"));
    assert_eq!(
        fs::read_to_string(directory.path().join("generated/note.txt")).unwrap(),
        payload
    );
    let history = output_text
        .split("Activity history (metadata only):")
        .nth(1)
        .unwrap();
    assert!(history.contains("DirectoryCreated"));
    assert!(history.contains("FileCreated { bytes_written: 25 }"));
    assert!(!history.contains("generated"));
    assert!(!history.contains(payload));
}

#[test]
fn task_composes_actions_from_the_observed_search_location_interactively() {
    let directory = TempDir::new();
    let query = "PRIVATE_QUERY_82";
    let old_match = "OLD_MATCH_91";
    let replacement = "NEW_VALUE_47";
    let initial_contents =
        format!("unrelated first line\n{query} / {old_match}\nunrelated last line\n");
    let final_contents =
        format!("unrelated first line\n{query} / {replacement}\nunrelated last line\n");
    let nested_path = "nested space/quoted \" slash \\ café";
    let relative_path = format!("{nested_path}/notes.txt");
    fs::create_dir_all(directory.path().join(nested_path)).unwrap();
    fs::write(directory.path().join(&relative_path), &initial_contents).unwrap();
    fs::write(
        directory.path().join("unrelated.txt"),
        "leave this file alone\n",
    )
    .unwrap();

    let mut child = KillOnDrop(
        command(
            Some(directory.path()),
            &[
                "task",
                "--goal",
                "Derive a result from a matching line",
                "--max-actions",
                "6",
            ],
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start interactive Rejentt task"),
    );
    let mut stdin = child.0.stdin.take().expect("piped stdin");
    let (receiver, reader_threads) = spawn_task_cli_output_readers(&mut child.0);

    let mut output = Vec::new();
    let mut error = Vec::new();
    read_task_cli_until_prompt(&receiver, &mut output, &mut error, 1, 1);
    writeln!(stdin, "search-tree . {query}").unwrap();
    stdin.flush().unwrap();

    read_task_cli_until_prompt(&receiver, &mut output, &mut error, 2, 5);
    let search_observation = String::from_utf8(output.clone()).unwrap();
    assert_eq!(
        search_observation,
        "Approval policy: on-request\nSandbox mode: workspace-write\nNetwork policy: restricted\nObservation 1: search-tree in . found 1 locations\n  \"nested space/quoted \\\" slash \\\\ café/notes.txt\":2\n"
    );
    let location = search_observation
        .lines()
        .find(|line| line.starts_with("  "))
        .expect("search output includes a location")
        .trim();
    let (path_prefix, observed_line) = location.rsplit_once("\":").unwrap();
    let observed_path_token = format!("{path_prefix}\"");
    let observed_line = observed_line.parse::<usize>().unwrap();
    let observed_path = relative_path.as_str();
    assert_eq!(
        observed_path_token,
        "\"nested space/quoted \\\" slash \\\\ café/notes.txt\""
    );
    assert_eq!(observed_line, 2);
    writeln!(stdin, "read-range {observed_path_token} {observed_line} 1").unwrap();
    stdin.flush().unwrap();

    read_task_cli_until_prompt(&receiver, &mut output, &mut error, 3, 7);
    let observed_output = String::from_utf8(output.clone()).unwrap();
    let range_header = format!(
        "Observation 2: read-range {observed_path} lines {observed_line}-{observed_line}\n"
    );
    let observed_excerpt = observed_output
        .split_once(&range_header)
        .unwrap()
        .1
        .lines()
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(observed_excerpt, format!("{query} / {old_match}"));
    assert!(observed_output.ends_with(&format!("{range_header}{observed_excerpt}\n")));
    let observed_old_match = observed_excerpt.split_once(" / ").unwrap().1;
    writeln!(
        stdin,
        "replace {observed_path_token} {observed_old_match} => {replacement}"
    )
    .unwrap();
    stdin.flush().unwrap();

    read_task_cli_until_prompt(&receiver, &mut output, &mut error, 4, 8);
    assert!(String::from_utf8_lossy(&output).ends_with(&format!(
        "Observation 3: replaced text in {observed_path} ({} bytes)\n",
        final_contents.len()
    )));
    writeln!(stdin, "mkdir derived").unwrap();
    stdin.flush().unwrap();

    read_task_cli_until_prompt(&receiver, &mut output, &mut error, 5, 9);
    assert!(
        String::from_utf8_lossy(&output).ends_with("Observation 4: created directory derived\n")
    );
    let derived_result = format!("{observed_path}:{observed_line} => {replacement}");
    writeln!(stdin, "create derived/summary.txt {derived_result}").unwrap();
    stdin.flush().unwrap();

    read_task_cli_until_prompt(&receiver, &mut output, &mut error, 6, 10);
    assert!(String::from_utf8_lossy(&output).ends_with(&format!(
        "Observation 5: created derived/summary.txt ({} bytes)\n",
        derived_result.len()
    )));
    writeln!(stdin, "complete derived result saved").unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    let status = child.0.wait().expect("wait for interactive task");
    for message in receiver {
        match message {
            TaskCliOutput::Stdout(bytes) => output.extend(bytes),
            TaskCliOutput::Stderr(bytes) => error.extend(bytes),
        }
    }
    for reader_thread in reader_threads {
        reader_thread.join().expect("join CLI stream reader");
    }

    assert!(status.success(), "{}", String::from_utf8_lossy(&error));
    assert_eq!(
        String::from_utf8(error).unwrap(),
        "action 1/6> action 2/6> action 3/6> action 4/6> action 5/6> action 6/6> "
    );
    let output = String::from_utf8(output).unwrap();
    let search = output
        .find("Observation 1: search-tree in . found 1 locations")
        .unwrap();
    let range = output
        .find(&format!(
            "Observation 2: read-range {observed_path} lines 2-2"
        ))
        .unwrap();
    let replace = output
        .find(&format!("Observation 3: replaced text in {observed_path}"))
        .unwrap();
    let mkdir = output
        .find("Observation 4: created directory derived")
        .unwrap();
    let create = output
        .find("Observation 5: created derived/summary.txt")
        .unwrap();
    let task_state = output.find("Task state: succeeded").unwrap();
    assert!(
        search < range
            && range < replace
            && replace < mkdir
            && mkdir < create
            && create < task_state
    );
    assert!(output.contains("Task outcome: succeeded"));
    assert!(output.contains("Turn state: succeeded"));
    assert!(output.contains("Turn outcome: success: derived result saved"));
    assert!(output.contains("Actions: 6/6"));
    assert_lifecycle_transitions(&output, "succeeded");

    let activity = output
        .split("Activity history (metadata only):")
        .nth(1)
        .unwrap();
    assert!(activity.contains("TreeTextSearched { location_count: 1 }"));
    assert!(activity.contains("FileRangeRead { start_line: 2, end_line: 2,"));
    assert!(activity.contains("TextReplaced { bytes_written:"));
    assert!(activity.contains("DirectoryCreated"));
    assert!(activity.contains(&format!(
        "FileCreated {{ bytes_written: {} }}",
        derived_result.len()
    )));
    assert!(activity.contains("Completed"));
    let retained_summaries = &output[output
        .find("Task lifecycle history (metadata only):")
        .unwrap()..];
    assert_eq!(output.matches(query).count(), 1);
    assert_eq!(output.matches(observed_excerpt.as_str()).count(), 1);
    assert_eq!(output.matches(observed_old_match).count(), 1);
    assert!(!output.contains(replacement));
    for private_text in [
        query,
        observed_excerpt.as_str(),
        observed_old_match,
        replacement,
    ] {
        assert!(!retained_summaries.contains(private_text));
    }

    assert_eq!(
        fs::read_to_string(directory.path().join(&relative_path)).unwrap(),
        final_contents
    );
    assert_eq!(
        fs::read_to_string(directory.path().join("derived/summary.txt")).unwrap(),
        derived_result
    );
    assert_eq!(
        fs::read_to_string(directory.path().join("unrelated.txt")).unwrap(),
        "leave this file alone\n"
    );
}

#[test]
fn task_mkdir_failure_records_one_terminal_result_without_another_decision() {
    let directory = TempDir::new();
    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Reject a workspace escape",
            "--max-actions",
            "2",
        ],
        b"mkdir ../escaped\ncomplete must-not-run\n",
    );

    assert_eq!(output.status.code(), Some(1));
    let output_text = stdout(&output);
    assert!(output_text.contains("Observation 1: mkdir ../escaped failed:"));
    assert!(output_text.contains(
        "Turn outcome: failure: workspace directory creation failed: path must stay inside the current directory"
    ));
    assert!(output_text.contains("Task state: failed"));
    assert!(output_text.contains("Actions: 1/2"));
    assert_eq!(stderr(&output).matches("action ").count(), 1);
    assert!(!directory.path().parent().unwrap().join("escaped").exists());

    let history = output_text
        .split("Activity history (metadata only):")
        .nth(1)
        .unwrap();
    assert!(history.contains("ActionFailed { action: CreateDirectory }"));
    assert!(!history.contains("../escaped"));
    assert_lifecycle_transitions(output_text, "failed");
}

#[test]
fn task_replaces_one_exact_match_and_prints_metadata_only() {
    let directory = TempDir::new();
    let match_text = "PRIVATE_MATCH_33";
    let replacement_text = "PRIVATE_REPLACEMENT_44";
    fs::write(
        directory.path().join("note.txt"),
        format!("before {match_text} after"),
    )
    .unwrap();
    let input = format!("replace note.txt {match_text} => {replacement_text}\ncomplete done\n");

    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Replace one exact match",
            "--max-actions",
            "2",
        ],
        input.as_bytes(),
    );

    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("Observation 1: replaced text in note.txt"));
    assert!(stdout.contains("Turn outcome: success: done"));
    assert!(stdout.contains("Actions: 2/2"));
    let activity = stdout
        .split("Activity history (metadata only):")
        .nth(1)
        .unwrap();
    assert!(activity.contains("TextReplaced { bytes_written:"));
    assert!(activity.contains("Completed"));
    assert!(!stdout.contains(match_text));
    assert!(!stdout.contains(replacement_text));
    assert!(!activity.contains(match_text));
    assert!(!activity.contains(replacement_text));
    assert_eq!(
        fs::read_to_string(directory.path().join("note.txt")).unwrap(),
        format!("before {replacement_text} after")
    );
}

#[test]
fn task_can_replace_a_match_with_empty_text() {
    let directory = TempDir::new();
    fs::write(directory.path().join("note.txt"), "remove this text").unwrap();

    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Remove one exact match",
            "--max-actions",
            "2",
        ],
        b"replace note.txt remove this text => \ncomplete done\n",
    );

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("Observation 1: replaced text in note.txt (0 bytes)"));
    assert_eq!(
        fs::read_to_string(directory.path().join("note.txt")).unwrap(),
        ""
    );
}

#[test]
fn task_replaces_with_multibyte_whitespace_after_the_path() {
    let directory = TempDir::new();
    fs::write(directory.path().join("note.txt"), "before needle after").unwrap();

    let input = "replace note.txt\u{2003}needle => fresh\ncomplete done\n";
    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Replace a match after Unicode whitespace",
            "--max-actions",
            "2",
        ],
        input.as_bytes(),
    );

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        fs::read_to_string(directory.path().join("note.txt")).unwrap(),
        "before fresh after"
    );
}

#[test]
fn task_replaces_with_multibyte_whitespace_after_the_action() {
    let directory = TempDir::new();
    fs::write(directory.path().join("note.txt"), "before needle after").unwrap();

    let input = "replace\u{2003}note.txt needle => fresh\ncomplete done\n";
    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Replace a match after Unicode whitespace",
            "--max-actions",
            "2",
        ],
        input.as_bytes(),
    );

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        fs::read_to_string(directory.path().join("note.txt")).unwrap(),
        "before fresh after"
    );
}

#[test]
fn task_records_and_stops_after_a_failed_replacement_with_ideographic_space() {
    let directory = TempDir::new();
    let original_contents = "before original after";
    fs::write(directory.path().join("note.txt"), original_contents).unwrap();

    let input = "replace note.txt\u{3000}needle => fresh\ncomplete must_not_run\n";
    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Record a rejected replacement",
            "--max-actions",
            "3",
        ],
        input.as_bytes(),
    );

    assert_eq!(output.status.code(), Some(1));
    let output = stdout(&output);
    assert!(output.contains("replacement in note.txt failed"));
    assert!(output.contains("match text was not found"));
    assert!(output.contains("Actions: 1/3"));
    assert!(output.contains("ActionFailed { action: ReplaceText }"));
    assert!(output.contains("Turn state: failed"));
    assert!(output.contains("Task state: failed"));
    assert_lifecycle_transitions(output, "failed");
    assert!(!output.contains("needle"));
    assert!(!output.contains("fresh"));
    assert!(!output.contains("must_not_run"));
    assert_eq!(
        fs::read_to_string(directory.path().join("note.txt")).unwrap(),
        original_contents
    );
}

#[test]
fn task_rejects_ambiguous_replacement_once_without_printing_text_or_reading_again() {
    let directory = TempDir::new();
    let match_text = "PRIVATE_MATCH_57";
    let replacement_text = "PRIVATE_REPLACEMENT_68";
    fs::write(
        directory.path().join("note.txt"),
        format!("{match_text} {match_text}"),
    )
    .unwrap();
    let input =
        format!("replace note.txt {match_text} => {replacement_text}\ncomplete must_not_run\n");

    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Reject an ambiguous match",
            "--max-actions",
            "3",
        ],
        input.as_bytes(),
    );

    assert_eq!(output.status.code(), Some(1));
    let stdout = stdout(&output);
    assert!(stdout.contains("replacement in note.txt failed"));
    assert!(stdout.contains("match text is ambiguous"));
    assert!(stdout.contains("Actions: 1/3"));
    assert!(stdout.contains("ActionFailed { action: ReplaceText }"));
    assert!(!stdout.contains(match_text));
    assert!(!stdout.contains(replacement_text));
    assert!(!stdout.contains("must_not_run"));
    assert_eq!(stderr(&output).matches("action ").count(), 1);
    assert_eq!(
        fs::read_to_string(directory.path().join("note.txt")).unwrap(),
        format!("{match_text} {match_text}")
    );
}

#[test]
fn task_continue_starts_a_second_turn_with_the_same_workspace_and_shared_history() {
    let directory = TempDir::new();

    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Carry work across turns",
            "--max-actions",
            "4",
        ],
        b"create carried.txt retained effect\ncontinue\nread carried.txt\ncomplete finished\n",
    );

    assert!(output.status.success(), "{}", stderr(&output));
    let output_text = stdout(&output);
    assert!(output_text.contains("Turn 1 result: success: continued"));
    assert!(output_text.contains("Turn 2 result: success: finished"));
    assert!(output_text.contains("Task outcome: succeeded"));
    assert!(output_text.contains("Actions: 4/4"));
    assert!(output_text.contains("Task/turn lifecycle history (metadata only):"));
    let turn_one = output_text.find("Turn 1 result:").unwrap();
    let turn_two = output_text.find("Turn 2 result:").unwrap();
    let task_outcome = output_text.find("Task outcome:").unwrap();
    assert!(turn_one < turn_two && turn_two < task_outcome);
    let lifecycle = output_text
        .split("Task/turn lifecycle history (metadata only):")
        .nth(1)
        .unwrap();
    let first_turn_ended = lifecycle.find("sequence 4: Turn {").unwrap();
    let second_turn_created = lifecycle.find("sequence 5: TurnCreated {").unwrap();
    let task_completed = lifecycle.find("sequence 8: Task {").unwrap();
    assert!(first_turn_ended < second_turn_created && second_turn_created < task_completed);
    assert!(output_text.contains("Observation 1: created carried.txt (15 bytes)"));
    assert!(output_text.contains("Observation 2: read carried.txt"));
    assert!(output_text.contains("retained effect"));
    let activity = output_text
        .split("Activity history (metadata only):")
        .nth(1)
        .unwrap();
    assert!(activity.contains("Continued"));
    assert!(activity.contains("FileCreated { bytes_written: 15 }"));
    assert!(activity.contains("FileRead { bytes_read: 15 }"));
    assert!(!activity.contains("retained effect"));
    assert_eq!(
        fs::read_to_string(directory.path().join("carried.txt")).unwrap(),
        "retained effect"
    );
    assert_eq!(stderr(&output).matches("action ").count(), 4);
}

#[test]
fn task_continue_at_the_last_action_fails_without_starting_another_turn() {
    let directory = TempDir::new();

    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Stay within the budget",
            "--max-actions",
            "1",
        ],
        b"continue\ncomplete too late\n",
    );

    assert_eq!(output.status.code(), Some(1));
    let output_text = stdout(&output);
    assert!(output_text.contains("Turn outcome: failure: action budget exhausted after 1 actions"));
    assert!(output_text.contains("Task outcome: failed"));
    assert!(output_text.contains("Actions: 1/1"));
    assert!(!output_text.contains("Turn 2 result:"));
    assert!(!output_text.contains("Task/turn lifecycle history"));
    assert!(!output_text.contains("too late"));
    let activity = output_text
        .split("Activity history (metadata only):")
        .nth(1)
        .unwrap();
    assert!(activity.contains("Continue"));
    assert!(activity.contains("BudgetExhausted { actions: 1 }"));
    assert_eq!(stderr(&output).matches("action ").count(), 1);
}

#[test]
fn task_reads_only_the_requested_range_and_keeps_history_metadata_only() {
    let directory = TempDir::new();
    fs::write(
        directory.path().join("notes with spaces.txt"),
        "first line\nsecond line\nthird line",
    )
    .unwrap();

    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Read selected lines",
            "--max-actions",
            "2",
        ],
        b"read-range notes with spaces.txt 2 2\ncomplete done\n",
    );

    assert!(output.status.success(), "{}", stderr(&output));
    let output = stdout(&output);
    assert!(output.contains("Observation 1: read-range notes with spaces.txt lines 2-3"));
    assert!(output.contains("second line\nthird line"));
    assert!(!output.contains("first line"));
    assert!(output.contains("Actions: 2/2"));
    let activity = output
        .split("Activity history (metadata only):")
        .nth(1)
        .unwrap();
    assert!(activity.contains("FileRangeRead { start_line: 2, end_line: 3, bytes_returned: 22 }"));
    assert!(!activity.contains("second line"));
    assert!(!activity.contains("third line"));
}

#[test]
fn task_range_reads_report_eof_and_newline_boundaries() {
    let directory = TempDir::new();
    fs::write(directory.path().join("trailing.txt"), "first\nsecond\n").unwrap();
    fs::write(directory.path().join("empty-line.txt"), "\n").unwrap();
    fs::write(directory.path().join("empty.txt"), "").unwrap();

    let past_eof = run_with_input(
        directory.path(),
        &["task", "--goal", "Read to EOF", "--max-actions", "2"],
        b"read-range trailing.txt 2 200\ncomplete done\n",
    );
    assert!(past_eof.status.success(), "{}", stderr(&past_eof));
    let past_eof = stdout(&past_eof);
    assert!(past_eof.contains("Observation 1: read-range trailing.txt lines 2-2"));
    assert!(past_eof.contains("second\n"));
    assert!(!past_eof.contains("first"));

    let empty_line = run_with_input(
        directory.path(),
        &["task", "--goal", "Read an empty line", "--max-actions", "2"],
        b"read-range empty-line.txt 1 1\ncomplete done\n",
    );
    assert!(empty_line.status.success(), "{}", stderr(&empty_line));
    let empty_line = stdout(&empty_line);
    assert!(empty_line.contains("Observation 1: read-range empty-line.txt lines 1-1\n\n"));
    assert!(empty_line.contains("FileRangeRead { start_line: 1, end_line: 1, bytes_returned: 0 }"));

    let empty_file_output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Reject an empty file start",
            "--max-actions",
            "2",
        ],
        b"read-range empty.txt 1 1\ncomplete must not run\n",
    );
    assert_eq!(empty_file_output.status.code(), Some(1));
    let empty_file = stdout(&empty_file_output);
    assert!(empty_file.contains("starting line 1 does not exist"));
    assert!(empty_file.contains("Actions: 1/2"));
    assert!(!empty_file.contains("must not run"));
    assert_eq!(stderr(&empty_file_output).matches("action ").count(), 1);
}

#[test]
fn task_range_read_rejects_invalid_arguments_and_oversized_excerpt_once() {
    let directory = TempDir::new();
    fs::write(directory.path().join("note.txt"), "available\n").unwrap();
    fs::write(
        directory.path().join("large-line.txt"),
        "x".repeat(64 * 1024 + 1),
    )
    .unwrap();

    for (input, expected_error) in [
        (
            b"read-range note.txt 0 1\ncomplete later\n".as_slice(),
            "starting line must be positive",
        ),
        (
            b"read-range note.txt 1 0\ncomplete later\n".as_slice(),
            "line count must be positive",
        ),
        (
            b"read-range note.txt 1 201\ncomplete later\n".as_slice(),
            "requested line count exceeds 200 lines",
        ),
        (
            b"read-range large-line.txt 1 1\ncomplete later\n".as_slice(),
            "selected excerpt exceeds 64 KiB",
        ),
    ] {
        let output = run_with_input(
            directory.path(),
            &[
                "task",
                "--goal",
                "Reject invalid range",
                "--max-actions",
                "3",
            ],
            input,
        );
        assert_eq!(output.status.code(), Some(1));
        let stdout = stdout(&output);
        assert!(stdout.contains(expected_error), "{stdout}");
        assert!(stdout.contains("Actions: 1/3"));
        assert!(stdout.contains("ActionFailed { action: ReadRange }"));
        assert!(!stdout.contains("must not run"));
        assert!(!stdout.contains(&"x".repeat(32)));
        assert_eq!(stderr(&output).matches("action ").count(), 1);
    }
}

#[test]
fn task_shares_the_action_budget_across_continued_turns() {
    let directory = TempDir::new();

    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Share one action budget",
            "--max-actions",
            "3",
        ],
        b"create carried.txt retained\ncontinue\nread carried.txt\ncomplete too late\n",
    );

    assert_eq!(output.status.code(), Some(1));
    let output_text = stdout(&output);
    assert!(output_text.contains("Turn 1 result: success: continued"));
    assert!(output_text.contains("Turn 2 result: failure: action budget exhausted after 1 actions"));
    assert!(output_text.contains("Task outcome: failed"));
    assert!(output_text.contains("Actions: 3/3"));
    assert!(!output_text.contains("too late"));
    assert_eq!(stderr(&output).matches("action ").count(), 3);
    assert_eq!(
        fs::read_to_string(directory.path().join("carried.txt")).unwrap(),
        "retained"
    );
}

#[test]
fn task_cancellation_during_a_later_turn_keeps_earlier_results_and_effects() {
    let directory = TempDir::new();

    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Cancel after continuing",
            "--max-actions",
            "6",
        ],
        b"create earlier.txt earlier effect\nread earlier.txt\ncontinue\ncreate kept.txt retained\ncancel\ncreate ignored.txt ignored\n",
    );

    assert_eq!(output.status.code(), Some(130));
    let output_text = stdout(&output);
    assert!(output_text.contains("Turn 1 result: success: continued"));
    assert!(output_text.contains("Turn 2 result: cancelled by caller"));
    assert!(output_text.contains("Task outcome: cancelled by caller"));
    assert!(output_text.contains("Actions: 5/6"));
    assert!(output_text.contains("earlier effect"));
    assert!(!output_text.contains("ignored.txt"));
    assert_eq!(
        fs::read_to_string(directory.path().join("kept.txt")).unwrap(),
        "retained"
    );
    assert_eq!(
        fs::read_to_string(directory.path().join("earlier.txt")).unwrap(),
        "earlier effect"
    );
    assert!(!directory.path().join("ignored.txt").exists());
    assert_eq!(stderr(&output).matches("action ").count(), 5);
}

#[test]
fn task_failure_after_continue_stops_before_another_decision() {
    let directory = TempDir::new();

    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Stop after an invalid action",
            "--max-actions",
            "4",
        ],
        b"continue\ndelete note.txt\ncomplete too late\n",
    );

    assert_eq!(output.status.code(), Some(1));
    let output_text = stdout(&output);
    assert!(output_text.contains("Turn 1 result: success: continued"));
    assert!(output_text.contains("Turn 2 result: failure:"));
    assert!(output_text.contains("Task outcome: failed"));
    assert!(!output_text.contains("too late"));
    assert_eq!(stderr(&output).matches("action ").count(), 2);
}

#[test]
fn task_cancel_stops_before_reading_or_running_a_later_action() {
    let directory = TempDir::new();

    let output = run_with_input(
        directory.path(),
        &["task", "--goal", "Inspect files", "--max-actions", "3"],
        b"cancel\ncreate must-not-exist.txt ignored\n",
    );

    assert_eq!(output.status.code(), Some(130));
    let output_text = stdout(&output);
    assert!(output_text.contains("Task state: cancelled"));
    assert!(output_text.contains("Turn state: cancelled"));
    assert!(output_text.contains("Turn outcome: cancelled by caller"));
    assert!(output_text.contains("Actions: 1/3"));
    assert_lifecycle_transitions(output_text, "cancelled");
    assert!(output_text.contains("- Cancelled"));
    assert!(!output_text.contains("Turn outcome: success"));
    assert!(!output_text.contains("Turn outcome: failure"));
    assert_eq!(stderr(&output).matches("action ").count(), 1);
    assert!(!directory.path().join("must-not-exist.txt").exists());
}

#[test]
fn task_cancel_preserves_prior_observations_and_effects_in_metadata_order() {
    let directory = TempDir::new();
    fs::write(directory.path().join("brief.txt"), "private contents").unwrap();

    let output = run_with_input(
        directory.path(),
        &["task", "--goal", "Inspect files", "--max-actions", "4"],
        b"read brief.txt\ncreate kept.txt retained effect\ncancel\ncreate must-not-exist.txt ignored\n",
    );

    assert_eq!(output.status.code(), Some(130));
    let output_text = stdout(&output);
    let first = output_text.find("Observation 1: read brief.txt").unwrap();
    let second = output_text.find("Observation 2: created kept.txt").unwrap();
    let state = output_text.find("Task state: cancelled").unwrap();
    assert!(first < second && second < state);
    assert!(output_text.contains("private contents"));
    assert!(output_text.contains("Turn state: cancelled"));
    assert!(output_text.contains("Turn outcome: cancelled by caller"));
    assert!(output_text.contains("Actions: 3/4"));

    let history = output_text
        .split("Activity history (metadata only):")
        .nth(1)
        .unwrap();
    let read = history.find("FileRead { bytes_read: 16 }").unwrap();
    let created = history.find("FileCreated { bytes_written: 15 }").unwrap();
    let cancelled = history.find("Cancelled").unwrap();
    assert!(read < created && created < cancelled);
    assert!(!history.contains("private contents"));
    assert!(!history.contains("retained effect"));
    assert_eq!(
        fs::read_to_string(directory.path().join("kept.txt")).unwrap(),
        "retained effect"
    );
    assert!(!directory.path().join("must-not-exist.txt").exists());
    assert_eq!(stderr(&output).matches("action ").count(), 3);
}

#[test]
fn task_exhausts_the_action_budget_with_one_failed_terminal_outcome() {
    let directory = TempDir::new();
    fs::write(directory.path().join("brief.txt"), "brief").unwrap();

    let output = run_with_input(
        directory.path(),
        &["task", "--goal", "Inspect files", "--max-actions", "2"],
        b"read brief.txt\nlist .\ncomplete too late\n",
    );

    assert_eq!(output.status.code(), Some(1));
    let output = stdout(&output);
    assert!(output.contains("Observation 1: read brief.txt"));
    assert!(output.contains("Observation 2: listed ."));
    assert!(output.contains("Turn state: failed"));
    assert!(output.contains("Turn outcome: failure: action budget exhausted after 2 actions"));
    assert!(output.contains("Actions: 2/2"));
    assert!(output.contains("Task state: failed"));
    assert_lifecycle_transitions(output, "failed");
    assert!(!output.contains("too late"));
}

#[test]
fn task_eof_and_invalid_input_share_a_failed_terminal_state() {
    let directory = TempDir::new();
    let cases: [(&[u8], &str); 2] = [
        (b"", "end of input"),
        (b"delete note.txt\n", "unsupported workspace action"),
    ];

    for (input, expected_error) in cases {
        let output = run_with_input(
            directory.path(),
            &["task", "--goal", "Inspect files", "--max-actions", "3"],
            input,
        );

        assert_eq!(output.status.code(), Some(1));
        let output = stdout(&output);
        assert!(output.contains("Turn state: failed"));
        assert!(output.contains("Turn outcome: failure:"));
        assert!(output.contains("Actions: 1/3"));
        assert!(output.contains(expected_error));
    }
}

#[test]
fn task_accepts_an_action_line_at_the_documented_byte_limit() {
    let directory = TempDir::new();
    let mut input = b"list . ".to_vec();
    input.resize(MAX_TASK_ACTION_LINE_BYTES - 1, b' ');
    input.push(b'\n');
    input.extend_from_slice(b"complete done\n");
    assert_eq!(
        input.iter().position(|byte| *byte == b'\n').unwrap() + 1,
        MAX_TASK_ACTION_LINE_BYTES
    );

    let output = run_with_input(
        directory.path(),
        &["task", "--goal", "Inspect files", "--max-actions", "2"],
        &input,
    );

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("Observation 1: listed . (0 entries)"));
    assert!(stdout(&output).contains("Turn outcome: success: done"));
    assert!(stdout(&output).contains("Actions: 2/2"));
}

#[test]
fn task_rejects_an_oversized_action_line_once_without_writing_or_parsing_a_prefix() {
    let directory = TempDir::new();
    let mut input = b"create should-not-exist.txt ".to_vec();
    input.extend(std::iter::repeat_n(b'x', MAX_TASK_ACTION_LINE_BYTES));
    input.extend_from_slice(b"\ncomplete should-not-run\n");

    let output = run_with_input(
        directory.path(),
        &["task", "--goal", "Create a file", "--max-actions", "3"],
        &input,
    );

    assert_eq!(output.status.code(), Some(1));
    assert!(!directory.path().join("should-not-exist.txt").exists());
    assert!(!directory.path().join("should-not-run").exists());
    let output = stdout(&output);
    let limit_error = format!("action line exceeds limit of {MAX_TASK_ACTION_LINE_BYTES} bytes");
    assert_eq!(output.matches(&limit_error).count(), 2);
    assert!(output.contains("Observation 1: action failed:"));
    assert!(output.contains("Turn state: failed"));
    assert!(output.contains(&format!(
        "Turn outcome: failure: unsupported workspace action '{limit_error}'"
    )));
    assert!(output.contains("Actions: 1/3"));
    assert!(!output.contains("Observation 2:"));
}

#[test]
fn task_can_create_a_file_with_the_maximum_utf8_content() {
    let directory = TempDir::new();
    let contents = "é".repeat(MAX_FILE_SIZE / "é".len());
    let mut input = b"create a ".to_vec();
    input.extend_from_slice(contents.as_bytes());
    input.extend_from_slice(b"\ncomplete done\n");

    let output = run_with_input(
        directory.path(),
        &["task", "--goal", "Create a file", "--max-actions", "2"],
        &input,
    );

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("Observation 1: created a (1048576 bytes)"));
    assert!(stdout(&output).contains("Turn outcome: success: done"));
    assert_eq!(
        fs::read_to_string(directory.path().join("a")).unwrap(),
        contents
    );
}

#[test]
fn task_rejects_outside_and_existing_file_creations_without_writing() {
    let directory = TempDir::new();
    let workspace = directory.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let outside = directory.path().join("outside.txt");
    fs::write(&outside, "keep outside").unwrap();
    fs::write(workspace.join("existing.txt"), "keep existing").unwrap();

    let outside_output = run_with_input(
        &workspace,
        &["task", "--goal", "Create a file", "--max-actions", "1"],
        b"create ../outside.txt replace\n",
    );
    let existing_output = run_with_input(
        &workspace,
        &["task", "--goal", "Create a file", "--max-actions", "1"],
        b"create existing.txt replace\n",
    );

    assert_eq!(outside_output.status.code(), Some(1));
    assert_eq!(existing_output.status.code(), Some(1));
    assert!(stdout(&outside_output).contains("Turn outcome: failure:"));
    assert!(stdout(&outside_output).contains("path must stay inside the current directory"));
    assert!(stdout(&existing_output).contains("file already exists"));
    assert_eq!(fs::read_to_string(outside).unwrap(), "keep outside");
    assert_eq!(
        fs::read_to_string(workspace.join("existing.txt")).unwrap(),
        "keep existing"
    );
}

#[test]
fn malformed_quoted_path_fails_once_and_stops_the_task() {
    let directory = TempDir::new();
    let private_payload = "PRIVATE_CREATE_PAYLOAD";
    let input = format!("create \"unterminated {private_payload}\ncomplete must_not_run\n");
    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Reject malformed input",
            "--max-actions",
            "3",
        ],
        input.as_bytes(),
    );

    assert_eq!(output.status.code(), Some(1));
    let output_text = stdout(&output);
    assert!(output_text.contains("Task state: failed"));
    assert_eq!(
        output_text.matches("Observation 1: action failed:").count(),
        1
    );
    assert!(output_text.contains("unsupported workspace action 'invalid quoted path arguments'"));
    assert!(output_text.contains(
        "Turn outcome: failure: unsupported workspace action 'invalid quoted path arguments'"
    ));
    assert_eq!(
        output_text
            .matches("ActionFailed { action: Unsupported }")
            .count(),
        1
    );
    assert!(output_text.contains("Actions: 1/3"));
    assert!(!output_text.contains(private_payload));
    assert!(!output_text.contains("must_not_run"));
    assert_eq!(stderr(&output), "action 1/3> ");
    assert_lifecycle_transitions(output_text, "failed");
}

#[cfg(unix)]
#[test]
fn quoted_task_paths_still_reject_symlinks() {
    use std::os::unix::fs::symlink;

    let directory = TempDir::new();
    let workspace = directory.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let outside = directory.path().join("outside.txt");
    fs::write(&outside, "outside contents").unwrap();
    symlink(&outside, workspace.join("alias.txt")).unwrap();

    let output = run_with_input(
        &workspace,
        &[
            "task",
            "--goal",
            "Reject symlink paths",
            "--max-actions",
            "1",
        ],
        b"read \"alias.txt\"\n",
    );

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).contains("path must stay inside the current directory"));
    assert!(!stdout(&output).contains("outside contents"));
}

#[test]
fn task_requires_a_nonempty_goal_and_positive_action_limit() {
    let directory = TempDir::new();
    let missing_goal = run(Some(directory.path()), &["task", "--max-actions", "1"]);
    let empty_goal = run(
        Some(directory.path()),
        &["task", "--goal", " ", "--max-actions", "1"],
    );
    let zero_limit = run(
        Some(directory.path()),
        &["task", "--goal", "Inspect files", "--max-actions", "0"],
    );

    assert_eq!(missing_goal.status.code(), Some(2));
    assert!(stderr(&missing_goal).contains("the following argument is required: --goal"));
    assert_eq!(empty_goal.status.code(), Some(2));
    assert!(stderr(&empty_goal).contains("goal must not be empty"));
    assert_eq!(zero_limit.status.code(), Some(2));
    assert!(stderr(&zero_limit).contains("action limit must be a positive integer"));
}

#[test]
fn task_help_lists_checkpoint_options_and_describes_the_invocation_budget() {
    let directory = TempDir::new();
    let output = run(Some(directory.path()), &["task", "--help"]);

    assert!(output.status.success());
    assert!(stdout(&output).contains("  continue\n"));
    assert!(stdout(&output).contains("read-range PATH START_LINE MAX_LINES"));
    assert!(stdout(&output).contains("at most 200 lines and 64 KiB"));
    assert!(stdout(&output).contains("replace PATH MATCH_TEXT => REPLACEMENT_TEXT"));
    assert!(stdout(&output).contains("search DIRECTORY QUERY"));
    assert!(stdout(&output).contains("search-tree DIRECTORY QUERY"));
    assert!(stdout(&output).contains("JSON double-quoted string"));
    assert!(stdout(&output).contains("reusable quoted path tokens"));
    assert!(stdout(&output).contains("action limit for this invocation"));
    assert!(stdout(&output).contains("--model NAME"));
    assert!(stdout(&output).contains("--workspace PATH"));
    assert!(stdout(&output).contains("--checkpoint-out PATH"));
    assert!(stdout(&output).contains("--resume PATH"));
    assert!(stdout(&output).contains("--observation-context-budget-bytes N"));
    assert!(stdout(&output).contains("raw TaskSession observations are unchanged"));
    assert!(stdout(&output).contains(
        "choose ollama, gemini, openai, xai, anthropic, cloudflare, cloudflare-ai-gateway, groq, openrouter, deepseek, zai, mistral, or nvidia_nim"
    ));
    assert!(stdout(&output).contains("XAI_API_KEY -> https://api.x.ai/v1/responses"));
    assert!(stdout(&output).contains("CLOUDFLARE_ACCOUNT_ID + CLOUDFLARE_API_TOKEN"));
    assert!(stdout(&output).contains("CLOUDFLARE_AI_GATEWAY_ID"));
    assert!(stdout(&output).contains("cf-aig-gateway-id"));
    assert!(stdout(&output).contains("GROQ_API_KEY"));
    assert!(stdout(&output).contains("OPENROUTER_API_KEY"));
    assert!(stdout(&output).contains("api.groq.com/openai/v1/chat/completions"));
    assert!(stdout(&output).contains("openrouter.ai/api/v1/chat/completions"));
    assert!(stdout(&output).contains("may select an upstream provider for the requested model"));
    assert!(stdout(&output).contains("Without --workspace"));
    assert!(stdout(&output).contains("--workspace PATH works with --model NAME"));
    assert!(stdout(&output).contains("127.0.0.1:11434"));
    assert!(stdout(&output).contains("Without --model, task remains caller-directed"));
    assert!(stdout(&output).contains("Read observations can include workspace file text."));
    assert!(stdout(&output).contains("not prior observations or file contents"));
    assert!(stdout(&output).contains("new --checkpoint-out path for each pause"));
    assert!(stdout(&output).contains("new checkpoint is written only after a completed"));
    assert!(stdout(&output).contains("turn reaches the safe continue boundary"));
    assert!(stdout(&output)
        .contains("A failed or interrupted turn may already have changed workspace files."));
    assert!(stdout(&output)
        .contains("The most recent checkpoint stays unchanged or the requested new checkpoint"));
    assert!(stdout(&output)
        .contains("Inspect and reconcile the current workspace before resuming from an older"));
    assert!(stdout(&output).contains("checkpoint after such a turn."));
}

#[test]
fn cloudflare_configuration_error_is_visible_before_lifecycle_in_process() {
    let directory = TempDir::new();
    let checkpoint = "new checkpoint.json";
    let mut command = command(
        Some(directory.path()),
        &[
            "task",
            "--goal",
            "Reject missing provider configuration",
            "--max-actions",
            "1",
            "--model",
            "test-model",
            "--provider",
            "cloudflare",
            "--workspace",
            directory.path().to_str().expect("UTF-8 test directory"),
            "--checkpoint-out",
            checkpoint,
        ],
    );
    for name in [
        "CLOUDFLARE_ACCOUNT_ID",
        "CLOUDFLARE_API_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GROQ_API_KEY",
        "OPENROUTER_API_KEY",
    ] {
        command.env_remove(name);
    }
    let output = command.output().expect("run Cloudflare preflight case");

    assert_eq!(output.status.code(), Some(2));
    assert!(stdout(&output).is_empty());
    assert!(stderr(&output).contains("CLOUDFLARE_ACCOUNT_ID"));
    assert!(!stderr(&output).contains("model decision"));
    assert!(!directory.path().join(checkpoint).exists());
}

#[test]
fn task_search_actions_emit_quoted_paths_with_escapes_and_unicode() {
    let directory = TempDir::new();
    let path = "quoted \"name\" \\ café.txt";
    fs::write(directory.path().join(path), "needle\n").unwrap();

    let output = run_with_input(
        directory.path(),
        &["task", "--goal", "Find both paths", "--max-actions", "3"],
        b"search . needle\nsearch-tree . needle\ncomplete done\n",
    );

    assert!(output.status.success(), "{}", stderr(&output));
    let output = stdout(&output);
    let token = r#""quoted \"name\" \\ café.txt""#;
    assert_eq!(output.matches(&format!("  {token}:1\n")).count(), 2);
    assert!(output.contains("Observation 1: search in . found 1 locations"));
    assert!(output.contains("Observation 2: search-tree in . found 1 locations"));
    assert!(output.contains("Turn outcome: success: done"));
}

#[test]
fn task_searches_hidden_files_in_order_and_reports_only_matching_line_locations() {
    let directory = TempDir::new();
    fs::write(
        directory.path().join("z.txt"),
        "first line\nneedle secret needle\nNeedle different case\n",
    )
    .unwrap();
    fs::write(directory.path().join(".hidden"), "needle hidden\n").unwrap();
    fs::create_dir(directory.path().join("nested")).unwrap();
    fs::write(
        directory.path().join("nested/ignored.txt"),
        "needle nested\n",
    )
    .unwrap();

    let output = run_with_input(
        directory.path(),
        &["task", "--goal", "Find a literal", "--max-actions", "2"],
        b"search . needle\ncomplete done\n",
    );

    assert!(output.status.success(), "{}", stderr(&output));
    let output = stdout(&output);
    let hidden = output.find("  \".hidden\":1").unwrap();
    let regular = output.find("  \"z.txt\":2").unwrap();
    assert!(hidden < regular, "search locations must be ordered by path");
    assert!(output.contains("Observation 1: search in . found 2 locations"));
    assert!(output.contains("Turn outcome: success: done"));
    assert!(output.contains("Actions: 2/2"));
    assert!(!output.contains("needle"));
    assert!(!output.contains("secret"));
    assert!(!output.contains("nested/ignored.txt"));
    assert!(!output.contains("\"z.txt\":3"));

    let activity = output
        .split("Activity history (metadata only):")
        .nth(1)
        .unwrap();
    assert!(activity.contains("TextSearched { location_count: 2 }"));
    assert!(!activity.contains("needle"));
}

#[test]
fn task_search_with_no_matches_reports_an_empty_location_list() {
    let directory = TempDir::new();
    fs::write(directory.path().join("note.txt"), "different literal\n").unwrap();

    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Find a missing literal",
            "--max-actions",
            "2",
        ],
        b"search . absent\ncomplete done\n",
    );

    assert!(output.status.success(), "{}", stderr(&output));
    let output = stdout(&output);
    assert!(output.contains("Observation 1: search in . found 0 locations"));
    assert!(output.contains("Turn outcome: success: done"));
    assert!(output.contains("TextSearched { location_count: 0 }"));
    assert!(!output.contains("\"note.txt\":"));
}

#[test]
fn task_search_failure_is_terminal_and_does_not_print_partial_locations_or_contents() {
    let directory = TempDir::new();
    let query = "PRIVATE_SEARCH_FAILURE_QUERY_31";
    fs::write(directory.path().join("a.txt"), format!("{query} first\n")).unwrap();
    fs::write(
        directory.path().join("z-invalid.txt"),
        [b"private bytes ".as_slice(), &[0xff]].concat(),
    )
    .unwrap();
    let input = format!("search . {query}\ncomplete must_not_run\n");

    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Reject invalid UTF-8",
            "--max-actions",
            "3",
        ],
        input.as_bytes(),
    );

    assert_eq!(output.status.code(), Some(1));
    let stderr_output = stderr(&output);
    let output = stdout(&output);
    assert!(output
        .contains("search in . failed: workspace text search failed: file is not valid UTF-8"));
    assert!(output.contains("ActionFailed { action: SearchText }"));
    assert!(output
        .contains("Turn outcome: failure: workspace text search failed: file is not valid UTF-8"));
    assert!(output.contains("Task state: failed"));
    assert!(output.contains("Actions: 1/3"));
    assert!(!output.contains(query));
    assert!(!output.contains("private bytes"));
    assert!(!output.contains("\"a.txt\":1"));
    assert!(!output.contains("must_not_run"));
    assert_eq!(stderr_output.matches("action ").count(), 1);
}

#[test]
fn task_search_rejects_workspace_escapes() {
    let directory = TempDir::new();
    let workspace = directory.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    fs::write(directory.path().join("outside.txt"), "outside secret").unwrap();

    let output = run_with_input(
        &workspace,
        &["task", "--goal", "Stay in workspace", "--max-actions", "1"],
        b"search \"../\" outside\n",
    );

    assert_eq!(output.status.code(), Some(1));
    let output = stdout(&output);
    assert!(output
        .contains("workspace text search failed: path must stay inside the current directory"));
    assert!(output.contains("Actions: 1/1"));
    assert!(!output.contains("outside secret"));
}

#[test]
fn task_search_escapes_control_characters_in_returned_paths() {
    let directory = TempDir::new();
    fs::write(directory.path().join("line\nbreak.txt"), "needle\n").unwrap();

    let output = run_with_input(
        directory.path(),
        &["task", "--goal", "Find a literal", "--max-actions", "2"],
        b"search . needle\ncomplete done\n",
    );

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let output = stdout(&output);
    assert!(output.contains("\"line\\nbreak.txt\":1"));
    assert!(!output.contains("line\nbreak.txt"));
}

#[test]
fn task_search_tree_finds_nested_hidden_matches_in_order_without_contents() {
    let directory = TempDir::new();
    fs::create_dir_all(directory.path().join("nested/.hidden-dir")).unwrap();
    fs::write(directory.path().join("z.txt"), "needle phrase z\n").unwrap();
    fs::write(directory.path().join(".hidden"), "needle phrase hidden\n").unwrap();
    fs::write(
        directory.path().join("nested/.hidden-dir/a.txt"),
        "skip\nneedle phrase nested secret\n",
    )
    .unwrap();

    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Find nested literals",
            "--max-actions",
            "2",
        ],
        b"search-tree . needle phrase\ncomplete done\n",
    );

    assert!(output.status.success(), "{}", stderr(&output));
    let output = stdout(&output);
    let hidden = output.find("  \".hidden\":1").unwrap();
    let nested = output.find("  \"nested/.hidden-dir/a.txt\":2").unwrap();
    let regular = output.find("  \"z.txt\":1").unwrap();
    assert!(hidden < nested && nested < regular);
    assert!(output.contains("Observation 1: search-tree in . found 3 locations"));
    assert!(output.contains("Turn outcome: success: done"));
    assert!(output.contains("Actions: 2/2"));
    assert!(!output.contains("needle phrase"));
    assert!(!output.contains("hidden secret"));
    assert!(!output.contains("nested secret"));
    let activity = output
        .split("Activity history (metadata only):")
        .nth(1)
        .unwrap();
    assert!(activity.contains("TreeTextSearched { location_count: 3 }"));
    assert!(!activity.contains("needle"));
}

#[test]
fn task_search_tree_no_match_and_failure_are_metadata_only_and_terminal() {
    let no_match_directory = TempDir::new();
    fs::create_dir_all(no_match_directory.path().join("nested")).unwrap();
    fs::write(
        no_match_directory.path().join("nested/note.txt"),
        "different text\n",
    )
    .unwrap();
    let no_match = run_with_input(
        no_match_directory.path(),
        &[
            "task",
            "--goal",
            "Find a missing literal",
            "--max-actions",
            "2",
        ],
        b"search-tree nested absent\ncomplete done\n",
    );
    assert!(no_match.status.success(), "{}", stderr(&no_match));
    assert!(stdout(&no_match).contains("search-tree in nested found 0 locations"));
    assert!(stdout(&no_match).contains("TreeTextSearched { location_count: 0 }"));

    let directory = TempDir::new();
    let query = "PRIVATE_TREE_FAILURE_QUERY_31";
    fs::create_dir_all(directory.path().join("nested")).unwrap();
    fs::write(
        directory.path().join("nested/a.txt"),
        format!("{query} private match\n"),
    )
    .unwrap();
    fs::write(
        directory.path().join("nested/z-invalid.txt"),
        [b"private bytes ".as_slice(), &[0xff]].concat(),
    )
    .unwrap();
    let input = format!("search-tree . {query}\ncomplete must_not_run\n");
    let output = run_with_input(
        directory.path(),
        &[
            "task",
            "--goal",
            "Reject invalid UTF-8",
            "--max-actions",
            "3",
        ],
        input.as_bytes(),
    );

    assert_eq!(output.status.code(), Some(1));
    let stdout_output = stdout(&output);
    assert!(stdout_output.contains(
        "search-tree in . failed: workspace text search failed: file is not valid UTF-8"
    ));
    assert!(stdout_output.contains("ActionFailed { action: SearchTreeText }"));
    assert!(stdout_output
        .contains("Turn outcome: failure: workspace text search failed: file is not valid UTF-8"));
    assert!(stdout_output.contains("Actions: 1/3"));
    assert!(!stdout_output.contains(query));
    assert!(!stdout_output.contains("private bytes"));
    assert!(!stdout_output.contains("nested/a.txt:1"));
    assert!(!stdout_output.contains("must_not_run"));
    assert_eq!(stderr(&output).matches("action ").count(), 1);
}
