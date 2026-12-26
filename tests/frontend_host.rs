#![cfg(feature = "interactive-host")]

use std::process::Command;

#[test]
fn cli_help_points_to_optional_tui_without_launching_it() {
    let workspace = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rejentt"))
        .current_dir(workspace.path())
        .arg("--help")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("If you installed the separate, optional rejentt-tui binary"));
    assert!(text.lines().any(|line| line == "  rejentt-tui --help"));
    assert!(!text.contains('\x1b'));
    assert_eq!(std::fs::read_dir(workspace.path()).unwrap().count(), 0);
}

#[test]
fn opt_in_build_exposes_the_same_offline_provider_directory_to_frontends() {
    let workspace = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rejentt"))
        .current_dir(workspace.path())
        .args(["providers", "--provider", "nvidia", "--json"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(output.stderr.is_empty());
    let from_cli: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let shared = rejentt::frontend::provider_directory::browse().unwrap();
    let from_contract: Vec<_> = shared.iter().filter(|row| row.matches("nvidia")).collect();
    assert_eq!(from_contract.len(), 1);
    assert_eq!(from_cli, serde_json::to_value(&from_contract).unwrap());
    assert_eq!(from_contract[0].id, "nvidia_nim");
    assert_eq!(
        from_contract[0].connection_methods,
        [rejentt::frontend::provider_directory::ProviderConnectionMethod::ApiKey]
    );
    assert!(from_contract[0].live_verified.is_none());
    assert_eq!(std::fs::read_dir(workspace.path()).unwrap().count(), 0);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod local_read_host {
    use rejentt::cli::{
        run_tui_local_read, run_tui_local_read_cancellable, LocalReadCancellation,
        LocalReadWorkspace,
    };
    use rejentt::frontend::event_viewer::capture::EventCapture;
    use rejentt::streaming::{
        JsonlEventReader, StreamEnvelope, StreamEvent, TaskInvocationOutcome,
    };
    use rejentt::task_lifecycle::TaskActivityKind;
    use std::io;
    use std::num::NonZeroUsize;
    use std::path::Path;

    fn read(workspace: &Path, relative_path: &str) -> (i32, String, Vec<StreamEnvelope>) {
        let mut output = Vec::new();
        let workspace = LocalReadWorkspace::capture(workspace).unwrap();
        let code = run_tui_local_read(&workspace, relative_path, &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (code, output, events)
    }

    #[test]
    fn prebinding_cancel_targets_only_one_local_invocation() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("input.txt"), "do not read this yet").unwrap();
        let workspace = LocalReadWorkspace::capture(dir.path()).unwrap();
        let control = LocalReadCancellation::default();
        control.request();
        let mut output = Vec::new();
        let code =
            run_tui_local_read_cancellable(&workspace, "input.txt", &mut output, &control).unwrap();
        assert_eq!(code, 130);
        let output = String::from_utf8(output).unwrap();
        let events: Vec<StreamEnvelope> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(matches!(
            events.last().map(|event| &event.event),
            Some(StreamEvent::TaskOutcome {
                outcome: TaskInvocationOutcome::Cancelled,
                ..
            })
        ));
        assert!(!events.iter().any(|event| matches!(
            event.event,
            StreamEvent::TaskActivityRecorded {
                kind: TaskActivityKind::FileRead,
                ..
            }
        )));
        let mut reused = Vec::new();
        assert!(
            run_tui_local_read_cancellable(&workspace, "input.txt", &mut reused, &control).is_err()
        );
        assert!(reused.is_empty());
        assert_eq!(read(dir.path(), "input.txt").0, 0);
    }

    #[test]
    fn real_read_is_recorded_once_without_exposing_path_or_contents() {
        let dir = tempfile::tempdir().unwrap();
        let path = "ข้อมูล \"test\".txt";
        let contents = "private local text";
        std::fs::write(dir.path().join(path), contents).unwrap();
        let (code, output, events) = read(dir.path(), path);
        assert_eq!(code, 0);
        assert!(output.len() <= 16 * 1024, "bounded local-read event stream");
        assert!(output.lines().all(|line| line.len() <= 4096));
        assert!(!output.contains("ข้อมูล"));
        assert!(!output.contains(contents));
        let mut reader = JsonlEventReader::new(output.as_bytes(), NonZeroUsize::new(4096).unwrap());
        let mut capture = EventCapture::live();
        let mut streamed_outcome = None;
        while let Some(event) = reader.next_event().expect("valid local-read event stream") {
            if let StreamEvent::TaskOutcome { outcome, .. } = &event.event {
                streamed_outcome = Some(*outcome);
            }
            capture.apply(event).expect("capture local-read event");
        }
        assert_eq!(streamed_outcome, Some(TaskInvocationOutcome::Succeeded));
        assert!(!capture
            .display_text()
            .unwrap_or_default()
            .contains(contents));
        let reads: Vec<_> = events
            .iter()
            .filter_map(|event| match &event.event {
                StreamEvent::TaskActivityRecorded {
                    task_id,
                    turn_id,
                    kind: TaskActivityKind::FileRead,
                    ..
                } => Some((task_id, turn_id)),
                _ => None,
            })
            .collect();
        let Some(StreamEvent::TaskOutcome {
            task_id,
            turn_id,
            outcome: TaskInvocationOutcome::Succeeded,
        }) = events.last().map(|event| &event.event)
        else {
            panic!("missing terminal success: {events:?}");
        };
        assert_eq!(reads, [(task_id, turn_id)]);
        assert_eq!(
            std::fs::read_to_string(dir.path().join(path)).unwrap(),
            contents
        );
    }

    #[test]
    fn missing_file_is_not_reported_as_success() {
        let dir = tempfile::tempdir().unwrap();
        let (code, _, events) = read(dir.path(), "missing.txt");
        assert_ne!(code, 0);
        assert!(matches!(
            events.last().map(|event| &event.event),
            Some(StreamEvent::TaskOutcome {
                outcome: TaskInvocationOutcome::Failed,
                ..
            })
        ));
        assert!(!events.iter().any(|event| matches!(
            event.event,
            StreamEvent::TaskActivityRecorded {
                kind: TaskActivityKind::FileRead,
                ..
            }
        )));
    }

    #[test]
    fn selected_path_cannot_read_through_a_symlink_outside_the_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("outside.txt");
        let contents = "outside workspace";
        std::fs::write(&target, contents).unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("link.txt")).unwrap();

        let (code, output, events) = read(dir.path(), "link.txt");
        assert_ne!(code, 0);
        assert!(!output.contains(contents));
        assert!(!output.contains("outside.txt"));
        assert!(matches!(
            events.last().map(|event| &event.event),
            Some(StreamEvent::TaskOutcome {
                outcome: TaskInvocationOutcome::Failed,
                ..
            })
        ));
    }

    #[test]
    fn captured_workspace_cannot_read_from_a_replacement_directory() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("selected");
        std::fs::create_dir(&root).unwrap();
        let capture = LocalReadWorkspace::capture(&root).unwrap();
        std::fs::rename(&root, parent.path().join("original")).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("only-in-replacement.txt"), "different root").unwrap();

        let mut output = Vec::new();
        let result = run_tui_local_read(&capture, "only-in-replacement.txt", &mut output);
        assert!(
            result.is_err(),
            "a replaced captured workspace must be rejected before launch"
        );
        let events = String::from_utf8(output).unwrap();
        assert!(
            events.is_empty(),
            "preflight rejection must not emit a task transcript"
        );
        assert!(!events.contains("different root"));
    }

    #[test]
    fn rejects_line_injection_and_outside_paths_before_start() {
        let dir = tempfile::tempdir().unwrap();
        let selected = LocalReadWorkspace::capture(dir.path()).unwrap();
        for path in [
            "input\ncreate unexpected.txt surprise",
            "../outside",
            "/tmp/file",
            "",
        ] {
            let mut output = Vec::new();
            let error = run_tui_local_read(&selected, path, &mut output).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(output.is_empty());
        }
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }
}
