#![cfg(feature = "runtime-host")]

use std::path::Path;
use std::process::{Command, Output};

#[test]
fn tui_help_is_available_without_taking_over_a_terminal() {
    let workspace = tempfile::tempdir().unwrap();
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rejentt-opentui-shell"))
            .current_dir(workspace.path())
            .args(args)
            .output()
            .unwrap()
    };
    let help = invoke(&["--help"]);
    assert!(help.status.success(), "{:?}", help.stderr);
    assert!(help.stderr.is_empty());
    let text = String::from_utf8(help.stdout).unwrap();
    assert!(text.contains("rejentt-tui --take-terminal"));
    assert!(text.contains("rejentt-tui --version"));
    assert!(text.contains("does not connect a model"));
    assert!(!text.contains('\x1b'));

    let offers_read_only_modes = cfg!(any(target_os = "linux", target_os = "macos"));
    for option in [
        "--view-events-fd FD",
        "--follow-events-fd FD",
        "--inspect-checkpoint FILE",
    ] {
        assert_eq!(text.contains(option), offers_read_only_modes, "{option}");
    }
    assert_eq!(
        text.contains("--read-local WORKSPACE"),
        offers_read_only_modes
    );
    assert_eq!(
        text.contains("REJENTT_TUI_REDUCED_MOTION=1"),
        offers_read_only_modes
    );
    if offers_read_only_modes {
        assert!(text.contains("hide the local working dot"));
        assert!(text.contains("keeping the task status visible"));
    }
    let short = invoke(&["-h"]);
    assert!(short.status.success());
    assert!(short.stderr.is_empty());
    assert_eq!(short.stdout, text.as_bytes());

    for args in [&[][..], &["--help", "--take-terminal"], &["--unknown"]] {
        let refused = invoke(args);
        assert!(!refused.status.success(), "{args:?}");
        assert!(refused.stdout.is_empty(), "{args:?}");
        let diagnostic = String::from_utf8(refused.stderr).unwrap();
        assert!(diagnostic.contains("rejentt-tui --help"));
        assert!(diagnostic.contains("--take-terminal in a standalone terminal"));
        for platform_option in [
            "--view-events-fd",
            "--follow-events-fd",
            "--inspect-checkpoint",
        ] {
            assert!(!diagnostic.contains(platform_option), "{diagnostic}");
        }
        assert!(!diagnostic.contains('\x1b'));
    }
    assert_eq!(std::fs::read_dir(workspace.path()).unwrap().count(), 0);
}

#[cfg(windows)]
#[test]
fn windows_local_read_rejects_before_takeover_and_names_the_scripted_preview() {
    let workspace = tempfile::tempdir().unwrap();
    let present = workspace.path().join("available");
    let absent = workspace.path().join("not-created");
    std::fs::create_dir(&present).unwrap();
    let sentinel = present.join("sentinel.txt");
    std::fs::write(&sentinel, b"unchanged").unwrap();

    // Neither an existing nor a missing path should reach workspace
    // capture or the interactive terminal check on an unsupported host.
    for root in [&present, &absent] {
        let result = Command::new(env!("CARGO_BIN_EXE_rejentt-opentui-shell"))
            .current_dir(workspace.path())
            .args(["--take-terminal", "--read-local"])
            .arg(root)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        let diagnostic = String::from_utf8(result.stderr).unwrap();
        assert!(diagnostic.contains("local read is available only on Linux and macOS"));
        assert!(diagnostic.contains("rejentt-tui --take-terminal in a standalone terminal"));
        assert!(diagnostic.contains("scripted preview (no model or workspace access)"));
        assert!(!diagnostic.contains('\x1b'));
    }
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"unchanged");
    assert_eq!(std::fs::read_dir(&present).unwrap().count(), 1);
    assert_eq!(std::fs::read_dir(workspace.path()).unwrap().count(), 1);
}

#[cfg(windows)]
#[test]
fn windows_event_views_explain_unsupported_platform_before_terminal_checks() {
    let workspace = tempfile::tempdir().unwrap();
    for (mode, expected) in [
        (
            "--view-events-fd",
            "event capture view is available only on Linux and macOS",
        ),
        (
            "--follow-events-fd",
            "live event view is available only on Linux and macOS",
        ),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_rejentt-opentui-shell"))
            .current_dir(workspace.path())
            .args(["--take-terminal", mode, "3"])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{mode}");
        assert!(result.stdout.is_empty(), "{mode}");
        let diagnostic = String::from_utf8(result.stderr).unwrap();
        assert!(diagnostic.contains(expected), "{mode}: {diagnostic}");
        assert!(
            !diagnostic.contains("requires an interactive terminal"),
            "{mode}"
        );
        assert!(!diagnostic.contains('\x1b'), "{mode}");
    }
    assert_eq!(std::fs::read_dir(workspace.path()).unwrap().count(), 0);
}

#[test]
fn tui_version_reports_the_product_version_without_taking_over_a_terminal() {
    let workspace = tempfile::tempdir().unwrap();
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rejentt-opentui-shell"))
            .current_dir(workspace.path())
            .args(args)
            .output()
            .unwrap()
    };
    let tui = invoke(&["--version"]);
    let package = rejentt::VERSION;
    assert!(tui.status.success(), "{:?}", tui.stderr);
    assert!(tui.stderr.is_empty());
    assert_eq!(tui.stdout, format!("rejentt-tui {package}\n").as_bytes());

    for args in [
        ["--version", "--take-terminal"],
        ["--take-terminal", "--version"],
    ] {
        let rejected = invoke(&args);
        assert!(!rejected.status.success(), "{args:?}");
        assert!(rejected.stdout.is_empty(), "{args:?}");
        assert!(!rejected.stderr.contains(&0x1b), "{args:?}");
    }
    assert_eq!(std::fs::read_dir(workspace.path()).unwrap().count(), 0);
}

fn inspect(workspace: &Path, checkpoint: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rejentt-opentui-shell"))
        .current_dir(workspace)
        .arg("--inspect-checkpoint")
        .arg(checkpoint)
        .output()
        .unwrap()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod supported {
    use super::*;
    use rejentt::task_lifecycle::{TaskSession, TaskState, MAX_TASK_SESSION_CHECKPOINT_BYTES};
    use std::fs;

    #[test]
    fn authorized_file_prints_copyable_saved_identity_without_running_or_writing() {
        let workspace = tempfile::tempdir().unwrap();
        let checkpoint = workspace.path().join("saved task.json");
        let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
        let task = session.create_task("PRIVATE_GOAL");
        task.transition(TaskState::Running).unwrap();
        let task_id = task.id();
        let bytes = session.export_checkpoint().unwrap();
        fs::write(&checkpoint, &bytes).unwrap();

        let result = inspect(workspace.path(), Path::new("saved task.json"));
        assert!(result.status.success(), "{:?}", result.stderr);
        assert!(result.stderr.is_empty());
        assert_eq!(
            String::from_utf8(result.stdout).unwrap(),
            format!(
                "Session ID: {}\nTask ID: {task_id}\nRecorded state: running (saved; not resumed)\n",
                session.id(),
            )
        );
        assert_eq!(fs::read(&checkpoint).unwrap(), bytes);
        assert_eq!(fs::read_dir(workspace.path()).unwrap().count(), 1);

        let other = tempfile::tempdir().unwrap();
        assert_rejected(inspect(other.path(), &checkpoint));
        assert_eq!(fs::read(&checkpoint).unwrap(), bytes);
    }

    #[test]
    fn invalid_or_nonregular_file_has_no_summary_or_private_diagnostic() {
        let workspace = tempfile::tempdir().unwrap();
        let file = workspace.path().join("PRIVATE_FILENAME.json");
        fs::write(&file, b"PRIVATE_CONTENT").unwrap();
        assert_rejected(inspect(workspace.path(), &file));

        let oversized = fs::File::create(&file).unwrap();
        oversized
            .set_len((MAX_TASK_SESSION_CHECKPOINT_BYTES + 1) as u64)
            .unwrap();
        assert_rejected(inspect(workspace.path(), &file));
        assert_rejected(inspect(workspace.path(), workspace.path()));
        assert_rejected(inspect(workspace.path(), Path::new("PRIVATE_MISSING_FILE")));
    }

    #[test]
    #[ignore = "runs after building the paired CLI"]
    fn inspect_preserves_the_checkpoint_for_an_explicit_cli_resume() {
        let workspace = tempfile::tempdir().unwrap();
        let path = workspace.path();
        let saved = task_cli(
            path,
            &[
                "--goal",
                "save then resume",
                "--checkpoint-out",
                "resume.json",
            ],
            b"create first.txt before pause\ncontinue\n",
        );
        let paused = terminal_outcome(&saved, "paused");
        let checkpoint = path.join("resume.json");
        let bytes = fs::read(&checkpoint).unwrap();
        let session = TaskSession::restore_checkpoint_in_workspace(&bytes, path).unwrap();
        let task_id = paused["task_id"].as_str().unwrap();

        // Change the previously written file before inspection. Replaying a
        // prior action would fail or replace this fresh workspace observation.
        fs::write(path.join("first.txt"), "updated after pause").unwrap();
        let inspected = inspect(path, &checkpoint);
        assert!(inspected.status.success(), "{:?}", inspected.stderr);
        assert_eq!(
            String::from_utf8(inspected.stdout).unwrap(),
            format!(
                "Session ID: {}\nTask ID: {task_id}\nRecorded state: running (saved; not resumed)\n",
                session.id(),
            )
        );
        assert_eq!(fs::read(&checkpoint).unwrap(), bytes);
        assert_eq!(
            fs::read_to_string(path.join("first.txt")).unwrap(),
            "updated after pause"
        );
        assert!(!path.join("second.txt").exists());

        let cli = paired_cli();
        let cli = cli.as_path();
        let fallback = renderer_free_cli(cli);
        let resumed = task_cli_with(
            fallback.as_deref().unwrap_or(cli),
            path,
            &["--resume", "resume.json"],
            b"read first.txt\ncreate second.txt after resume\ncomplete done\n",
        );
        let completed = terminal_outcome(&resumed, "succeeded");
        assert_eq!(completed["task_id"], task_id);
        assert_ne!(completed["turn_id"], paused["turn_id"]);
        assert!(String::from_utf8(resumed.stderr)
            .unwrap()
            .contains("updated after pause"));
        assert_eq!(
            fs::read_to_string(path.join("first.txt")).unwrap(),
            "updated after pause"
        );
        assert_eq!(
            fs::read_to_string(path.join("second.txt")).unwrap(),
            "after resume"
        );
        assert_eq!(fs::read(&checkpoint).unwrap(), bytes);
        if fallback.is_some() {
            println!("Renderer-free CLI resumed the inspected checkpoint without replay");
        }
    }

    #[test]
    #[ignore = "runs after building the paired CLI"]
    fn frontend_switch_preserves_a_saved_permission_preference() {
        let workspace = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let config = home.path().join("config");
        fs::create_dir(&config).unwrap();
        let run = |binary: &Path, args: &[&str]| {
            Command::new(binary)
                .env_clear()
                .env("HOME", home.path())
                .env("XDG_CONFIG_HOME", &config)
                .current_dir(workspace.path())
                .args(args)
                .output()
                .unwrap()
        };

        let cli = paired_cli();
        let cli = cli.as_path();
        let fallback = renderer_free_cli(cli);
        let saved = run(cli, &["setup", "--approval-policy", "granular:rules"]);
        assert!(saved.status.success(), "{:?}", saved.stderr);
        let preference = config.join("rejentt/permission-mode");
        let preference_bytes = fs::read(&preference).unwrap();

        let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
        let task_id = session.create_task("Check saved frontend settings").id();
        let checkpoint = session.export_checkpoint().unwrap();
        let checkpoint_path = workspace.path().join("saved.json");
        fs::write(&checkpoint_path, &checkpoint).unwrap();
        let inspected = run(
            Path::new(env!("CARGO_BIN_EXE_rejentt-opentui-shell")),
            &["--inspect-checkpoint", "saved.json"],
        );
        assert!(inspected.status.success(), "{:?}", inspected.stderr);
        assert!(String::from_utf8(inspected.stdout)
            .unwrap()
            .contains(&format!("Task ID: {task_id}\n")));
        assert_eq!(fs::read(&preference).unwrap(), preference_bytes);
        assert_eq!(fs::read(&checkpoint_path).unwrap(), checkpoint);

        let status = run(
            fallback.as_deref().unwrap_or(cli),
            &["setup", "--status", "--json"],
        );
        assert!(status.status.success(), "{:?}", status.stderr);
        let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
        assert_eq!(status["approval_policy"], "granular:rules");
        assert_eq!(fs::read(&preference).unwrap(), preference_bytes);
        if fallback.is_some() {
            println!(
                "Renderer-free CLI read the unchanged approval preference after TUI inspection"
            );
        }
    }

    fn paired_cli() -> std::path::PathBuf {
        let path = std::path::PathBuf::from(
            std::env::var_os("REJENTT_TEST_PAIRED_CLI")
                .expect("point REJENTT_TEST_PAIRED_CLI to the built launcher"),
        );
        assert!(path.is_absolute() && path.is_file(), "missing paired CLI");
        path
    }

    fn renderer_free_cli(cli: &Path) -> Option<std::path::PathBuf> {
        let fallback = std::env::var_os("REJENTT_TEST_HEADLESS_CLI")
            .filter(|path| !path.is_empty())
            .map(std::path::PathBuf::from);
        if let Some(headless) = &fallback {
            assert!(headless.is_absolute(), "test binary path must be absolute");
            assert!(headless.is_file(), "headless test binary is missing");
            assert_ne!(
                headless.canonicalize().unwrap(),
                cli.canonicalize().unwrap()
            );
        }
        fallback
    }

    fn task_cli(workspace: &Path, args: &[&str], input: &[u8]) -> Output {
        task_cli_with(&paired_cli(), workspace, args, input)
    }

    fn task_cli_with(binary: &Path, workspace: &Path, args: &[&str], input: &[u8]) -> Output {
        use std::io::Write;
        use std::process::Stdio;

        let mut child = Command::new(binary)
            .current_dir(workspace)
            .args([
                "task",
                "--no-config",
                "--json",
                "--task-outcome-events",
                "--max-actions",
                "3",
            ])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }

    fn terminal_outcome(output: &Output, expected_outcome: &str) -> serde_json::Value {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let line = std::str::from_utf8(&output.stdout)
            .unwrap()
            .lines()
            .last()
            .unwrap();
        let outcome: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(outcome["type"], "task_outcome");
        assert_eq!(outcome["outcome"], expected_outcome);
        outcome
    }

    fn assert_rejected(result: Output) {
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        let diagnostic = String::from_utf8(result.stderr).unwrap();
        assert!(diagnostic.contains("checkpoint"), "{diagnostic:?}");
        assert!(!diagnostic.contains("PRIVATE_"), "{diagnostic:?}");
        assert!(!diagnostic.contains('\x1b'), "{diagnostic:?}");
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[test]
fn unsupported_host_refuses_before_opening_input() {
    let workspace = tempfile::tempdir().unwrap();
    let result = inspect(workspace.path(), Path::new("no-such-checkpoint"));
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8(result.stderr)
        .unwrap()
        .contains("available only on Linux and macOS"));
}

#[test]
fn inspection_cannot_be_combined_with_terminal_takeover() {
    let result = Command::new(env!("CARGO_BIN_EXE_rejentt-opentui-shell"))
        .args(["--take-terminal", "--inspect-checkpoint", "saved.json"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8(result.stderr)
        .unwrap()
        .contains("standalone terminal"));
}
