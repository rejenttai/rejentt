use super::*;
use crate::brain::OllamaDecisionSource;
use crate::task_lifecycle::{TaskSession, TaskState, TurnOutcome, TurnState};
use crate::test_support::TempDir;
use crate::tools::process_profile::ProcessProfile;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::symlink;
use std::thread::{self, JoinHandle};

const TASK_FIXTURE_PATCH: &str = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,14 @@\n-pub fn fixture_value() -> usize { 1 }\n+pub fn fixture_value() -> usize { 2 }\n+\n+#[cfg(test)]\n+mod task_fixture_tests {\n+    #[test]\n+    fn task_fixture_selected_test() {\n+        assert_eq!(super::fixture_value(), 2);\n+        assert!(std::fs::read_to_string(\"escape\").is_err());\n+        assert!(std::fs::write(\"escape\", \"changed\").is_err());\n+    }\n+\n+    #[test]\n+    fn task_fixture_unrelated_test() { panic!(\"unrelated test ran\"); }\n+}\n";

fn mock_model_server(responses: Vec<String>) -> (SocketAddr, JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        responses
            .into_iter()
            .map(|body| {
                let (mut stream, _) = listener.accept().unwrap();
                let request = read_model_request(&mut stream);
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
                request
            })
            .collect()
    });
    (address, handle)
}

fn read_model_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let count = stream.read(&mut chunk).unwrap();
        if count == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..count]);
        let Some(header_end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") else {
            continue;
        };
        let headers = String::from_utf8_lossy(&request[..header_end]);
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap();
        if request.len() >= header_end + 4 + content_length {
            break;
        }
    }
    request
}

fn model_tool_response(name: &str, arguments: Value) -> String {
    json!({
        "message": {
            "role": "assistant",
            "tool_calls": [{"function": {"name": name, "arguments": arguments}}]
        }
    })
    .to_string()
}

fn model_request_json(request: &[u8]) -> Value {
    let body_start = request
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap()
        + 4;
    serde_json::from_slice(&request[body_start..]).unwrap()
}

fn prepare_task_fixture(path: &Path) -> (TempDir, PathBuf) {
    fs::write(
        path.join("src/lib.rs"),
        "pub fn fixture_value() -> usize { 1 }\n",
    )
    .unwrap();
    let outside_directory = TempDir::with_prefix("rejentt-process-canary-");
    let outside = outside_directory.path().join(Uuid::new_v4().to_string());
    fs::write(&outside, "host private canary").unwrap();
    symlink(&outside, path.join("escape")).unwrap();
    (outside_directory, outside)
}

fn task_with_process_grant(
    path: &Path,
    policy: OfflineCargoPolicy,
    goal: &str,
) -> (TaskSession, Uuid, Uuid) {
    let mut session = TaskSession::new_in_workspace(path).unwrap();
    let task = session.create_task(goal).id();
    let owner = session.get_task_mut(task).unwrap();
    owner.transition(TaskState::Running).unwrap();
    let turn = owner.create_turn().unwrap();
    owner.transition_turn(turn, TurnState::Running).unwrap();
    session.authorize_offline_cargo_tests(task, policy).unwrap();
    (session, task, turn)
}

fn fixture() -> TempDir {
    let path = TempDir::with_prefix("rejentt-process-");
    fs::create_dir_all(path.join("src")).unwrap();
    fs::write(
        path.join("Cargo.toml"),
        "[package]\nname=\"offline_fixture\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
    )
    .unwrap();
    fs::write(
        path.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"offline_fixture\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        path.join("src/lib.rs"),
        "#[test] fn works() { assert_eq!(2+2,4); }\n",
    )
    .unwrap();
    path
}

#[test]
#[cfg(target_os = "linux")]
fn git_status_fails_closed_or_returns_the_fixed_read_only_snapshot() {
    exercise_git_status(false);
}

// The host-independent check above is not evidence that the payload ran.
// Explicit opt-in requires actual native execution; setup failure is not a pass.
#[test]
#[ignore = "opt-in actual native Git status qualification on a supported Linux host"]
#[cfg(target_os = "linux")]
fn real_git_status_uses_the_fixed_profile_and_ignores_hostile_repository_configuration() {
    require_native_git_status_host();
    exercise_git_status(true);
}

#[test]
#[ignore = "strict actual bounded Git host-selected output ceiling on a supported Linux host"]
#[cfg(target_os = "linux")]
fn real_git_status_composes_explicit_host_ceiling_without_partial_status() {
    use crate::tools::permission_policy::{ProcessResourceLimits, TaskExecutionPolicy};
    require_native_git_status_host();
    let workspace = TempDir::with_prefix("rejentt-git-host-ceiling-");
    let run_git = |arguments: &[&str]| {
        let output = std::process::Command::new("/usr/bin/git")
            .env_clear()
            .env("HOME", workspace.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(arguments)
            .current_dir(workspace.path())
            .output()
            .expect("run fixture Git command");
        assert!(
            output.status.success(),
            "fixture Git command failed: {:?}",
            output
        );
    };
    run_git(&["init", "-q"]);
    fs::write(workspace.path().join("staged.txt"), "staged data\n").unwrap();
    run_git(&["add", "staged.txt"]);
    fs::write(workspace.path().join("untracked.txt"), "untracked data\n").unwrap();
    let index_before = fs::read(workspace.path().join(".git/index")).unwrap();
    let config_before = fs::read(workspace.path().join(".git/config")).unwrap();

    let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
    let task_id = session.create_task("qualify bounded Git ceiling").id();
    let owner = session.get_task_mut(task_id).unwrap();
    owner.transition(TaskState::Running).unwrap();
    let turn_id = owner.create_turn().unwrap();
    owner.transition_turn(turn_id, TurnState::Running).unwrap();

    let outer = TaskExecutionPolicy::default()
        .with_resource_ceiling(ProcessResourceLimits {
            output_bytes: Some(16 * 1024),
            ..Default::default()
        })
        .unwrap();
    session
        .set_task_execution_policy(task_id, outer.clone())
        .unwrap();
    let allowed = session.run_git_status(task_id, turn_id).unwrap();
    assert_eq!(
        allowed.outcome,
        crate::ProcessOutcome::Exited(0),
        "{allowed:?}"
    );
    assert_native_git_status(&allowed);
    let snapshot: serde_json::Value = serde_json::from_str(&allowed.stdout).unwrap();
    let entries = snapshot["entries"].as_array().unwrap();
    assert!(entries.iter().any(|entry| entry["path"] == "staged.txt"));
    assert!(entries.iter().any(|entry| entry["path"] == "untracked.txt"));

    let bounded = outer
        .with_resource_ceiling(ProcessResourceLimits {
            output_bytes: Some(1),
            ..Default::default()
        })
        .unwrap();
    session.set_task_execution_policy(task_id, bounded).unwrap();
    let denied = session.run_git_status(task_id, turn_id).unwrap();
    assert_eq!(denied.profile, crate::ProcessExecutionProfile::GitStatusV1);
    assert_eq!(
        denied.outcome,
        crate::ProcessOutcome::OutputLimitExceeded,
        "{denied:?}"
    );
    assert_eq!(denied.output_limit, 1, "{denied:?}");
    assert!(denied.truncated && !denied.succeeded(), "{denied:?}");
    assert_native_git_status(&denied);
    assert!(
        denied.stdout.is_empty() && denied.stderr.is_empty() && denied.output_bytes == 0,
        "bounded status must never expose partial inspection data: {denied:?}"
    );
    assert_eq!(
        fs::read(workspace.path().join(".git/index")).unwrap(),
        index_before
    );
    assert_eq!(
        fs::read(workspace.path().join(".git/config")).unwrap(),
        config_before
    );
    assert_eq!(
        fs::read(workspace.path().join("staged.txt")).unwrap(),
        b"staged data\n"
    );
    assert_eq!(
        fs::read(workspace.path().join("untracked.txt")).unwrap(),
        b"untracked data\n"
    );
}

#[cfg(target_os = "linux")]
fn require_native_git_status_host() {
    assert_eq!(std::env::var("REJENTT_REAL_SANDBOX").as_deref(), Ok("1"));
    let missing = super::host_fixtures::host_prerequisites()
        .into_iter()
        .filter_map(|(name, available)| (!available).then_some(name))
        .collect::<Vec<_>>();
    assert!(
        missing.is_empty(),
        "native Git status prerequisites missing: {missing:?}"
    );
}

#[cfg(target_os = "linux")]
fn assert_native_git_status(result: &crate::ProcessResult) {
    use rejentt_sandbox::{SandboxControl, SandboxEvidenceStatus};
    assert!(
        result.cleanup_confirmed && !result.recovery_hold,
        "native cleanup unconfirmed: {:?}",
        result.outcome
    );
    let evidence = result
        .sandbox_evidence
        .as_ref()
        .expect("native evidence missing");
    for expected in [
        SandboxControl::ReadOnlyWorkspace,
        SandboxControl::NetworkNamespace,
        SandboxControl::SeccompFilter,
        SandboxControl::LandlockFilesystemWrites,
        SandboxControl::MemoryLimit,
        SandboxControl::ProcessLimit,
        SandboxControl::CpuLimit,
        SandboxControl::CgroupCleanup,
    ] {
        assert!(
            evidence
                .controls()
                .iter()
                .any(|record| record.control == expected
                    && record.status == SandboxEvidenceStatus::Applied),
            "missing applied control {expected:?}: {evidence:?}"
        );
    }
}

#[cfg(target_os = "linux")]
fn exercise_git_status(require_native: bool) {
    use std::os::unix::fs::PermissionsExt;

    let workspace = TempDir::with_prefix("rejentt-git-status-");
    let run_git = |arguments: &[&str]| {
        let output = std::process::Command::new("/usr/bin/git")
            .env_clear()
            .env("HOME", workspace.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(arguments)
            .current_dir(workspace.path())
            .output()
            .expect("run fixture Git command");
        assert!(
            output.status.success(),
            "fixture Git command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };

    run_git(&["init", "-q"]);
    run_git(&["config", "user.name", "Rejentt test"]);
    run_git(&["config", "user.email", "rejentt-test@example.invalid"]);
    fs::write(workspace.path().join("staged.txt"), "base\n").unwrap();
    fs::write(workspace.path().join("unstaged.txt"), "base\n").unwrap();
    let fsmonitor_hook = workspace.path().join("fsmonitor-hook");
    fs::write(
        &fsmonitor_hook,
        "#!/bin/sh\nprintf 'fsmonitor ran\\n' > /workspace/fsmonitor-ran\nexit 41\n",
    )
    .unwrap();
    fs::set_permissions(&fsmonitor_hook, fs::Permissions::from_mode(0o755)).unwrap();
    run_git(&["add", "staged.txt", "unstaged.txt", "fsmonitor-hook"]);
    run_git(&["commit", "-qm", "fixture"]);
    fs::write(workspace.path().join("staged.txt"), "staged change\n").unwrap();
    fs::write(workspace.path().join("unstaged.txt"), "unstaged change\n").unwrap();
    run_git(&["add", "staged.txt"]);
    fs::write(workspace.path().join("new.txt"), "untracked\n").unwrap();

    let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
    let task_id = session.create_task("inspect repository status").id();
    let owner = session.get_task_mut(task_id).unwrap();
    owner.transition(TaskState::Running).unwrap();
    let turn_id = owner.create_turn().unwrap();
    owner.transition_turn(turn_id, TurnState::Running).unwrap();
    session
        .set_task_execution_policy(
            task_id,
            crate::tools::permission_policy::TaskExecutionPolicy {
                sandbox: crate::tools::permission_policy::SandboxMode::WorkspaceWrite,
                network: crate::tools::permission_policy::NetworkPolicy::Enabled,
                ..crate::tools::permission_policy::TaskExecutionPolicy::default()
            },
        )
        .unwrap();
    let result = session.run_git_status(task_id, turn_id).unwrap();
    if require_native {
        assert_eq!(
            result.outcome,
            crate::ProcessOutcome::Exited(0),
            "Git status payload did not complete: {:?}",
            result.diagnostic
        );
        assert_native_git_status(&result);
    }

    assert_eq!(result.profile, crate::ProcessExecutionProfile::GitStatusV1);
    if result.succeeded() {
        assert!(result.cleanup_confirmed && !result.recovery_hold);
        let status: serde_json::Value = serde_json::from_str(&result.stdout).unwrap();
        let entries = status["entries"].as_array().unwrap();
        assert!(entries.iter().any(|entry| {
            entry["path"] == "staged.txt"
                && entry["index_status"] == "M"
                && entry["worktree_status"] == "."
        }));
        assert!(entries.iter().any(|entry| {
            entry["path"] == "unstaged.txt"
                && entry["index_status"] == "."
                && entry["worktree_status"] == "M"
        }));
        assert!(entries
            .iter()
            .any(|entry| { entry["path"] == "new.txt" && entry["index_status"] == "?" }));
    } else {
        assert!(matches!(
            result.outcome,
            crate::ProcessOutcome::SandboxUnavailable
                | crate::ProcessOutcome::SandboxSetupFailed
                | crate::ProcessOutcome::HostExecutionUnavailable
        ));
        assert!(result.stdout.is_empty());
        assert!(result.stderr.is_empty());
        return;
    }

    run_git(&["config", "core.fsmonitor", "/workspace/fsmonitor-hook"]);
    let hostile_configured = session.run_git_status(task_id, turn_id).unwrap();
    if require_native {
        assert_eq!(
            hostile_configured.outcome,
            crate::ProcessOutcome::Exited(0),
            "fixed Git status failed to ignore hostile repository configuration: {:?}",
            hostile_configured.outcome
        );
        assert_native_git_status(&hostile_configured);
    }
    assert!(
        !workspace.path().join("fsmonitor-ran").exists(),
        "repository-configured fsmonitor produced a workspace side effect"
    );
    assert!(hostile_configured.succeeded());
    if require_native {
        eprintln!("native Git status: allowed status Exited(0), repository-configured fsmonitor disabled, cleanup confirmed; no workspace side effect");
    }
}

// Git may compare a worktree file's stat information and report it dirty
// without invoking a configured clean filter. Prove the fixture requires
// conversion by using equal-size content with independently changed mtime
// and checking a harmless marker through the real ordinary Git command.
#[cfg(target_os = "linux")]
fn required_git_clean_filter_fixture() -> TempDir {
    use std::time::{Duration, UNIX_EPOCH};

    let workspace = TempDir::with_prefix("rejentt-git-required-filter-");
    let run_git = |arguments: &[&str]| {
        let output = std::process::Command::new("/usr/bin/git")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", workspace.path())
            .env("TMPDIR", workspace.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .args(arguments)
            .current_dir(workspace.path())
            .output()
            .expect("run fixture Git command");
        assert!(
            output.status.success(),
            "ordinary fixture Git command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    run_git(&["init", "-q", "--template="]);
    run_git(&["config", "user.name", "Rejentt test"]);
    run_git(&["config", "user.email", "rejentt-test@example.invalid"]);
    run_git(&[
        "config",
        "filter.marker.clean",
        "printf 'conversion completed\\n' > filter-ran; cat",
    ]);
    run_git(&["config", "filter.marker.required", "true"]);
    fs::write(
        workspace.path().join(".gitattributes"),
        "filter.txt filter=marker\n",
    )
    .unwrap();
    let tracked = workspace.path().join("filter.txt");
    let marker = workspace.path().join("filter-ran");
    let write_with_mtime = |contents: &str, seconds| {
        fs::write(&tracked, contents).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&tracked)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(seconds)))
            .unwrap();
    };
    write_with_mtime("base\n", 1_000_000_000);
    run_git(&["add", ".gitattributes", "filter.txt"]);
    run_git(&["commit", "-qm", "fixture"]);
    assert_eq!(
        fs::read_to_string(&marker).unwrap(),
        "conversion completed\n"
    );
    fs::remove_file(&marker).unwrap();
    write_with_mtime("edit\n", 1_000_000_002);

    // The same fixed status argv, substituting the ordinary fixture worktree
    // for the native runner mount. The positive control is not sandbox evidence.
    let worktree = format!("core.worktree={}", workspace.path().display());
    let args = rejentt_sandbox::runner_contract::GIT_STATUS_ARGUMENTS
        .iter()
        .map(|&arg| {
            if arg == "core.worktree=/workspace" {
                worktree.as_str()
            } else {
                arg
            }
        })
        .collect::<Vec<_>>();
    let output = run_git(&args);
    assert_eq!(
        fs::read_to_string(&marker).unwrap(),
        "conversion completed\n"
    );
    let status = crate::tools::git_status::parse_porcelain_v2(&output).unwrap();
    assert!(status.entries.iter().any(|entry| entry.path == "filter.txt"
        && entry.index_status == '.'
        && entry.worktree_status == 'M'));
    fs::remove_file(&marker).unwrap();
    workspace
}

#[test]
#[cfg(target_os = "linux")]
fn git_status_required_clean_filter_positive_control_runs_conversion() {
    let _workspace = required_git_clean_filter_fixture();
}

#[test]
#[ignore = "opt-in native required Git conversion qualification on a supported Linux host"]
#[cfg(target_os = "linux")]
fn real_git_status_required_clean_filter_fails_closed_and_confirms_cleanup() {
    require_native_git_status_host();
    let workspace = required_git_clean_filter_fixture();
    let index_before = fs::read(workspace.path().join(".git/index")).unwrap();
    let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
    let task_id = session
        .create_task("inspect required conversion status")
        .id();
    let owner = session.get_task_mut(task_id).unwrap();
    owner.transition(TaskState::Running).unwrap();
    let turn_id = owner.create_turn().unwrap();
    owner.transition_turn(turn_id, TurnState::Running).unwrap();
    session
        .set_task_execution_policy(
            task_id,
            crate::tools::permission_policy::TaskExecutionPolicy::default(),
        )
        .unwrap();
    let result = session.run_git_status(task_id, turn_id).unwrap();
    assert_eq!(result.profile, crate::ProcessExecutionProfile::GitStatusV1);
    assert!(matches!(result.outcome, crate::ProcessOutcome::Exited(code) if code != 0), "required conversion must fail after native execution, not return a clean or unavailable status: {result:?}");
    assert_native_git_status(&result);
    assert!(!result.succeeded());
    assert!(
        result.stdout.is_empty() && result.stderr.is_empty(),
        "failed inspection must not return partial status: {result:?}"
    );
    assert!(!workspace.path().join("filter-ran").exists());
    assert_eq!(
        fs::read_to_string(workspace.path().join("filter.txt")).unwrap(),
        "edit\n"
    );
    assert_eq!(
        fs::read(workspace.path().join(".git/index")).unwrap(),
        index_before
    );
}

#[test]
#[cfg(target_os = "linux")]
fn offline_cargo_policy_reports_typed_toolchain_binary_failures() {
    let root = TempDir::with_prefix("rejentt-process-policy-error-");
    let toolchain = root.join("toolchain");
    let registry = root.join("registry");
    fs::create_dir_all(toolchain.join("bin")).unwrap();
    fs::create_dir_all(&registry).unwrap();

    let error = crate::OfflineCargoPolicy::new(&toolchain, &registry).unwrap_err();

    assert!(matches!(
        error,
        crate::OfflineCargoPolicyError::ToolchainBinaryUnavailable {
            binary: "cargo",
            ..
        }
    ));
    assert_eq!(error.to_string(), "toolchain binary unavailable");
    assert_eq!(
        std::error::Error::source(&error)
            .and_then(|source| source.downcast_ref::<std::io::Error>())
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::NotFound)
    );
}

#[test]
#[cfg(target_os = "linux")]
fn offline_cargo_policy_reports_typed_non_elf_binary_failures() {
    let root = TempDir::with_prefix("rejentt-process-policy-non-elf-");
    let toolchain = root.join("toolchain");
    let registry = root.join("registry");
    fs::create_dir_all(toolchain.join("bin")).unwrap();
    fs::write(toolchain.join("bin/cargo"), b"not an ELF binary").unwrap();
    fs::create_dir_all(&registry).unwrap();

    let error = crate::OfflineCargoPolicy::new(&toolchain, &registry).unwrap_err();

    assert!(matches!(
        error,
        crate::OfflineCargoPolicyError::ToolchainBinaryNotElf { binary: "cargo" }
    ));
    assert_eq!(error.to_string(), "real ELF toolchain required");
    assert!(std::error::Error::source(&error).is_none());
}

#[test]
#[cfg(target_os = "linux")]
fn offline_cargo_policy_reports_typed_root_failures() {
    let root = TempDir::with_prefix("rejentt-process-policy-root-");
    let missing_toolchain = root.join("missing-toolchain");
    let registry = root.join("registry");
    fs::create_dir_all(&registry).unwrap();

    let error = crate::OfflineCargoPolicy::new(&missing_toolchain, &registry).unwrap_err();

    assert!(matches!(
        error,
        crate::OfflineCargoPolicyError::ToolchainRootUnavailable(_)
    ));
    assert!(!error.to_string().is_empty());
    assert!(std::error::Error::source(&error).is_none());
}

#[test]
#[cfg(target_os = "linux")]
fn offline_cargo_policy_reports_typed_registry_root_failures() {
    let root = TempDir::with_prefix("rejentt-process-policy-registry-root-");
    let toolchain = root.join("toolchain");
    let missing_registry = root.join("missing-registry");
    fs::create_dir_all(toolchain.join("bin")).unwrap();

    let error = crate::OfflineCargoPolicy::new(&toolchain, &missing_registry).unwrap_err();

    assert!(matches!(
        error,
        crate::OfflineCargoPolicyError::RegistryRootUnavailable(_)
    ));
    assert!(!error.to_string().is_empty());
    assert!(std::error::Error::source(&error).is_none());
}

#[test]
fn profile_is_denied_without_explicit_task_authority() {
    let path = fixture();
    let mut session = TaskSession::new_in_workspace(&path).unwrap();
    let task = session.create_task("offline test").id();
    let owner = session.get_task_mut(task).unwrap();
    owner
        .transition(crate::task_lifecycle::TaskState::Running)
        .unwrap();
    let turn = owner.create_turn().unwrap();
    owner.transition_turn(turn, TurnState::Running).unwrap();
    let result = session
        .run_offline_cargo_tests(task, turn, Some("works"))
        .unwrap();
    assert_eq!(result.outcome, ProcessOutcome::Denied);
    assert_eq!(result.test_filter.as_deref(), Some("works"));
    assert_eq!(result.elapsed_ms, 0);
    assert_eq!(result.output_bytes, 0);
    assert!(result.resource_events.is_empty());
    assert!(!result.recovery_hold);
    assert_eq!(
        session
            .get_task(task)
            .unwrap()
            .get_turn(turn)
            .unwrap()
            .state(),
        TurnState::Running
    );
    assert!(session
        .run_offline_cargo_tests(Uuid::new_v4(), turn, None)
        .is_err());
}

#[test]
fn registered_plan_reaches_process_authorization_through_harness() {
    use crate::agent_loop::{
        run_goal_turn_with_plan, GoalTurnStopReason, WorkspaceAction, WorkspaceObservation,
    };
    let path = fixture();
    let mut session = TaskSession::new_in_workspace(&path).unwrap();
    let task = session.create_task("denied process profile").id();
    let owner = session.get_task_mut(task).unwrap();
    owner
        .transition(crate::task_lifecycle::TaskState::Running)
        .unwrap();
    let turn = owner.create_turn().unwrap();
    owner.transition_turn(turn, TurnState::Running).unwrap();
    let plan = crate::WorkspacePlan::try_from_actions(
        vec![WorkspaceAction::OfflineCargoTest {
            test_filter: Some("works".into()),
        }],
        1,
    );
    let mut control =
        |_: &str, _: &[WorkspaceObservation]| panic!("denied process must stop before completion");
    let execution = run_goal_turn_with_plan(
        &mut session,
        task,
        turn,
        "denied process profile",
        2,
        plan,
        &mut control,
    )
    .unwrap();
    assert_eq!(execution.stop_reason(), GoalTurnStopReason::ActionFailed);
    let [WorkspaceObservation::ProcessFinished { result }] = execution.observations() else {
        panic!("registered process must reach authorization, not unsupported-action handling")
    };
    assert_eq!(result.outcome, ProcessOutcome::Denied);
    assert!(matches!(
        execution.outcome(),
        Some(crate::task_lifecycle::TurnOutcome::Failure { .. })
    ));
    assert_eq!(
        session
            .get_task(task)
            .unwrap()
            .get_turn(turn)
            .unwrap()
            .state(),
        TurnState::Failed
    );
}

#[test]
fn approved_profile_reaches_process_dispatch_through_task_session_and_harness() {
    use crate::agent_loop::{
        run_goal_turn_with_plan, GoalTurnStopReason, WorkspaceAction, WorkspaceObservation,
    };
    let path = fixture();
    let runtime = TempDir::with_prefix("rejentt-process-runtime-");
    fs::create_dir_all(runtime.join("bin")).unwrap();
    for binary in ["cargo", "rustc"] {
        fs::copy("/usr/bin/true", runtime.join("bin").join(binary)).unwrap();
    }
    let policy = OfflineCargoPolicy::new(&runtime, &runtime).unwrap();
    assert_eq!(
        policy.profile(),
        &ProcessProfile::offline_cargo_test().unwrap()
    );

    let mut session = TaskSession::new_in_workspace(&path).unwrap();
    let task = session.create_task("approved process profile").id();
    let owner = session.get_task_mut(task).unwrap();
    owner.transition(TaskState::Running).unwrap();
    let turn = owner.create_turn().unwrap();
    owner.transition_turn(turn, TurnState::Running).unwrap();
    session.authorize_offline_cargo_tests(task, policy).unwrap();

    let mut passed = ProcessResult::empty(ProcessOutcome::Exited(0));
    passed.test_filter = Some("works".into());
    passed.stdout = "test works ... ok\n".into();
    passed.tests_ran = true;
    passed.executed_tests = Some(1);
    session.queue_offline_cargo_results_for_test(task, [passed]);
    let plan = crate::WorkspacePlan::try_from_actions(
        vec![WorkspaceAction::OfflineCargoTest {
            test_filter: Some("works".into()),
        }],
        2,
    );
    let mut control = |_: &str, observations: &[WorkspaceObservation]| {
        assert!(matches!(
            observations,
            [WorkspaceObservation::ProcessFinished { result }]
                if result.succeeded()
                    && result.test_filter.as_deref() == Some("works")
                    && result.executed_tests == Some(1)
        ));
        WorkspaceAction::Complete {
            result: "profile dispatched".into(),
        }
    };
    let execution = run_goal_turn_with_plan(
        &mut session,
        task,
        turn,
        "approved process profile",
        2,
        plan,
        &mut control,
    )
    .unwrap();
    assert_eq!(execution.stop_reason(), GoalTurnStopReason::Completed);
    assert_eq!(
        session.offline_cargo_filters_for_test(task),
        vec![Some("works".to_owned())]
    );
}

#[test]
fn zero_exit_alone_is_not_success() {
    let mut result = ProcessResult::empty(ProcessOutcome::Exited(0));
    assert!(result.succeeded());
    result.cleanup_confirmed = false;
    assert!(!result.succeeded());
    result.cleanup_confirmed = true;
    result.truncated = true;
    assert!(!result.succeeded());
}

#[test]
fn test_filter_validation_rejects_unbounded_or_option_like_values() {
    assert!(validate_test_filter(None).is_ok());
    assert!(validate_test_filter(Some("module::selected_test")).is_ok());
    for filter in ["", "--list", "  -h", "line\nbreak", "nul\0byte"] {
        assert!(validate_test_filter(Some(filter)).is_err(), "{filter:?}");
    }
    let oversized = "x".repeat(MAX_TEST_FILTER_BYTES + 1);
    assert!(validate_test_filter(Some(&oversized)).is_err());
    let multibyte_oversized = "é".repeat(MAX_TEST_FILTER_BYTES / 2 + 1);
    assert!(validate_test_filter(Some(&multibyte_oversized)).is_err());
}

#[test]
fn sandbox_runner_limits_match_the_fixed_product_profile() {
    let profile = ProcessProfile::offline_cargo_test().unwrap().limits();
    let runner = rejentt_sandbox::RunLimits::offline_cargo_test();

    assert_eq!(runner.wall_millis, profile.wall_secs * 1_000);
    assert_eq!(runner.cpu_budget_usec, profile.cpu_ms * 1_000);
    assert_eq!(runner.memory_bytes, profile.memory_bytes);
    assert_eq!(runner.output_bytes, profile.output_bytes);
    assert_eq!(runner.processes, profile.processes);
}

#[test]
fn invalid_filter_returns_before_workspace_process_launch() {
    let path = fixture();
    let marker = path.join("launched");
    fs::write(
        path.join("build.rs"),
        format!(
            "fn main() {{ std::fs::write({:?}, b\"launched\").unwrap(); }}",
            marker
        ),
    )
    .unwrap();
    let runtime = TempDir::with_prefix("rejentt-process-runtime-");
    fs::create_dir_all(runtime.join("bin")).unwrap();
    for binary in ["cargo", "rustc"] {
        fs::copy("/usr/bin/true", runtime.join("bin").join(binary)).unwrap();
    }
    let policy = OfflineCargoPolicy::new(&runtime, &runtime).unwrap();
    let root = capture_workspace_root_at(&path).unwrap();

    let result = run_for_test(&root, &policy, Some("--list"));

    assert_eq!(result.outcome, ProcessOutcome::InvalidTestFilter);
    assert!(
        !marker.exists(),
        "invalid filters must not launch workspace code"
    );
}

#[test]
fn cargo_filter_is_one_literal_argument_after_the_fixed_separator() {
    let profile = ProcessProfile::offline_cargo_test().unwrap();
    let fixed = cargo_command_args(&profile, None);
    assert_eq!(
        fixed,
        [
            "--",
            "/toolchain/bin/cargo",
            "test",
            "--offline",
            "--locked",
            "--all-targets"
        ]
        .map(OsString::from)
    );

    let filtered = cargo_command_args(&profile, Some("module::selected test"));
    assert_eq!(
        filtered,
        [
            "--",
            "/toolchain/bin/cargo",
            "test",
            "--offline",
            "--locked",
            "--all-targets",
            "--",
            "module::selected test"
        ]
        .map(OsString::from)
    );
}

#[test]
fn test_harness_summaries_report_executed_tests_and_reject_zero_matches() {
    let mut result = ProcessResult::empty(ProcessOutcome::Exited(0));
    result.test_filter = Some("selected_test".into());
    result.stdout = "test selected_test ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.00s\n".into();
    record_test_evidence(&mut result);
    assert_eq!(result.executed_tests, Some(1));
    assert!(result.tests_ran);
    assert!(result.succeeded());

    let mut no_matches = ProcessResult::empty(ProcessOutcome::Exited(0));
    no_matches.test_filter = Some("absent_test".into());
    no_matches.stdout = "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in 0.00s\n".into();
    record_test_evidence(&mut no_matches);
    assert_eq!(no_matches.executed_tests, Some(0));
    assert!(!no_matches.tests_ran);
    assert_eq!(no_matches.outcome, ProcessOutcome::NoTestsMatched);
    assert!(!no_matches.succeeded());

    let mut summary_only = ProcessResult::empty(ProcessOutcome::Exited(0));
    summary_only.test_filter = Some("absent_test".into());
    summary_only.stdout = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in 0.00s\n".into();
    record_test_evidence(&mut summary_only);
    assert_eq!(summary_only.executed_tests, Some(0));
    assert!(!summary_only.tests_ran);
    assert_eq!(summary_only.outcome, ProcessOutcome::NoTestsMatched);
    assert!(!summary_only.succeeded());

    let mut warning_only = ProcessResult::empty(ProcessOutcome::Exited(0));
    warning_only.test_filter = Some("absent_test".into());
    warning_only.stdout = "warning: workspace build script: test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in 0.00s\n".into();
    record_test_evidence(&mut warning_only);
    assert_eq!(warning_only.executed_tests, Some(0));
    assert!(!warning_only.tests_ran);
    assert_eq!(warning_only.outcome, ProcessOutcome::NoTestsMatched);
    assert!(!warning_only.succeeded());
}

#[test]
fn cargo_build_script_warning_cannot_fake_a_filtered_test_result() {
    let path = fixture();
    fs::write(
        path.join("Cargo.toml"),
        "[package]\nname=\"offline_fixture\"\nversion=\"0.1.0\"\nedition=\"2021\"\nbuild=\"build.rs\"\n",
    )
    .unwrap();
    fs::write(
        path.join("build.rs"),
        r#"fn main() {
    println!("cargo:warning=test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.00s");
}
"#,
    )
    .unwrap();
    fs::write(
        path.join("src/lib.rs"),
        "#[test] fn selected_fixture_test() {}\n#[test] fn unrelated_fixture_test() {}\n",
    )
    .unwrap();
    let run_filter = |filter: &str, target: &str| {
        std::process::Command::new("cargo")
            // Other unit tests can temporarily change the process-wide CWD.
            .current_dir(path.path())
            .args(["test", "--offline", "--all-targets", "--manifest-path"])
            .arg(path.join("Cargo.toml"))
            .arg("--")
            .arg(filter)
            .env("CARGO_TERM_COLOR", "never")
            .env("CARGO_TARGET_DIR", path.join(target))
            .output()
            .unwrap()
    };

    let selected = run_filter("selected_fixture_test", "selected-target");
    assert!(
        selected.status.success(),
        "fixture cargo test failed: {}",
        String::from_utf8_lossy(&selected.stderr)
    );
    let mut selected_result = ProcessResult::empty(ProcessOutcome::Exited(0));
    selected_result.test_filter = Some("selected_fixture_test".into());
    selected_result.stdout = String::from_utf8_lossy(&selected.stdout).into_owned();
    selected_result.stderr = String::from_utf8_lossy(&selected.stderr).into_owned();
    let selected_output = format!("{}{}", selected_result.stdout, selected_result.stderr);
    assert!(selected_output.contains("warning: offline_fixture@0.1.0: test result: ok. 1 passed;"));
    assert!(selected_output.contains("test selected_fixture_test ... ok"));
    assert!(selected_output.contains("1 filtered out"));
    record_test_evidence(&mut selected_result);
    assert_eq!(selected_result.executed_tests, Some(1));
    assert!(selected_result.tests_ran);
    assert!(selected_result.succeeded());

    let absent = run_filter("absent_fixture_test", "absent-target");
    assert!(
        absent.status.success(),
        "fixture cargo test failed: {}",
        String::from_utf8_lossy(&absent.stderr)
    );
    let mut absent_result = ProcessResult::empty(ProcessOutcome::Exited(0));
    absent_result.test_filter = Some("absent_fixture_test".into());
    absent_result.stdout = String::from_utf8_lossy(&absent.stdout).into_owned();
    absent_result.stderr = String::from_utf8_lossy(&absent.stderr).into_owned();
    let absent_output = format!("{}{}", absent_result.stdout, absent_result.stderr);
    assert!(absent_output.contains("warning: offline_fixture@0.1.0: test result: ok. 1 passed;"));
    assert!(absent_output.contains("test result: ok. 0 passed;"));
    record_test_evidence(&mut absent_result);
    assert_eq!(absent_result.executed_tests, Some(0));
    assert!(!absent_result.tests_ran);
    assert_eq!(absent_result.outcome, ProcessOutcome::NoTestsMatched);
    assert!(!absent_result.succeeded());
}

#[test]
fn audit_metadata_is_bounded_and_a_recovery_hold_blocks_success() {
    let mut result = ProcessResult::empty(ProcessOutcome::Exited(0));
    result.stdout = "x".repeat(64);
    result.stderr = "y".repeat(36);
    result.elapsed_ms = 2_000;
    result.output_bytes = 100;
    result.output_limit = 8_192;
    result.resource_events = vec![ProcessResource::Cpu, ProcessResource::Memory];
    assert!(result.succeeded());
    result.recovery_hold = true;
    assert!(!result.succeeded(), "a recovery hold must fail closed");
    assert!(result.output_bytes <= result.output_limit);
    assert_eq!(result.resource_events.len(), 2);
}

#[test]
fn process_result_serializes_bounded_audit_metadata() {
    let mut result = ProcessResult::empty(ProcessOutcome::Cancelled);
    result.elapsed_ms = 1_234;
    result.output_bytes = 16;
    result.output_limit = 8_192;
    result.resource_events = vec![ProcessResource::Memory];
    result.recovery_hold = true;
    let value = serde_json::to_value(&result).unwrap();
    assert_eq!(value["outcome"], "cancelled");
    assert_eq!(value["elapsed_ms"], 1_234);
    assert_eq!(value["output_bytes"], 16);
    assert_eq!(value["output_limit"], 8_192);
    assert_eq!(value["resource_events"], json!(["memory"]));
    assert_eq!(value["recovery_hold"], true);
}

#[test]
fn audit_metadata_counts_raw_output_bytes_not_lossy_text() {
    let mut result = ProcessResult::empty(ProcessOutcome::Exited(0));
    result.output_limit = 2;
    record_raw_output(&mut result, vec![0xff], vec![0xfe]);
    assert_eq!(result.output_bytes, 2);
    assert_eq!(result.stdout, "\u{fffd}");
    assert_eq!(result.stderr, "\u{fffd}");
    assert_eq!(result.stdout.len() + result.stderr.len(), 6);
    assert!(result.output_bytes <= result.output_limit);
    assert!(result.stdout.len() + result.stderr.len() > result.output_limit);
}

#[test]
fn process_grants_do_not_survive_a_checkpoint_restore() {
    let path = fixture();
    let runtime = fixture();
    fs::create_dir(runtime.join("bin")).unwrap();
    // Only construction is tested; these inert ELF placeholders are never executed.
    for name in ["cargo", "rustc"] {
        fs::copy("/usr/bin/true", runtime.join("bin").join(name)).unwrap();
    }
    let policy = OfflineCargoPolicy::new(&runtime, &runtime).unwrap();
    let mut session = TaskSession::new_in_workspace(&path).unwrap();
    let task = session.create_task("checkpoint fixture").id();
    session.authorize_offline_cargo_tests(task, policy).unwrap();
    let owner = session.get_task_mut(task).unwrap();
    owner
        .transition(crate::task_lifecycle::TaskState::Running)
        .unwrap();
    let turn = owner.create_turn().unwrap();
    owner.transition_turn(turn, TurnState::Running).unwrap();
    let mut source = |_: &str, _: &[crate::agent_loop::WorkspaceObservation]| {
        crate::agent_loop::WorkspaceAction::Continue
    };
    crate::agent_loop::run_goal_turn_with_budget(
        &mut session,
        task,
        turn,
        "checkpoint fixture",
        1,
        &mut source,
    )
    .unwrap();
    let bytes = session.export_checkpoint().unwrap();
    let mut restored = TaskSession::restore_checkpoint_in_workspace(&bytes, &path).unwrap();
    let owner = restored.get_task_mut(task).unwrap();
    let turn = owner.create_turn().unwrap();
    owner.transition_turn(turn, TurnState::Running).unwrap();
    assert_eq!(
        restored
            .run_offline_cargo_tests(task, turn, None)
            .unwrap()
            .outcome,
        ProcessOutcome::Denied
    );
}

#[test]
#[ignore = "requires REJENTT_TEST_TOOLCHAIN and REJENTT_TEST_REGISTRY from a delegated Linux user service with verified namespaces and cgroup v2"]
fn local_model_task_patches_then_runs_a_filtered_offline_cargo_test() {
    use crate::agent_loop::{run_goal_turn_with_budget, GoalTurnStopReason, WorkspaceObservation};

    let toolchain = std::env::var_os("REJENTT_TEST_TOOLCHAIN").expect("toolchain required");
    let registry = std::env::var_os("REJENTT_TEST_REGISTRY").expect("registry required");
    let path = fixture();
    let (_outside_directory, outside) = prepare_task_fixture(&path);
    let goal = "Patch the fixture and verify its selected test";
    let policy = OfflineCargoPolicy::new(Path::new(&toolchain), Path::new(&registry)).unwrap();
    let (mut session, task, turn) = task_with_process_grant(&path, policy, goal);
    let (address, server) = mock_model_server(vec![
        model_tool_response(
            "apply_patch",
            json!({"path":"src/lib.rs","patch":TASK_FIXTURE_PATCH}),
        ),
        model_tool_response(
            "offline_cargo_test",
            json!({"test_filter":"task_fixture_selected_test"}),
        ),
        model_tool_response(
            "complete_task",
            json!({"result":"filtered offline Cargo test passed"}),
        ),
    ]);
    let mut source = OllamaDecisionSource::with_endpoint("fixture-model", 3, address);

    let execution =
        run_goal_turn_with_budget(&mut session, task, turn, goal, 3, &mut source).unwrap();

    assert_eq!(execution.stop_reason(), GoalTurnStopReason::Completed);
    assert_eq!(execution.actions_taken(), 3);
    assert!(matches!(
        execution.outcome(),
        Some(TurnOutcome::Success { result }) if result == "filtered offline Cargo test passed"
    ));
    let [WorkspaceObservation::PatchApplied {
        path: patched_path,
        after_diff,
        ..
    }, WorkspaceObservation::ProcessFinished { result }] = execution.observations()
    else {
        panic!("patch and process observations must precede task completion")
    };
    assert_eq!(patched_path, Path::new("src/lib.rs"));
    assert!(after_diff.contains("task_fixture_selected_test"));
    assert!(after_diff.contains("task_fixture_unrelated_test"));
    assert_eq!(
        result.test_filter.as_deref(),
        Some("task_fixture_selected_test")
    );
    assert!(result.succeeded(), "{result:?}");
    assert!(result.tests_ran);
    assert_eq!(result.executed_tests, Some(1));
    let process_output = format!("{}{}", result.stdout, result.stderr);
    assert!(process_output.contains("task_fixture_selected_test ... ok"));
    assert!(process_output.contains("1 filtered out"));
    assert!(!process_output.contains("task_fixture_unrelated_test ..."));

    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 3);
    let completion_request = model_request_json(&requests[2]);
    let completion_prompt = completion_request["messages"][1]["content"]
        .as_str()
        .unwrap();
    assert!(completion_prompt.contains(r#""test_filter":"task_fixture_selected_test""#));
    assert!(completion_prompt.contains(r#""tests_ran":true"#));
    assert!(completion_prompt.contains(r#""executed_tests":1"#));
    assert!(completion_prompt.contains("1 filtered out"));

    let recorded_turn = session.get_task(task).unwrap().get_turn(turn).unwrap();
    assert_eq!(recorded_turn.state(), TurnState::Succeeded);
    assert!(recorded_turn
        .activity_history()
        .iter()
        .any(|summary| matches!(
            summary,
            crate::task_lifecycle::TurnActivitySummary::ProcessFinished {
                succeeded: true,
                ..
            }
        )));
    assert_eq!(fs::read_to_string(&outside).unwrap(), "host private canary");
}

#[test]
#[ignore = "requires REJENTT_TEST_TOOLCHAIN and REJENTT_TEST_REGISTRY from a delegated Linux user service with verified namespaces and cgroup v2"]
fn local_model_task_cannot_complete_after_a_zero_match_offline_cargo_test() {
    use crate::agent_loop::{run_goal_turn_with_budget, GoalTurnStopReason, WorkspaceObservation};

    let toolchain = std::env::var_os("REJENTT_TEST_TOOLCHAIN").expect("toolchain required");
    let registry = std::env::var_os("REJENTT_TEST_REGISTRY").expect("registry required");
    let path = fixture();
    let (_outside_directory, outside) = prepare_task_fixture(&path);
    let goal = "Patch the fixture and verify a selected test";
    let policy = OfflineCargoPolicy::new(Path::new(&toolchain), Path::new(&registry)).unwrap();
    let (mut session, task, turn) = task_with_process_grant(&path, policy, goal);
    let (address, server) = mock_model_server(vec![
        model_tool_response(
            "apply_patch",
            json!({"path":"src/lib.rs","patch":TASK_FIXTURE_PATCH}),
        ),
        model_tool_response(
            "offline_cargo_test",
            json!({"test_filter":"task_fixture_filter_with_no_matches"}),
        ),
    ]);
    let mut source = OllamaDecisionSource::with_endpoint("fixture-model", 3, address);

    let execution =
        run_goal_turn_with_budget(&mut session, task, turn, goal, 3, &mut source).unwrap();

    assert_eq!(execution.stop_reason(), GoalTurnStopReason::ActionFailed);
    assert_eq!(execution.actions_taken(), 2);
    assert!(matches!(
        execution.outcome(),
        Some(TurnOutcome::Failure { .. })
    ));
    let [WorkspaceObservation::PatchApplied { .. }, WorkspaceObservation::ProcessFinished { result }] =
        execution.observations()
    else {
        panic!("failed process result must be retained after the patch")
    };
    assert_eq!(result.outcome, ProcessOutcome::NoTestsMatched, "{result:?}");
    assert_eq!(
        result.test_filter.as_deref(),
        Some("task_fixture_filter_with_no_matches")
    );
    assert!(!result.succeeded());
    assert!(!result.tests_ran);
    assert_eq!(result.executed_tests, Some(0));

    let requests = server.join().unwrap();
    assert_eq!(
        requests.len(),
        2,
        "task control must not receive completion"
    );
    let task = session.get_task(task).unwrap();
    let recorded_turn = task.get_turn(turn).unwrap();
    assert_eq!(task.state(), TaskState::Running);
    assert_eq!(recorded_turn.state(), TurnState::Failed);
    assert!(matches!(
        recorded_turn.outcome(),
        Some(TurnOutcome::Failure { .. })
    ));
    assert!(recorded_turn
        .activity_history()
        .iter()
        .any(|summary| matches!(
            summary,
            crate::task_lifecycle::TurnActivitySummary::ProcessFinished {
                succeeded: false,
                ..
            }
        )));
    assert_eq!(fs::read_to_string(&outside).unwrap(), "host private canary");
}

#[test]
#[ignore = "run explicitly inside a host fixture without user-manager access"]
fn unavailable_host_controls_never_launch_workspace_code() {
    let toolchain = std::env::var_os("REJENTT_TEST_TOOLCHAIN").expect("toolchain required");
    let registry = std::env::var_os("REJENTT_TEST_REGISTRY").expect("registry required");
    let path = fixture();
    let marker = path.join("launched");
    fs::write(
        path.join("build.rs"),
        format!(
            "fn main() {{ std::fs::write({:?}, b\"launched\").unwrap(); }}",
            marker
        ),
    )
    .unwrap();
    let policy = OfflineCargoPolicy::new(Path::new(&toolchain), Path::new(&registry)).unwrap();
    let root = capture_workspace_root_at(&path).unwrap();
    let result = run_for_test(&root, &policy, None);
    assert!(
        matches!(
            result.outcome,
            ProcessOutcome::SandboxUnavailable | ProcessOutcome::SandboxSetupFailed
        ),
        "{result:?}"
    );
    assert!(
        !marker.exists(),
        "workspace code must never launch on failed preflight"
    );
    assert!(result.cleanup_confirmed);
}
