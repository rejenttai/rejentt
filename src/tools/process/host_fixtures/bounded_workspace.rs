//! Opt-in, fixture-only behavioral evidence for the disposable workspace.
use super::{gate, policy};
use crate::harness::execution::{
    run_goal_turn_with_budget_and_permission_gate, ActionPermissionGate, WorkspaceAction,
    WorkspaceObservation,
};
use crate::task_lifecycle::{TaskSession, TaskState, TurnState};
use crate::test_support::TempDir;
use crate::{
    OfflineBoundedWorkspaceExecRequest, ProcessExecutionProfile, ProcessOutcome, SandboxExecutable,
};
use rejentt_sandbox::{SandboxControl, SandboxEvidenceStatus};
use std::ffi::OsStr;
use std::fs;
use std::path::Path;

const FIXTURE: &str = "real_bounded_workspace_writes_are_disposable_and_setup_fails_closed";
const PAYLOAD: &str = r#"
#[test]
fn verify_workspace_copy() {
    use std::{env, fs, io::ErrorKind, path::Path};
    let cwd = "/workspace/nested/project";
    assert_eq!(env::current_dir().unwrap(), Path::new(cwd));
    assert_eq!(env::var("PWD").unwrap(), cwd);
    assert_eq!(fs::read("canary.txt").unwrap(), b"original");
    assert!(!Path::new("created-in-copy.txt").exists());
    fs::write("canary.txt", b"updated").unwrap();
    fs::write("created-in-copy.txt", b"temporary").unwrap();
    assert_eq!(fs::read("canary.txt").unwrap(), b"updated");
    assert_eq!(fs::read("created-in-copy.txt").unwrap(), b"temporary");

    let lower = "/run/rejentt-workspace-source/nested/project";
    assert_eq!(
        fs::read(format!("{lower}/canary.txt")).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(fs::read_dir(lower).unwrap_err().kind(), ErrorKind::PermissionDenied);
    assert_eq!(
        fs::write("/tmp/rejentt-bounded-workspace-outside", b"outside").unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    fs::write("/tmp/tmp/within-profile-scratch", b"scratch").unwrap();
    println!("bounded workspace fixture payload completed");
}
"#;

fn run_fixture(root: &Path, host: &super::RealHost) -> crate::ProcessResult {
    let request = OfflineBoundedWorkspaceExecRequest::new(
        SandboxExecutable::Cargo,
        ["test", "--offline", "--locked", "--", "--nocapture"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        "nested/project",
    )
    .unwrap();
    let action = WorkspaceAction::OfflineBoundedWorkspaceExec { request };
    let mut session = TaskSession::new_in_workspace(root).unwrap();
    let task_id = session.create_task("disposable workspace behavior").id();
    let task = session.get_task_mut(task_id).unwrap();
    task.transition(TaskState::Running).unwrap();
    let turn_id = task.create_turn().unwrap();
    task.transition_turn(turn_id, TurnState::Running).unwrap();

    let policy = policy(host);
    let mut prompted = false;
    let result = {
        let mut prompt = |observed_task, observed_turn, observed_action: &WorkspaceAction| {
            assert_eq!((observed_task, observed_turn), (task_id, turn_id));
            assert_eq!(observed_action, &action);
            prompted = true;
            Ok(true)
        };
        let mut gate = ActionPermissionGate::with_offline_policy(
            crate::tools::permission_policy::PermissionMode::Ask,
            &policy,
            Some(&mut prompt),
        );
        let mut decisions = |_: &str, _: &[WorkspaceObservation]| action.clone();
        let execution = run_goal_turn_with_budget_and_permission_gate(
            &mut session,
            task_id,
            turn_id,
            "verify the disposable offline workspace",
            1,
            &mut decisions,
            &mut gate,
        )
        .unwrap();
        let [WorkspaceObservation::ProcessFinished { result }] = execution.observations() else {
            panic!("fixture needs exactly one process result: {execution:?}");
        };
        result.clone()
    };
    assert!(prompted);
    assert_eq!(
        result.profile,
        ProcessExecutionProfile::OfflineBoundedWorkspaceExecV1
    );
    result
}

#[test]
#[ignore = "requires the opt-in compatible Linux host and mandatory Landlock"]
fn real_bounded_workspace_writes_are_disposable_and_setup_fails_closed() {
    if std::env::var_os("REJENTT_REAL_BOUNDED_WORKSPACE").as_deref() != Some(OsStr::new("1")) {
        eprintln!("SKIP {FIXTURE}: REJENTT_REAL_BOUNDED_WORKSPACE=1 is required");
        return;
    }
    let Some(host) = gate(FIXTURE) else {
        return;
    };
    let root = TempDir::with_prefix("rejentt-bounded-workspace-host-");
    let project = root.join("nested/project");
    fs::create_dir_all(project.join("tests")).unwrap();
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname='bounded_workspace_fixture'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        project.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"bounded_workspace_fixture\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::create_dir_all(project.join(".cargo")).unwrap();
    // The sandbox omits host /etc, where /usr/bin/cc may resolve through alternatives.
    fs::write(
        project.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-C\", \"linker=/usr/bin/gcc\"]\n",
    )
    .unwrap();
    fs::write(project.join("tests/snapshot.rs"), PAYLOAD).unwrap();
    fs::write(project.join("canary.txt"), b"original").unwrap();

    for attempt in 1..=2 {
        let result = run_fixture(root.path(), &host);
        assert!(result.succeeded(), "run {attempt}: {result:?}");
        assert!(result.cleanup_confirmed, "run {attempt}: {result:?}");
        assert!(!result.recovery_hold, "run {attempt}: {result:?}");
        assert!(result
            .stdout
            .contains("bounded workspace fixture payload completed"));
        assert_eq!(fs::read(project.join("canary.txt")).unwrap(), b"original");
        assert!(!project.join("created-in-copy.txt").exists());
        let evidence = result.sandbox_evidence.unwrap();
        for control in [
            SandboxControl::BoundedWorkspaceSnapshot,
            SandboxControl::LandlockFilesystemWrites,
            SandboxControl::MemoryLimit,
            SandboxControl::SwapLimit,
            SandboxControl::CgroupCleanup,
        ] {
            assert!(
                evidence
                    .controls()
                    .iter()
                    .any(|r| r.control == control && r.status == SandboxEvidenceStatus::Applied),
                "missing {control:?}: {evidence:?}"
            );
        }
    }

    // A sparse oversized file gives a deterministic copy-stage rejection with little host I/O.
    let too_large = project.join("oversized.bin");
    let file = fs::File::create(&too_large).unwrap();
    file.set_len(33 * 1024 * 1024).unwrap();
    drop(file);
    let denied = run_fixture(root.path(), &host);
    assert_eq!(
        denied.outcome,
        ProcessOutcome::SandboxSetupFailed,
        "{denied:?}"
    );
    assert!(denied.cleanup_confirmed, "{denied:?}");
    assert!(!denied.recovery_hold, "{denied:?}");
    assert!(denied
        .diagnostic
        .as_deref()
        .is_some_and(|diagnostic| { diagnostic.contains("before payload execution") }));
    assert!(!denied
        .stdout
        .contains("bounded workspace fixture payload completed"));
    assert_eq!(fs::read(project.join("canary.txt")).unwrap(), b"original");
    assert!(!project.join("created-in-copy.txt").exists());
    fs::remove_file(too_large).unwrap();

    // The source copy preserves link entries, but the runner may not enter a linked cwd.
    let original_project = root.join("nested/original-project");
    fs::rename(&project, &original_project).unwrap();
    std::os::unix::fs::symlink("original-project", &project).unwrap();
    let denied = run_fixture(root.path(), &host);
    assert_eq!(
        denied.outcome,
        ProcessOutcome::SandboxSetupFailed,
        "{denied:?}"
    );
    assert!(denied.cleanup_confirmed, "{denied:?}");
    assert!(!denied.recovery_hold, "{denied:?}");
    assert!(!denied
        .stdout
        .contains("bounded workspace fixture payload completed"));
    assert_eq!(
        fs::read(original_project.join("canary.txt")).unwrap(),
        b"original"
    );
    assert!(!original_project.join("created-in-copy.txt").exists());
}

/// Strict backend qualification of the original bounded-copy runner export
/// seam. This does not authorize or exercise host promotion; the artifact is
/// received by a fixture-owned sink separate from model process results.
#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
#[test]
#[ignore = "requires a provisioned Linux delegated sandbox with mandatory Landlock"]
fn real_bounded_workspace_exports_only_after_confirmed_cleanup() {
    use rejentt_sandbox::{
        DirectoryDescriptors, LandlockRequirement, ProcessOutputChunk, ProcessOutputObserver,
        SandboxOutcome, SandboxRunRequest, SpawnGateError, WorkspaceStageChange,
    };
    use std::cell::RefCell;
    use std::ops::ControlFlow;
    use std::path::PathBuf;
    use std::rc::Rc;
    use uuid::Uuid;

    assert_eq!(
        std::env::var_os("REJENTT_REAL_BOUNDED_WORKSPACE").as_deref(),
        Some(OsStr::new("1"))
    );
    let host = gate("real_bounded_workspace_exports_only_after_confirmed_cleanup")
        .expect("strict fixture requires REJENTT_REAL_SANDBOX=1");
    let policy = policy(&host);

    struct Observer {
        cancel: bool,
        output: Vec<u8>,
        reached: bool,
        concurrent_source_edit: Option<PathBuf>,
    }
    impl ProcessOutputObserver for Observer {
        fn on_output(&mut self, chunk: ProcessOutputChunk<'_>) -> ControlFlow<()> {
            self.output.extend_from_slice(chunk.bytes);
            let marker = b"workspace-stage-payload-ready";
            if self
                .output
                .windows(marker.len())
                .any(|bytes| bytes == marker)
            {
                self.reached = true;
                if let Some(path) = self.concurrent_source_edit.take() {
                    fs::write(path, "concurrent host edit").unwrap();
                }
                if self.cancel {
                    return ControlFlow::Break(());
                }
            }
            // The runner already bounds output; retain a small suffix for split markers.
            if self.output.len() > 128 {
                self.output.drain(..self.output.len() - 128);
            }
            ControlFlow::Continue(())
        }
    }

    // Successful export, unsupported stage changes, and cancellation after
    // actual payload execution all exercise the same detached-stage path.
    for case in 0..4 {
        let root = super::workspace();
        fs::write(root.join("canary.txt"), "original").unwrap();
        fs::create_dir_all(root.join(".cargo")).unwrap();
        fs::write(
            root.join(".cargo/config.toml"),
            "[build]\nrustflags=[\"-C\",\"linker=/usr/bin/gcc\"]\n",
        )
        .unwrap();
        let additional = match case {
            0 => "",
            1 => r#"std::os::unix::fs::symlink("canary.txt", "unsupported-link").unwrap();"#,
            2 => "std::thread::sleep(std::time::Duration::from_secs(20));",
            3 => "std::thread::sleep(std::time::Duration::from_millis(100));",
            _ => unreachable!(),
        };
        fs::write(
            root.join("src/lib.rs"),
            format!(
                r#"
#[test]
fn stage_payload() {{
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    assert!(std::fs::read_link("/proc/self/fd/209").is_err(), "workspace handoff leaked into payload");
    assert_eq!(std::fs::read_to_string("canary.txt").unwrap(), "original");
    std::fs::write("canary.txt", "updated").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open("new.txt")
        .unwrap()
        .write_all(b"new text")
        .unwrap();
    println!("workspace-stage-payload-ready");
    std::io::stdout().flush().unwrap();
    {additional}
}}
"#
            ),
        )
        .unwrap();
        let captured = crate::tools::capture_workspace_root_at(root.path()).unwrap();
        let directories = DirectoryDescriptors::new(
            captured.process_descriptor().unwrap(),
            policy.toolchain.process_descriptor().unwrap(),
            policy.registry.process_descriptor().unwrap(),
        );
        let requirements = OfflineBoundedWorkspaceExecRequest::new(
            SandboxExecutable::Cargo,
            ["test", "--offline", "--locked", "--", "--nocapture"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            ".",
        )
        .unwrap()
        .requirements()
        .clone();
        let limits = requirements.profile_limits().to_run_limits().unwrap();
        let sink = Rc::new(RefCell::new(None));
        let receipt = Rc::clone(&sink);
        let request = SandboxRunRequest::new_with_requirements(
            Uuid::new_v4(),
            Some(directories),
            None,
            limits,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            requirements,
        )
        .with_landlock_requirement(LandlockRequirement::Required)
        .with_spawn_gate(Box::new(|command, spawn| {
            // This explicit fixture selects the exact validated fixed backend
            // request. The released Product authorization path is unchanged.
            spawn(command).map_err(SpawnGateError::Spawn)
        }))
        .with_workspace_stage_export_fixture(Box::new(move |result| {
            assert!(receipt.borrow_mut().replace(result).is_none());
        }));
        let mut observer = Observer {
            cancel: case == 2,
            output: Vec::new(),
            reached: false,
            concurrent_source_edit: (case == 3).then(|| root.join("canary.txt")),
        };
        let result = rejentt_sandbox::run_process_with_output_observer(request, &mut observer);
        assert!(
            observer.reached,
            "case {case}: payload did not execute: {result:?}"
        );
        assert!(
            result.cleanup_confirmed && !result.recovery_hold,
            "{result:?}"
        );
        assert_eq!(
            result.outcome,
            if case == 2 {
                SandboxOutcome::Cancelled
            } else {
                SandboxOutcome::Exited(0)
            },
            "{result:?}"
        );
        let evidence = result.sandbox_evidence.unwrap();
        for control in [
            SandboxControl::BoundedWorkspaceSnapshot,
            SandboxControl::LandlockFilesystemWrites,
            SandboxControl::CgroupCleanup,
        ] {
            assert!(
                evidence.controls().iter().any(|record| {
                    record.control == control && record.status == SandboxEvidenceStatus::Applied
                }),
                "missing applied {control:?}"
            );
        }
        let exported = sink
            .borrow_mut()
            .take()
            .expect("explicit fixture export outcome");
        if case == 0 {
            let artifact = exported.expect("bounded detached-stage export");
            artifact
                .source
                .verify_current(&captured.process_descriptor().unwrap())
                .unwrap();
            let changes = artifact.changes;
            assert_eq!(changes.len(), 2);
            assert!(changes.iter().any(|change| matches!(
                change,
                WorkspaceStageChange::ReplaceText { path, contents, .. }
                    if path == &PathBuf::from("canary.txt") && contents == "updated"
            )));
            assert!(changes.iter().any(|change| matches!(
                change,
                WorkspaceStageChange::CreateText { path, contents }
                    if path == &PathBuf::from("new.txt") && contents == "new text"
            )));
        } else {
            assert!(
                exported.is_err(),
                "unsupported/cancelled stage must not be exported"
            );
        }
        assert_eq!(
            fs::read_to_string(root.join("canary.txt")).unwrap(),
            if case == 3 {
                "concurrent host edit"
            } else {
                "original"
            }
        );
        assert!(!root.join("new.txt").exists());
        assert!(!root.join("unsupported-link").exists());
    }
}
