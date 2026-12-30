use super::{
    full_access_host_spawn_gate, full_access_host_start_available, TaskPermissionSnapshot,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::{TaskState, TurnState};
use crate::tools::permission_policy::{
    ApprovalPolicy, NetworkPolicy, SandboxMode, TaskExecutionPolicy,
};
use rejentt_sandbox::{SpawnAction, SpawnGateError};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

fn danger_full_access_policy() -> TaskExecutionPolicy {
    TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn session_dispatch_runs_direct_argv_in_an_unfenced_host_directory() {
    let workspace = tempfile::tempdir().expect("workspace fixture");
    let host_directory = tempfile::tempdir().expect("outside host directory");
    let mut session =
        super::TaskSession::new_in_workspace(workspace.path()).expect("workspace session");
    let task_id = session.create_task("host process outside workspace").id();
    let turn_id = {
        let task = session.get_task_mut(task_id).expect("task");
        task.transition(TaskState::Running).expect("running task");
        let turn_id = task.create_turn().expect("turn");
        task.transition_turn(turn_id, TurnState::Running)
            .expect("running turn");
        turn_id
    };
    session
        .set_task_execution_policy(task_id, danger_full_access_policy())
        .expect("host-selected Full Access mode");
    let request = crate::tools::process::HostProcessRequest::new(
        "/bin/pwd".into(),
        Vec::new(),
        host_directory.path().to_string_lossy().into_owned(),
    )
    .expect("direct host request");

    let result = session
        .run_exec_command(task_id, turn_id, &request)
        .expect("host process dispatch");

    assert_eq!(result.outcome, crate::ProcessOutcome::Exited(0));
    assert_eq!(
        result.profile,
        crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1
    );
    assert_eq!(
        result.stdout.trim(),
        std::fs::canonicalize(host_directory.path())
            .expect("canonical host directory")
            .to_string_lossy()
    );
    assert!(result.cleanup_confirmed, "{result:?}");
    assert!(result.sandbox_evidence.is_none());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn direct_argv_relative_working_directory_resolves_from_the_task_workspace() {
    let _process_state = crate::test_support::CurrentDirGuard::hold();
    let workspace = tempfile::tempdir().expect("workspace fixture");
    let workspace_path = std::fs::canonicalize(workspace.path()).expect("canonical workspace");
    let host_current_directory = std::env::current_dir().expect("host current directory");
    assert_ne!(workspace_path, host_current_directory);
    let mut session =
        super::TaskSession::new_in_workspace(workspace.path()).expect("workspace session");
    let task_id = session.create_task("relative host cwd").id();
    let turn_id = {
        let task = session.get_task_mut(task_id).expect("task");
        task.transition(TaskState::Running).expect("running task");
        let turn_id = task.create_turn().expect("turn");
        task.transition_turn(turn_id, TurnState::Running)
            .expect("running turn");
        turn_id
    };
    session
        .set_task_execution_policy(task_id, danger_full_access_policy())
        .expect("host-selected Full Access mode");
    let request =
        crate::tools::process::HostProcessRequest::new("/bin/pwd".into(), Vec::new(), ".".into())
            .expect("relative direct-argv cwd");

    let result = session
        .run_exec_command(task_id, turn_id, &request)
        .expect("host process dispatch");

    assert_eq!(result.outcome, crate::ProcessOutcome::Exited(0));
    assert_eq!(result.stdout.trim(), workspace_path.to_string_lossy());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "current_thread")]
async fn synchronous_host_process_drains_and_exits_on_current_thread_tokio_for_pipe_and_pty() {
    // The synchronous shared runtime must not require this caller's event
    // loop to progress during the bounded native process poll and cleanup.
    for tty in [false, true] {
        let workspace = tempfile::tempdir().unwrap();
        let mut session = super::TaskSession::new_in_workspace(workspace.path()).unwrap();
        session.close_processes_on_retained_turn_end();
        let task_id = session.create_task("current-thread host transport").id();
        let turn_id = {
            let task = session.get_task_mut(task_id).unwrap();
            task.transition(TaskState::Running).unwrap();
            let turn = task.create_turn().unwrap();
            task.transition_turn(turn, TurnState::Running).unwrap();
            turn
        };
        session
            .set_task_execution_policy(task_id, danger_full_access_policy())
            .unwrap();
        let request = crate::tools::process::HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "printf driver-tail; printf stderr-tail >&2".into(),
            ],
            workspace.path().to_string_lossy().into_owned(),
        )
        .unwrap()
        .with_yield_time_ms(2_000)
        .with_tty(tty);
        let result = session
            .run_exec_command(task_id, turn_id, &request)
            .unwrap();
        assert_eq!(
            result.outcome,
            crate::ProcessOutcome::Exited(0),
            "tty={tty}: {result:?}"
        );
        assert!(
            result.cleanup_confirmed && !result.recovery_hold,
            "{result:?}"
        );
        assert!(result.stdout.contains("driver-tail"), "{result:?}");
        if tty {
            assert!(result.stdout.contains("stderr-tail"), "{result:?}");
        } else {
            assert!(result.stderr.contains("stderr-tail"), "{result:?}");
        }
        assert!(!session.retained_process_cleanup_pending());
        assert!(!session.process_sessions.has_unsettled());
    }
}

#[test]
fn start_gate_rejects_overlap_even_after_cancellation_until_runner_cleanup_returns() {
    let mut snapshot = TaskPermissionSnapshot {
        policy: TaskExecutionPolicy {
            network: NetworkPolicy::Enabled,
            sandbox: SandboxMode::DangerFullAccess,
            ..TaskExecutionPolicy::default()
        },
        generation: 1,
        authorization_gate: Arc::new(Mutex::new(())),
        start_gate: Arc::new(Mutex::new(())),
        task_cancellation: Arc::new(AtomicBool::new(false)),
        signal_pending: Arc::new(AtomicBool::new(false)),
        exec_command_grant: None,
        active_host_cancellation: None,
        host_process_recovery_hold: false,
    };
    assert!(full_access_host_start_available(&snapshot));

    let cancellation = Arc::new(AtomicBool::new(false));
    snapshot.active_host_cancellation = Some(Arc::clone(&cancellation));
    assert!(!full_access_host_start_available(&snapshot));
    cancellation.store(true, Ordering::SeqCst);
    assert!(!full_access_host_start_available(&snapshot));

    snapshot.active_host_cancellation = None;
    snapshot.host_process_recovery_hold = true;
    assert!(!full_access_host_start_available(&snapshot));
}

#[test]
fn changing_task_mode_cancels_and_invalidates_the_active_host_authorization() {
    let mut session = super::TaskSession::new();
    let task_id = session.create_task("mode change").id();
    session
        .set_task_execution_policy(task_id, danger_full_access_policy())
        .unwrap();
    let cancellation = Arc::new(AtomicBool::new(false));
    let initial_generation = {
        let mut snapshots = session.permission_modes.lock().unwrap();
        let snapshot = snapshots.get_mut(&task_id).unwrap();
        snapshot.active_host_cancellation = Some(Arc::clone(&cancellation));
        snapshot.generation
    };

    session
        .set_task_execution_policy(task_id, TaskExecutionPolicy::default())
        .unwrap();

    let snapshots = session.permission_modes.lock().unwrap();
    let snapshot = snapshots.get(&task_id).unwrap();
    assert!(cancellation.load(Ordering::SeqCst));
    assert_eq!(snapshot.policy.sandbox, SandboxMode::ReadOnly);
    assert_eq!(snapshot.generation, initial_generation + 1);
    assert!(snapshot
        .active_host_cancellation
        .as_ref()
        .is_some_and(|active| Arc::ptr_eq(active, &cancellation)));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn retained_policy_replacement_preserves_live_owner_output_and_cleanup_lease() {
    use crate::tools::process::{HostProcessRequest, ProcessSessionInsert, ProcessSessionOwner};
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let workspace = tempfile::tempdir().unwrap();
    let mut session = super::TaskSession::new_in_workspace(workspace.path()).unwrap();
    session.close_processes_on_retained_turn_end();
    let task_id = session.create_task("revoked retained process").id();
    let turn_id = {
        let task = session.get_task_mut(task_id).unwrap();
        task.transition(TaskState::Running).unwrap();
        let turn = task.create_turn().unwrap();
        task.transition_turn(turn, TurnState::Running).unwrap();
        turn
    };
    let original_policy = danger_full_access_policy();
    session
        .set_task_execution_policy(task_id, original_policy)
        .unwrap();
    let (owner, cancellation) = {
        let mut snapshots = session.permission_modes.lock().unwrap();
        let snapshot = snapshots.get_mut(&task_id).unwrap();
        let cancellation = Arc::clone(&snapshot.task_cancellation);
        snapshot.active_host_cancellation = Some(Arc::clone(&cancellation));
        (
            ProcessSessionOwner {
                task_id,
                turn_id,
                generation: snapshot.generation,
            },
            cancellation,
        )
    };
    let lease = session
        .get_task(task_id)
        .unwrap()
        .workspace_revision
        .begin_process_session()
        .unwrap();
    // Real harmless process and pipe transport. The explicit cleanup witness
    // deliberately stays false after cancellation until the test releases it.
    let child = Command::new("/bin/sh")
        .args([
            "-c",
            "printf retained-before-revocation; : > ready; IFS= read -r unused",
        ])
        .current_dir(workspace.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let group = -(child.id() as i32);
    let spawned = rejentt_pty::spawn_from_std_child_blocking(
        child,
        Box::new(move || {
            // SAFETY: signal only the process group created by this fixture.
            unsafe {
                libc::kill(group, libc::SIGKILL);
            }
        }),
        false,
    )
    .unwrap();
    let cleanup_witness = Arc::new(AtomicBool::new(false));
    let witness = Arc::clone(&cleanup_witness);
    let process_id = session
        .process_sessions
        .insert(
            spawned,
            ProcessSessionInsert {
                owner,
                profile: crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1,
                run_id: Uuid::new_v4(),
                output_limit: 1024,
                timeout: Some(Duration::from_secs(30)),
                cancelled: Arc::clone(&cancellation),
                cleanup_probe: Arc::new(move || {
                    if !witness.load(Ordering::SeqCst) {
                        return false;
                    }
                    // SAFETY: signal 0 queries the fixture's own process group.
                    (unsafe { libc::kill(group, 0) == -1 })
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                }),
                finalizer: None,
                sandbox_evidence: None,
                guard: Some(Box::new(lease)),
            },
        )
        .unwrap();
    let ready = workspace.path().join("ready");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ready.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        ready.exists(),
        "controlled child emitted output before revocation"
    );
    let next_policy = TaskExecutionPolicy::default();
    session
        .set_task_execution_policy(task_id, next_policy.clone())
        .unwrap();
    assert!(cancellation.load(Ordering::SeqCst));
    assert!(
        session.process_sessions.contains(process_id, owner),
        "revocation must not discard the old owner"
    );
    assert!(session.retained_process_cleanup_pending());
    assert!(session.unresolved_retained_process_lifetime());
    assert!(!session.process_session_is_authorized(task_id, turn_id, process_id));
    assert_eq!(
        session
            .write_stdin(
                task_id, turn_id, process_id, "stale
", 250, None
            )
            .unwrap()
            .outcome,
        crate::ProcessOutcome::Denied
    );
    assert!(
        session
            .get_task(task_id)
            .unwrap()
            .workspace_revision
            .begin_mutation()
            .is_err(),
        "old cleanup lease must remain"
    );
    let request = HostProcessRequest::new(
        "/bin/true".into(),
        Vec::new(),
        workspace.path().to_string_lossy().into_owned(),
    )
    .unwrap();
    assert!(session
        .authorize_exec_command_once(task_id, turn_id, request, Duration::from_secs(1))
        .is_err());
    let next_task = session.create_task("fresh retained admission").id();
    assert!(
        session
            .set_task_execution_policy(next_task, next_policy.clone())
            .is_err(),
        "previous lifetime must settle first"
    );

    cleanup_witness.store(true, Ordering::SeqCst);
    let results = session
        .settle_retained_turn_processes(task_id, turn_id)
        .unwrap();
    assert_eq!(results.len(), 1);
    let result = &results[0];
    assert_eq!(
        result.outcome,
        crate::ProcessOutcome::Cancelled,
        "{result:?}"
    );
    assert!(result.cleanup_confirmed, "{result:?}");
    assert_eq!(result.stdout, "retained-before-revocation");
    assert!(!result.recovery_hold);
    assert!(!session.process_sessions.contains(process_id, owner));
    assert!(!session.retained_process_cleanup_pending());
    assert!(!session.unresolved_retained_process_lifetime());
    assert!(session
        .get_task(task_id)
        .unwrap()
        .workspace_revision
        .begin_mutation()
        .is_ok());
    session
        .set_task_execution_policy(next_task, next_policy)
        .expect("verified settlement releases next admission");
}

#[test]
fn policy_replacement_without_spawn_does_not_create_a_retained_cleanup_hold() {
    let mut session = super::TaskSession::new();
    session.close_processes_on_retained_turn_end();
    let task = session.create_task("no host process").id();
    session
        .set_task_execution_policy(task, danger_full_access_policy())
        .unwrap();
    session
        .set_task_execution_policy(task, TaskExecutionPolicy::default())
        .unwrap();
    assert!(!session.retained_process_cleanup_pending());
    assert!(!session.unresolved_retained_process_lifetime());
    let next_task = session.create_task("next retained admission").id();
    session
        .set_task_execution_policy(next_task, TaskExecutionPolicy::default())
        .unwrap();
}

#[test]
fn revoked_in_flight_host_token_blocks_new_retained_admission_without_a_registered_handle() {
    let mut session = super::TaskSession::new();
    session.close_processes_on_retained_turn_end();
    let task = session.create_task("native gate is returning").id();
    session
        .set_task_execution_policy(task, danger_full_access_policy())
        .unwrap();
    let cancellation = {
        let mut snapshots = session.permission_modes.lock().unwrap();
        let snapshot = snapshots.get_mut(&task).unwrap();
        let cancellation = Arc::clone(&snapshot.task_cancellation);
        snapshot.active_host_cancellation = Some(Arc::clone(&cancellation));
        cancellation
    };
    session
        .set_task_execution_policy(task, TaskExecutionPolicy::default())
        .unwrap();
    assert!(cancellation.load(Ordering::SeqCst));
    assert_eq!(session.process_sessions.len(), 0);
    assert!(session.retained_process_cleanup_pending());
    assert!(session.unresolved_retained_process_lifetime());
    let next_task = session.create_task("must wait for native gate").id();
    assert!(session
        .set_task_execution_policy(next_task, TaskExecutionPolicy::default())
        .is_err());
}

#[test]
fn danger_full_access_is_a_host_selected_sandbox_policy() {
    let mut session = super::TaskSession::new();
    let task_id = session.create_task("confirm danger full access").id();
    let policy = TaskExecutionPolicy {
        approval: ApprovalPolicy::Never,
        sandbox: SandboxMode::DangerFullAccess,
        network: NetworkPolicy::Enabled,
        ..TaskExecutionPolicy::default()
    };

    session
        .set_task_execution_policy(task_id, policy.clone())
        .expect("the trusted host installs the explicitly selected policy");
    assert_eq!(session.task_execution_policy(task_id), Some(policy));
    assert_eq!(
        session.task_sandbox_mode(task_id),
        Some(SandboxMode::DangerFullAccess)
    );
}

#[test]
fn spawn_gate_rechecks_the_task_mode_generation_before_spawn() {
    let task_id = Uuid::new_v4();
    let cancellation = Arc::new(AtomicBool::new(false));
    let permission_modes = Arc::new(Mutex::new(std::collections::HashMap::from([(
        task_id,
        TaskPermissionSnapshot {
            policy: TaskExecutionPolicy {
                network: NetworkPolicy::Enabled,
                sandbox: SandboxMode::DangerFullAccess,
                ..TaskExecutionPolicy::default()
            },
            generation: 4,
            authorization_gate: Arc::new(Mutex::new(())),
            start_gate: Arc::new(Mutex::new(())),
            task_cancellation: Arc::clone(&cancellation),
            signal_pending: Arc::new(AtomicBool::new(false)),
            exec_command_grant: None,
            active_host_cancellation: Some(Arc::clone(&cancellation)),
            host_process_recovery_hold: false,
        },
    )])));
    let gate = full_access_host_spawn_gate(
        Arc::clone(&permission_modes),
        task_id,
        4,
        Arc::clone(&cancellation),
    );

    // The task changes mode after the runner is created but before the spawn boundary.
    {
        let mut snapshots = permission_modes.lock().unwrap();
        let snapshot = snapshots.get_mut(&task_id).unwrap();
        snapshot.policy = TaskExecutionPolicy::default();
        snapshot.generation += 1;
        cancellation.store(true, Ordering::SeqCst);
    }

    let spawn_calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&spawn_calls);
    let spawn: SpawnAction = Box::new(move |_command| {
        count.fetch_add(1, Ordering::SeqCst);
        Err(std::io::Error::other("spawn must remain unreachable"))
    });
    let result = gate(Command::new("must-not-run"), spawn);

    assert!(matches!(result, Err(SpawnGateError::Denied)));
    assert_eq!(spawn_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn spawn_gate_rejects_a_different_task_id() {
    let task_id = Uuid::new_v4();
    let other_task_id = Uuid::new_v4();
    let cancellation = Arc::new(AtomicBool::new(false));
    let permission_modes = Arc::new(Mutex::new(std::collections::HashMap::from([(
        task_id,
        TaskPermissionSnapshot {
            policy: TaskExecutionPolicy {
                network: NetworkPolicy::Enabled,
                sandbox: SandboxMode::DangerFullAccess,
                ..TaskExecutionPolicy::default()
            },
            generation: 1,
            authorization_gate: Arc::new(Mutex::new(())),
            start_gate: Arc::new(Mutex::new(())),
            task_cancellation: Arc::clone(&cancellation),
            signal_pending: Arc::new(AtomicBool::new(false)),
            exec_command_grant: None,
            active_host_cancellation: Some(Arc::clone(&cancellation)),
            host_process_recovery_hold: false,
        },
    )])));
    let gate = full_access_host_spawn_gate(permission_modes, other_task_id, 1, cancellation);
    let spawn_calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&spawn_calls);
    let spawn: SpawnAction = Box::new(move |_command| {
        count.fetch_add(1, Ordering::SeqCst);
        Err(std::io::Error::other("spawn must remain unreachable"))
    });

    assert!(matches!(
        gate(Command::new("must-not-run"), spawn),
        Err(SpawnGateError::Denied)
    ));
    assert_eq!(spawn_calls.load(Ordering::SeqCst), 0);
}
