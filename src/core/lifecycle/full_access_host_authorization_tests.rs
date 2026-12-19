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
        .set_task_execution_policy(task_id, danger_full_access_policy(), true)
        .expect("confirmed Full Access mode");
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
        .set_task_execution_policy(task_id, danger_full_access_policy(), true)
        .expect("confirmed Full Access mode");
    let request =
        crate::tools::process::HostProcessRequest::new("/bin/pwd".into(), Vec::new(), ".".into())
            .expect("relative direct-argv cwd");

    let result = session
        .run_exec_command(task_id, turn_id, &request)
        .expect("host process dispatch");

    assert_eq!(result.outcome, crate::ProcessOutcome::Exited(0));
    assert_eq!(result.stdout.trim(), workspace_path.to_string_lossy());
}

#[test]
fn start_gate_rejects_overlap_even_after_cancellation_until_runner_cleanup_returns() {
    let mut snapshot = TaskPermissionSnapshot {
        policy: TaskExecutionPolicy {
            network: NetworkPolicy::Enabled,
            sandbox: SandboxMode::DangerFullAccess,
            ..TaskExecutionPolicy::default()
        },
        full_access_confirmed: true,
        generation: 1,
        task_cancellation: Arc::new(AtomicBool::new(false)),
        sandboxed_exec_command: None,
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
        .set_task_execution_policy(task_id, danger_full_access_policy(), true)
        .unwrap();
    let cancellation = Arc::new(AtomicBool::new(false));
    let initial_generation = {
        let mut snapshots = session.permission_modes.lock().unwrap();
        let snapshot = snapshots.get_mut(&task_id).unwrap();
        snapshot.active_host_cancellation = Some(Arc::clone(&cancellation));
        snapshot.generation
    };

    session
        .set_task_execution_policy(task_id, TaskExecutionPolicy::default(), false)
        .unwrap();

    let snapshots = session.permission_modes.lock().unwrap();
    let snapshot = snapshots.get(&task_id).unwrap();
    assert!(cancellation.load(Ordering::SeqCst));
    assert_eq!(snapshot.policy.sandbox, SandboxMode::ReadOnly);
    assert!(!snapshot.full_access_confirmed);
    assert_eq!(snapshot.generation, initial_generation + 1);
    assert!(snapshot
        .active_host_cancellation
        .as_ref()
        .is_some_and(|active| Arc::ptr_eq(active, &cancellation)));
}

#[test]
fn danger_full_access_policy_requires_and_records_task_scoped_confirmation() {
    let mut session = super::TaskSession::new();
    let task_id = session.create_task("confirm danger full access").id();
    let policy = TaskExecutionPolicy {
        approval: ApprovalPolicy::Never,
        sandbox: SandboxMode::DangerFullAccess,
        network: NetworkPolicy::Enabled,
        ..TaskExecutionPolicy::default()
    };

    assert_eq!(
        session.set_task_execution_policy(task_id, policy, false),
        Err("danger-full-access requires a trusted per-task confirmation")
    );
    assert!(!session.task_has_confirmed_full_access(task_id));

    session
        .set_task_execution_policy(task_id, policy, true)
        .expect("the host-confirmed policy is installed for this task");
    assert_eq!(session.task_execution_policy(task_id), Some(policy));
    assert_eq!(
        session.task_sandbox_mode(task_id),
        Some(SandboxMode::DangerFullAccess)
    );
    assert!(session.task_has_confirmed_full_access(task_id));
}

#[test]
fn spawn_gate_rechecks_the_task_mode_generation_and_confirmation_before_spawn() {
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
            full_access_confirmed: true,
            generation: 4,
            task_cancellation: Arc::clone(&cancellation),
            sandboxed_exec_command: None,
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
        snapshot.full_access_confirmed = false;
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
            full_access_confirmed: true,
            generation: 1,
            task_cancellation: Arc::clone(&cancellation),
            sandboxed_exec_command: None,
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
