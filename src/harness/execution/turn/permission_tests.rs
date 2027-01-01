use super::*;
use crate::agent_loop::WorkspaceAction;
use crate::brain::provider_bridge::ExtensionTool;
use crate::brain::WorkspacePlan;
use crate::brain::WorkspacePlanError;
use crate::harness::execution::{
    run_goal_turn_with_impact_checked_completion_correction_and_permission_gate,
    CompletionCorrectionError, GoalTurnError, RegisteredExtensionWithArguments,
};
use crate::task_lifecycle::{TaskCancellationBinding, TaskSession, TaskState, TurnState};
use crate::tools::capability_policy::{CapabilityContext, CapabilityGrant};
use crate::tools::extension_contract::{
    ExtensionAuthority, ExtensionDescriptor, ExtensionEffect, EXTENSION_CONTRACT_VERSION,
};
use crate::tools::permission_policy::{
    ApprovalPolicy, PermissionMode, SandboxMode, TaskExecutionPolicy,
};
use serde_json::{json, Value};
use std::any::Any;
use std::cell::Cell;
use std::io;
use std::sync::{atomic::AtomicBool, Arc};

fn running_turn() -> (TaskSession, crate::test_support::TempDir, Uuid, Uuid) {
    let workspace = crate::test_support::TempDir::with_prefix("rejentt-permission-gate-");
    std::fs::copy(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
        workspace.path().join("Cargo.toml"),
    )
    .expect("workspace manifest fixture");
    let mut session = TaskSession::new_in_workspace(workspace.path()).expect("workspace session");
    let task_id = session.create_task("permission gate").id();
    let turn_id = {
        let task = session.get_task_mut(task_id).expect("task");
        task.transition(TaskState::Running).expect("running task");
        let turn_id = task.create_turn().expect("turn");
        task.transition_turn(turn_id, TurnState::Running)
            .expect("running turn");
        turn_id
    };
    (session, workspace, task_id, turn_id)
}

fn extension_result(_: &Value) -> String {
    "extension-ran".to_owned()
}

fn checked_plan(
    session: &TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    plan: WorkspacePlan,
) -> crate::harness::impact::ImpactCheckedPlan {
    let analysis = crate::harness::impact::analyze_plan(session, task_id, turn_id, &plan)
        .expect("impact analysis");
    crate::harness::impact::ImpactCheckedPlan { plan, analysis }
}

fn extension_panics(_: &Value) -> String {
    panic!("permission denial must happen before the extension handler")
}

fn extension_registry<'a>(
    grant: &'a CapabilityGrant,
    execute: fn(&Value) -> String,
) -> [RegisteredExtensionWithArguments<'a, String>; 1] {
    [RegisteredExtensionWithArguments {
        tool: ExtensionTool {
            descriptor: ExtensionDescriptor {
                version: EXTENSION_CONTRACT_VERSION,
                namespace: "external",
                name: "read",
                effect: ExtensionEffect::ReadWorkspace,
                authority: ExtensionAuthority::Task,
            },
            description: "Read through a host extension",
            parameters: json!({"type":"object","properties":{},"additionalProperties":false}),
            grant,
        },
        execute,
    }]
}

fn extension_context(task_id: Uuid) -> CapabilityContext {
    CapabilityContext {
        task_id,
        generation: 1,
        task_authorized: true,
    }
}

#[test]
fn action_permission_gate_remains_available_through_execution_facade() {
    let task_id = Uuid::new_v4();
    let turn_id = Uuid::new_v4();
    let action = super::super::WorkspaceAction::Complete {
        result: "done".to_owned(),
    };
    let mut gate: crate::harness::execution::ActionPermissionGate<'_> =
        crate::harness::execution::ActionPermissionGate::new(
            PermissionMode::RiskBased,
            false,
            None,
        );

    assert_eq!(gate.authorize(task_id, turn_id, &action, None), Ok(()));
}

#[test]
fn risk_based_allows_task_control_without_a_prompt() {
    let (mut session, _workspace, task_id, turn_id) = running_turn();
    let action = super::super::WorkspaceAction::Complete {
        result: "done".to_owned(),
    };
    let mut decide = |_: &str, _: &[WorkspaceObservation]| action.clone();
    let mut gate = ActionPermissionGate::new(PermissionMode::RiskBased, false, None);

    let result = run_goal_turn_with_budget_and_permission_gate(
        &mut session,
        task_id,
        turn_id,
        "goal",
        1,
        &mut decide,
        &mut gate,
    )
    .expect("bounded task control is allowed");

    assert_eq!(result.stop_reason(), GoalTurnStopReason::Completed);
}

#[test]
fn git_status_interrupt_uses_task_cancellation_and_is_scoped() {
    use std::sync::atomic::Ordering;

    struct Registration(Arc<AtomicBool>);
    impl Drop for Registration {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let (session, _workspace, task_id, turn_id) = running_turn();
    let policy = TaskExecutionPolicy::default();
    session
        .set_task_execution_policy(task_id, policy.clone())
        .unwrap();
    let released = Arc::new(AtomicBool::new(false));
    let registered = Cell::new(0);
    let mut registrar = |cancellation: TaskCancellationBinding| {
        registered.set(registered.get() + 1);
        cancellation.request();
        Ok(Box::new(Registration(Arc::clone(&released))) as Box<dyn Any>)
    };
    let mut gate = ActionPermissionGate::with_execution_policy(policy, false, None)
        .with_process_interrupt_registrar(&mut registrar);
    let registration = gate
        .authorize_for_dispatch(
            &session,
            task_id,
            turn_id,
            &WorkspaceAction::GitStatus,
            None,
        )
        .expect("registered read-only Git action")
        .expect("scoped interrupt registration");
    assert_eq!(registered.get(), 1);
    assert!(!released.load(Ordering::SeqCst));
    assert!(session.task_cancellation_requested(task_id));
    // Cancellation before dispatch must not consume a grant or start Git.
    let result = session.run_git_status(task_id, turn_id).unwrap();
    assert_eq!(result.outcome, crate::ProcessOutcome::Cancelled);
    assert!(session.exec_command_grant_cancellation(task_id).is_none());
    drop(registration);
    assert!(released.load(Ordering::SeqCst));
}

#[test]
fn failed_git_status_interrupt_registration_prevents_dispatch() {
    let (mut session, _workspace, task_id, turn_id) = running_turn();
    let policy = TaskExecutionPolicy::default();
    session
        .set_task_execution_policy(task_id, policy.clone())
        .unwrap();
    let registered = Cell::new(0);
    let mut registrar = |_: TaskCancellationBinding| {
        registered.set(registered.get() + 1);
        Err(io::Error::other("fixture registration failed"))
    };
    let mut gate = ActionPermissionGate::with_execution_policy(policy, false, None)
        .with_process_interrupt_registrar(&mut registrar);
    let mut decide = |_: &str, _: &[WorkspaceObservation]| WorkspaceAction::GitStatus;
    let result = run_goal_turn_with_budget_and_permission_gate(
        &mut session,
        task_id,
        turn_id,
        "Inspect Git status",
        1,
        &mut decide,
        &mut gate,
    );
    assert!(matches!(
        result,
        Err(GoalTurnError::PermissionUnavailable {
            action: "git_status"
        })
    ));
    assert_eq!(registered.get(), 1);
    assert!(session.exec_command_grant_cancellation(task_id).is_none());
}

#[test]
fn unsupported_actions_keep_the_existing_failure_reporting_path() {
    let (_session, _workspace, task_id, turn_id) = running_turn();
    let action = super::super::WorkspaceAction::Unsupported {
        action: "invalid task action".to_owned(),
    };
    let mut gate = ActionPermissionGate::new(PermissionMode::Ask, false, None);

    assert_eq!(gate.authorize(task_id, turn_id, &action, None), Ok(()));
}

#[test]
fn ask_and_risk_based_allow_existing_bounded_workspace_actions_without_prompting() {
    let (_session, _workspace, task_id, turn_id) = running_turn();
    let action = super::super::WorkspaceAction::ReadFile {
        path: "bounded.txt".into(),
    };

    for mode in [PermissionMode::Ask, PermissionMode::RiskBased] {
        let mut gate = ActionPermissionGate::new(mode, false, None);
        assert_eq!(gate.authorize(task_id, turn_id, &action, None), Ok(()));
    }
}

#[test]
fn observed_generic_ask_settles_denied_failed_and_cancelled_prompts_without_effect() {
    use crate::streaming::ToolProgressPhase as Phase;
    use std::sync::atomic::Ordering;

    for (decision, cancel_during_prompt, expected, terminal) in [
        (
            Ok(false),
            false,
            GoalTurnStopReason::ActionFailed,
            Phase::Failed,
        ),
        (
            Err(()),
            false,
            GoalTurnStopReason::ActionFailed,
            Phase::Failed,
        ),
        (
            Ok(true),
            true,
            GoalTurnStopReason::Cancelled,
            Phase::Cancelled,
        ),
    ] {
        let (mut session, workspace, task_id, turn_id) = running_turn();
        let policy = TaskExecutionPolicy::for_approval(ApprovalPolicy::UnlessTrusted);
        session
            .set_task_execution_policy(task_id, policy.clone())
            .unwrap();
        let cancellation = session.task_cancellation_flag(task_id).unwrap();
        let action = WorkspaceAction::CreateFile {
            path: "blocked.txt".into(),
            contents: "not authorized".into(),
        };
        let mut prompt_calls = 0;
        let mut prompt = |seen_task, seen_turn, requested: &WorkspaceAction| {
            prompt_calls += 1;
            assert_eq!((seen_task, seen_turn), (task_id, turn_id));
            assert_eq!(requested, &action);
            if cancel_during_prompt {
                cancellation.store(true, Ordering::SeqCst);
            }
            decision
        };
        let mut gate =
            ActionPermissionGate::with_execution_policy(policy, false, Some(&mut prompt));
        let mut choose = |_: &str, _: &[WorkspaceObservation]| action.clone();
        let mut phases = Vec::new();
        let mut observe = |obs: ToolDispatchObservation<'_>| {
            assert_eq!((obs.task, obs.turn), (task_id, turn_id));
            phases.push(obs.phase);
        };
        let result = run_observed_permission_turn(
            &mut session,
            task_id,
            turn_id,
            "goal",
            1,
            &mut choose,
            &mut gate,
            None,
            &mut observe,
            None,
        )
        .expect("admitted prompt must settle through the observed turn");
        assert_eq!(result.stop_reason(), expected);
        if !cancel_during_prompt {
            assert!(matches!(
                result.observations(),
                [WorkspaceObservation::ActionFailed { .. }]
            ));
        }
        assert_eq!(prompt_calls, 1);
        assert_eq!(phases, [Phase::Admitted, Phase::AwaitingApproval, terminal]);
        assert!(!workspace.path().join("blocked.txt").exists());
    }
}

#[test]
fn explicit_read_only_sandbox_denies_workspace_mutations_even_with_legacy_approval() {
    let task_id = Uuid::new_v4();
    let turn_id = Uuid::new_v4();
    let action = WorkspaceAction::CreateFile {
        path: "blocked.txt".into(),
        contents: "blocked".into(),
    };
    let policy = TaskExecutionPolicy {
        sandbox: SandboxMode::ReadOnly,
        ..TaskExecutionPolicy::from_legacy_mode(PermissionMode::Ask)
    };
    let mut gate = ActionPermissionGate::with_execution_policy_preserving_legacy_approval(
        policy,
        PermissionMode::Ask,
        false,
        None,
    );

    assert!(matches!(
        gate.authorize(task_id, turn_id, &action, None),
        Err(GoalTurnError::PermissionDenied {
            action: "create_file"
        })
    ));
}

#[test]
fn risk_based_can_request_only_the_fixed_process_profile_when_the_host_provisions_it() {
    let (_session, _workspace, task_id, turn_id) = running_turn();
    let action = super::super::WorkspaceAction::OfflineCargoTest { test_filter: None };
    let mut gate = ActionPermissionGate::new(PermissionMode::RiskBased, true, None);

    assert_eq!(gate.authorize(task_id, turn_id, &action, None), Ok(()));
}

#[test]
fn extension_approval_is_synchronous_action_bound_and_consumed_per_dispatch() {
    let (mut session, _workspace, task_id, turn_id) = running_turn();
    let grant = CapabilityGrant {
        task_id,
        namespace: "external".to_owned(),
        operation: "read".to_owned(),
        effect: ExtensionEffect::ReadWorkspace,
        generation: 1,
        host_approved: false,
    };
    let registry = extension_registry(&grant, extension_result);
    let extensions = TurnExtensions {
        registry: &registry,
        context: extension_context(task_id),
    };
    let extension_action = super::super::WorkspaceAction::Extension {
        name: "external_read".to_owned(),
        arguments: json!({}),
    };
    let mut action_number = 0;
    let mut decide = |_: &str, _: &[WorkspaceObservation]| {
        action_number += 1;
        if action_number <= 2 {
            extension_action.clone()
        } else {
            super::super::WorkspaceAction::Complete {
                result: "done".to_owned(),
            }
        }
    };
    let approvals = Cell::new(0);
    let mut current_context = || Ok(extensions.context);
    let mut prompt = |request: &super::super::ExtensionApprovalRequest| {
        approvals.set(approvals.get() + 1);
        assert_eq!(request.task_id, task_id);
        assert_eq!(request.turn_id, turn_id);
        assert_eq!(request.qualified_name, "external_read");
        assert_eq!(request.arguments, json!({}));
        Ok(true)
    };
    let mut gate = super::super::ExtensionApprovalGate::new(&mut current_context, &mut prompt);

    let result = super::super::run_goal_turn_with_budget_and_approved_extensions(
        &mut session,
        task_id,
        turn_id,
        "goal",
        3,
        &mut decide,
        &extensions,
        &mut gate,
    )
    .expect("each explicit action has a matching one-shot approval");

    assert_eq!(approvals.get(), 2);
    assert_eq!(
        result
            .observations()
            .iter()
            .filter(|observation| matches!(
                observation,
                WorkspaceObservation::ExtensionCompleted { .. }
            ))
            .count(),
        2
    );
}

#[test]
fn generic_action_prompt_cannot_approve_a_registered_extension() {
    let (mut session, _workspace, task_id, turn_id) = running_turn();
    let grant = CapabilityGrant {
        task_id,
        namespace: "external".to_owned(),
        operation: "read".to_owned(),
        effect: ExtensionEffect::ReadWorkspace,
        generation: 1,
        host_approved: false,
    };
    let registry = extension_registry(&grant, extension_panics);
    let extensions = TurnExtensions {
        registry: &registry,
        context: extension_context(task_id),
    };
    let action = super::super::WorkspaceAction::Extension {
        name: "external_read".to_owned(),
        arguments: json!({}),
    };
    let mut decide = |_: &str, _: &[WorkspaceObservation]| action.clone();
    let prompt_calls = Cell::new(0);
    let mut prompt = |_: Uuid, _: Uuid, _: &super::super::WorkspaceAction| {
        prompt_calls.set(prompt_calls.get() + 1);
        Ok(true)
    };
    let mut gate = ActionPermissionGate::new(PermissionMode::Ask, true, Some(&mut prompt));

    let result = run_goal_turn_with_budget_and_extensions_and_gate(
        &mut session,
        task_id,
        turn_id,
        "goal",
        1,
        &mut decide,
        Some(&extensions),
        Some(&mut gate),
    );

    assert!(matches!(
        result,
        Err(GoalTurnError::PermissionPromptUnavailable {
            action: "registered extension"
        })
    ));
    assert_eq!(prompt_calls.get(), 0);
}

#[test]
fn unregistered_extension_is_denied_without_prompting_or_dispatching() {
    let (mut session, _workspace, task_id, turn_id) = running_turn();
    let extensions = TurnExtensions {
        registry: &[],
        context: extension_context(task_id),
    };
    let action = super::super::WorkspaceAction::Extension {
        name: "unknown_tool".to_owned(),
        arguments: json!({}),
    };
    let mut decide = |_: &str, _: &[WorkspaceObservation]| action.clone();
    let prompt_calls = Cell::new(0);
    let mut prompt = |_: Uuid, _: Uuid, _: &super::super::WorkspaceAction| {
        prompt_calls.set(prompt_calls.get() + 1);
        Ok(true)
    };
    let mut gate = ActionPermissionGate::new(PermissionMode::Ask, true, Some(&mut prompt));

    let result = run_goal_turn_with_budget_and_extensions_and_gate(
        &mut session,
        task_id,
        turn_id,
        "goal",
        1,
        &mut decide,
        Some(&extensions),
        Some(&mut gate),
    );

    assert!(matches!(
        result,
        Err(GoalTurnError::PermissionPromptUnavailable {
            action: "registered extension"
        })
    ));
    assert_eq!(prompt_calls.get(), 0);
}

#[test]
fn unconfigured_fixed_process_is_unavailable_before_prompt_or_b4_dispatch() {
    let (mut session, _workspace, task_id, turn_id) = running_turn();
    let action = super::super::WorkspaceAction::OfflineCargoTest { test_filter: None };
    let mut decide = |_: &str, _: &[WorkspaceObservation]| action.clone();
    let prompt_calls = Cell::new(0);
    let mut prompt = |_: Uuid, _: Uuid, _: &super::super::WorkspaceAction| {
        prompt_calls.set(prompt_calls.get() + 1);
        Ok(true)
    };
    let mut gate = ActionPermissionGate::new(PermissionMode::RiskBased, false, Some(&mut prompt));

    let result = run_goal_turn_with_budget_and_permission_gate(
        &mut session,
        task_id,
        turn_id,
        "goal",
        1,
        &mut decide,
        &mut gate,
    );

    assert!(matches!(
        result,
        Err(GoalTurnError::PermissionUnavailable {
            action: "offline_cargo_test"
        })
    ));
    assert_eq!(prompt_calls.get(), 0);
}

#[test]
fn exec_command_without_host_selected_full_access_is_unavailable() {
    let (mut session, _workspace, task_id, turn_id) = running_turn();
    let request = crate::tools::process::HostProcessRequest::new_shell(
        "true".into(),
        Some("/tmp".into()),
        Some("/bin/sh".into()),
        Some(false),
    )
    .expect("shell request");
    let action = super::super::WorkspaceAction::ExecCommand { request };
    let mut decide = |_: &str, _: &[WorkspaceObservation]| action.clone();
    let mut gate = ActionPermissionGate::with_execution_policy(
        TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest),
        false,
        None,
    );

    let result = run_goal_turn_with_budget_and_permission_gate(
        &mut session,
        task_id,
        turn_id,
        "goal",
        1,
        &mut decide,
        &mut gate,
    );

    assert!(matches!(
        result,
        Err(GoalTurnError::PermissionUnavailable {
            action: "exec_command"
        })
    ));
}

#[test]
fn shell_command_uses_host_selected_full_access_and_task_session() {
    let (mut session, workspace, task_id, turn_id) = running_turn();
    session
        .set_task_execution_policy(
            task_id,
            TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest),
        )
        .expect("host-selected Full Access mode");
    let request = crate::tools::process::HostProcessRequest::new_shell(
        "printf 'task-shell:%s' 'confirmed'".into(),
        None,
        Some("/bin/sh".into()),
        Some(false),
    )
    .expect("valid shell request");
    let action = super::super::WorkspaceAction::ExecCommand { request };
    let mut decide = |_: &str, _: &[WorkspaceObservation]| action.clone();
    let mut gate = ActionPermissionGate::with_execution_policy(
        TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest),
        false,
        None,
    );

    let result = run_goal_turn_with_budget_and_permission_gate(
        &mut session,
        task_id,
        turn_id,
        "Run a confirmed shell command",
        1,
        &mut decide,
        &mut gate,
    )
    .expect("the confirmed shell action completes");
    let process = result
        .observations()
        .iter()
        .find_map(|observation| match observation {
            WorkspaceObservation::ProcessFinished { result } => Some(result),
            _ => None,
        })
        .expect("shell process result");

    assert_eq!(process.outcome, crate::ProcessOutcome::Exited(0));
    assert_eq!(process.stdout, "task-shell:confirmed");
    assert!(process.cleanup_confirmed, "{process:?}");
    assert!(process.succeeded());
    assert!(workspace.path().is_dir());
}

#[cfg(unix)]
#[test]
fn retained_turn_completion_settles_yielded_process_before_next_plan() {
    use std::time::Duration;
    let (mut session, workspace, task_id, turn_id) = running_turn();
    session.close_processes_on_retained_turn_end();
    let policy = TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest);
    session
        .set_task_execution_policy(task_id, policy.clone())
        .unwrap();
    let request = crate::tools::process::HostProcessRequest::new_shell(
        "printf 'begin'; sleep 2; printf late > delayed-effect.txt".into(),
        None,
        Some("/bin/sh".into()),
        Some(false),
    )
    .unwrap()
    .with_yield_time_ms(250);
    let mut yielded = None;
    let mut decide = |_: &str, observations: &[WorkspaceObservation]| {
        if observations.is_empty() {
            WorkspaceAction::ExecCommand {
                request: request.clone(),
            }
        } else {
            let WorkspaceObservation::ProcessFinished { result } = &observations[0] else {
                panic!("expected yielded process")
            };
            assert_eq!(result.outcome, crate::ProcessOutcome::Running);
            yielded = result.session_id;
            WorkspaceAction::Complete {
                result: "premature success".into(),
            }
        }
    };
    let mut gate = ActionPermissionGate::with_execution_policy(policy, false, None);
    let result = run_goal_turn_with_budget_and_permission_gate(
        &mut session,
        task_id,
        turn_id,
        "yield then complete",
        3,
        &mut decide,
        &mut gate,
    )
    .unwrap();
    let process_id = yielded.expect("actual yielded process");
    assert_eq!(result.stop_reason(), GoalTurnStopReason::ActionFailed);
    let WorkspaceObservation::ProcessFinished { result: cleanup } = &result.observations()[1]
    else {
        panic!("expected terminal cleanup evidence")
    };
    assert_eq!(cleanup.outcome, crate::ProcessOutcome::Cancelled);
    assert!(cleanup.cleanup_confirmed, "{cleanup:?}");
    assert!(!session.retained_process_cleanup_pending());
    assert!(!session.process_session_is_authorized(task_id, turn_id, process_id));
    session
        .get_task_mut(task_id)
        .unwrap()
        .transition(TaskState::Failed)
        .unwrap();
    let next = session.create_task("next Plan").id();
    let task = session.get_task_mut(next).unwrap();
    task.transition(TaskState::Running).unwrap();
    let next_turn = task.create_turn().unwrap();
    task.transition_turn(next_turn, TurnState::Running).unwrap();
    session
        .set_task_execution_policy(next, TaskExecutionPolicy::default())
        .unwrap();
    assert!(!session.process_session_is_authorized(next, next_turn, process_id));
    let denied = session
        .write_stdin(next, next_turn, process_id, "unexpected", 250, None)
        .unwrap();
    assert_eq!(denied.outcome, crate::ProcessOutcome::Denied);
    std::thread::sleep(Duration::from_secs(2));
    assert!(!workspace.path().join("delayed-effect.txt").exists());
}

#[cfg(unix)]
#[test]
fn retained_turn_completion_collects_naturally_exited_process_output() {
    use std::time::Duration;
    let (mut session, _workspace, task_id, turn_id) = running_turn();
    session.close_processes_on_retained_turn_end();
    let policy = TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest);
    session
        .set_task_execution_policy(task_id, policy.clone())
        .unwrap();
    let request = crate::tools::process::HostProcessRequest::new_shell(
        "printf 'begin'; sleep 0.6; printf 'retained-tail'".into(),
        None,
        Some("/bin/sh".into()),
        Some(false),
    )
    .unwrap()
    .with_yield_time_ms(250);
    let mut decide = |_: &str, observations: &[WorkspaceObservation]| {
        if observations.is_empty() {
            WorkspaceAction::ExecCommand {
                request: request.clone(),
            }
        } else {
            let WorkspaceObservation::ProcessFinished { result } = &observations[0] else {
                panic!("expected yielded process")
            };
            assert_eq!(result.outcome, crate::ProcessOutcome::Running);
            std::thread::sleep(Duration::from_millis(800));
            WorkspaceAction::Complete {
                result: "process completed".into(),
            }
        }
    };
    let mut gate = ActionPermissionGate::with_execution_policy(policy, false, None);
    let result = run_goal_turn_with_budget_and_permission_gate(
        &mut session,
        task_id,
        turn_id,
        "yield then naturally exit",
        3,
        &mut decide,
        &mut gate,
    )
    .unwrap();
    assert_eq!(result.stop_reason(), GoalTurnStopReason::Completed);
    let WorkspaceObservation::ProcessFinished { result: cleanup } = &result.observations()[1]
    else {
        panic!("expected retained final process output")
    };
    assert_eq!(cleanup.outcome, crate::ProcessOutcome::Exited(0));
    assert!(cleanup.cleanup_confirmed, "{cleanup:?}");
    assert_eq!(cleanup.stdout, "retained-tail");
    assert!(!session.retained_process_cleanup_pending());
}

#[test]
fn untrusted_shell_command_requires_approval_and_never_uses_a_host_bypass() {
    use crate::tools::permission_policy::{
        ApprovalPolicy, NetworkPolicy, ProcessResourcePolicy, SandboxMode, TaskExecutionPolicy,
    };

    let (mut session, workspace, task_id, turn_id) = running_turn();
    let policy = TaskExecutionPolicy {
        approval: ApprovalPolicy::UnlessTrusted,
        sandbox: SandboxMode::WorkspaceWrite,
        windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
        windows_mxc_allowed: true,
        network: NetworkPolicy::Restricted,
        resources: ProcessResourcePolicy::ReferenceDefaults,
    };
    session
        .set_task_execution_policy(task_id, policy.clone())
        .expect("untrusted policy");
    let request = crate::tools::process::HostProcessRequest::new_shell(
        "touch must-not-exist".into(),
        None,
        None,
        None,
    )
    .expect("valid shell request");
    let action = super::super::WorkspaceAction::ExecCommand { request };
    let mut decide = |_: &str, _: &[WorkspaceObservation]| action.clone();
    let prompt_calls = Cell::new(0);
    let mut prompt = |_: Uuid, _: Uuid, _: &WorkspaceAction| {
        prompt_calls.set(prompt_calls.get() + 1);
        Ok(false)
    };
    let mut gate = ActionPermissionGate::with_execution_policy(policy, false, Some(&mut prompt));

    let result = run_goal_turn_with_budget_and_permission_gate(
        &mut session,
        task_id,
        turn_id,
        "Do not execute host shell commands in Ask mode",
        1,
        &mut decide,
        &mut gate,
    );

    assert!(matches!(
        result,
        Err(GoalTurnError::PermissionDenied {
            action: "exec_command"
        })
    ));
    assert_eq!(prompt_calls.get(), 1);
    assert!(!workspace.path().join("must-not-exist").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn full_access_cancellation_stops_the_turn_after_reaping_the_host_process() {
    use std::fs;
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::{Duration, Instant};

    let directory = tempfile::tempdir().expect("host fixture directory");
    let descendant_file = directory.path().join("descendant.pid");
    let script = format!("sleep 30 & echo $! > '{}'; wait", descendant_file.display());
    let request = crate::tools::process::HostProcessRequest::new_shell(
        script,
        Some(directory.path().to_string_lossy().into_owned()),
        Some("/bin/sh".into()),
        Some(false),
    )
    .expect("shell request");
    let (mut session, _workspace, task_id, turn_id) = running_turn();
    session
        .set_task_execution_policy(
            task_id,
            TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest),
        )
        .expect("host-selected Full Access mode");
    let cancellation = session
        .task_cancellation_flag(task_id)
        .expect("task cancellation flag");
    let trigger_path = descendant_file.clone();
    let trigger = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !trigger_path.exists() {
            thread::sleep(Duration::from_millis(10));
        }
        cancellation.store(true, Ordering::SeqCst);
    });

    let action = crate::harness::execution::WorkspaceAction::ExecCommand { request };
    let mut decisions = 0;
    let mut decide = |_: &str, _: &[WorkspaceObservation]| {
        decisions += 1;
        action.clone()
    };
    let mut gate = ActionPermissionGate::with_execution_policy(
        TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest),
        false,
        None,
    );
    let result = run_goal_turn_with_budget_and_permission_gate(
        &mut session,
        task_id,
        turn_id,
        "cancel during host execution",
        3,
        &mut decide,
        &mut gate,
    )
    .expect("cancelled turn result");
    trigger.join().expect("cancellation trigger");

    assert_eq!(
        decisions, 1,
        "the model must not be asked for another action"
    );
    assert_eq!(
        result.stop_reason(),
        crate::contracts::goal_turn::GoalTurnStopReason::Cancelled
    );
    assert_eq!(
        session.get_task(task_id).expect("task").state(),
        TaskState::Cancelled
    );
    let process = result
        .observations()
        .iter()
        .find_map(|observation| match observation {
            WorkspaceObservation::ProcessFinished { result } => Some(result),
            _ => None,
        })
        .expect("host cancellation evidence");
    assert_eq!(process.outcome, crate::ProcessOutcome::Cancelled);
    assert!(process.cleanup_confirmed || process.recovery_hold);
    assert!(fs::read_to_string(descendant_file).is_ok());
}

#[test]
fn impact_checked_correction_cannot_skip_the_permission_gate() {
    let (mut session, _workspace, task_id, turn_id) = running_turn();
    let plan = WorkspacePlan::try_from_actions(
        vec![super::super::WorkspaceAction::ReadFile {
            path: "Cargo.toml".into(),
        }],
        1,
    )
    .expect("registered plan operation");
    let checked = checked_plan(&session, task_id, turn_id, plan);
    let process_action = super::super::WorkspaceAction::OfflineCargoTest { test_filter: None };
    let correction = checked_plan(
        &session,
        task_id,
        turn_id,
        WorkspacePlan::try_from_actions(vec![process_action.clone()], 1)
            .expect("registered correction operation"),
    );
    let mut control = |_: &str, _: &[WorkspaceObservation]| -> super::super::WorkspaceAction {
        super::super::WorkspaceAction::Complete {
            result: "initial plan completed".to_owned(),
        }
    };
    let required_checks = [crate::harness::verification::RequiredCompletionCheck {
        id: "independent_check".to_owned(),
        description: "the independent check passes".to_owned(),
    }];
    let prompt_calls = Cell::new(0);
    let mut prompt = |seen_task, seen_turn, seen_action: &super::super::WorkspaceAction| {
        prompt_calls.set(prompt_calls.get() + 1);
        assert_eq!(seen_task, task_id);
        assert_ne!(seen_turn, turn_id);
        assert_eq!(seen_action, &process_action);
        Ok(false)
    };
    let mut gate = ActionPermissionGate::new(PermissionMode::Ask, true, Some(&mut prompt));

    let result = run_goal_turn_with_impact_checked_completion_correction_and_permission_gate(
        &mut session,
        task_id,
        turn_id,
        "goal",
        7,
        Some(Ok(checked)),
        &required_checks,
        |_, _| {
            vec![crate::harness::verification::CompletionCheckEvidence {
                check_id: "independent_check".to_owned(),
                status: crate::harness::verification::CompletionCheckEvidenceStatus::Failed,
                source:
                    crate::harness::verification::CompletionEvidenceSource::DeterministicLocalCheck,
                summary: "the independent check failed".to_owned(),
            }]
        },
        |_, _, _, _, _, _, _, _, _| Ok::<_, WorkspacePlanError>(correction.clone()),
        &mut control,
        &mut gate,
    );

    assert!(
        matches!(
            &result,
            Err(CompletionCorrectionError::Execution(
                GoalTurnError::PermissionDenied {
                    action: "offline_cargo_test"
                }
            ))
        ),
        "expected the permission gate to deny offline cargo test, got {result:?}"
    );
    assert_eq!(prompt_calls.get(), 1);
}

#[cfg(unix)]
#[test]
fn session_background_uses_fresh_exact_current_turn_authorization() {
    let (mut session, workspace, task_id, turn_id) = running_turn();
    session.close_processes_on_retained_turn_end();
    let policy = TaskExecutionPolicy::danger_full_access(ApprovalPolicy::UnlessTrusted);
    assert!(session
        .prepare_retained_background_access(policy.clone(), true)
        .unwrap()
        .is_empty());
    session
        .set_task_execution_policy(task_id, policy.clone())
        .unwrap();
    let request = crate::tools::process::HostProcessRequest::new_shell(
        "printf 'ready'; IFS= read -r value; printf 'accepted:%s' \"$value\"".into(),
        None,
        Some("/bin/sh".into()),
        Some(false),
    )
    .unwrap()
    .with_yield_time_ms(250);
    let mut yielded = None;
    let mut decide = |_: &str, observations: &[WorkspaceObservation]| {
        if observations.is_empty() {
            WorkspaceAction::ExecCommand {
                request: request.clone(),
            }
        } else {
            let WorkspaceObservation::ProcessFinished { result } = &observations[0] else {
                panic!("expected actual background process");
            };
            assert_eq!(result.outcome, crate::ProcessOutcome::Running);
            yielded = result.session_id;
            WorkspaceAction::Complete {
                result: "started background process".into(),
            }
        }
    };
    let mut approval = |_: Uuid, _: Uuid, _: &WorkspaceAction| Ok(true);
    let mut gate =
        ActionPermissionGate::with_execution_policy(policy.clone(), false, Some(&mut approval));
    let result = run_goal_turn_with_budget_and_permission_gate(
        &mut session,
        task_id,
        turn_id,
        "start background",
        3,
        &mut decide,
        &mut gate,
    )
    .unwrap();
    let id = yielded.expect("actual process ID");
    assert_eq!(result.stop_reason(), GoalTurnStopReason::Completed);
    assert_eq!(result.observations().len(), 1);
    session
        .get_task_mut(task_id)
        .unwrap()
        .transition(TaskState::Succeeded)
        .unwrap();
    let entries = session.retained_background_entries().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].process_id, id);
    assert_eq!(entries[0].owner.task_id, task_id);
    assert_eq!(entries[0].owner.turn_id, turn_id);
    assert!(!entries[0].exited);
    assert!(!session.retained_process_cleanup_pending());
    assert!(matches!(
        session.export_checkpoint(),
        Err(crate::task_lifecycle::TaskSessionCheckpointError::ProcessCleanupPending)
    ));
    let mut saved = Vec::new();
    session.export_chat_checkpoint(&mut saved).unwrap();
    let captured = crate::tools::capture_workspace_root_at(workspace.path()).unwrap();
    let restored =
        TaskSession::restore_chat_checkpoint(std::io::Cursor::new(saved), &captured).unwrap();
    assert!(restored.retained_process_cleanup_pending());
    assert!(
        restored.retained_background_entries().unwrap().is_empty(),
        "native handles are never restored"
    );
    assert!(restored.unresolved_retained_process_lifetime());
    assert!(session
        .prepare_retained_background_access(policy.clone(), true)
        .unwrap()
        .is_empty());

    let next = session.create_task("collect background").id();
    let task = session.get_task_mut(next).unwrap();
    task.transition(TaskState::Running).unwrap();
    let next_turn = task.create_turn().unwrap();
    task.transition_turn(next_turn, TurnState::Running).unwrap();
    session
        .set_task_execution_policy(next, policy.clone())
        .unwrap();
    assert!(!session.process_session_is_authorized(next, next_turn, id));
    assert!(session.background_interaction_available(next, next_turn, id));
    let oversized = "é".repeat(4_001);
    assert_eq!(
        session.authorize_background_interaction_once(next, next_turn, id, &oversized, 250, None),
        Err("chars must not exceed 8000 bytes")
    );
    assert_eq!(
        session
            .write_stdin(next, next_turn, id, &oversized, 250, None)
            .unwrap()
            .outcome,
        crate::ProcessOutcome::Denied
    );
    assert_eq!(
        session
            .write_stdin(next, next_turn, id, "forbidden\n", 250, None)
            .unwrap()
            .outcome,
        crate::ProcessOutcome::Denied
    );
    session
        .authorize_background_interaction_once(next, next_turn, id, "approved\n", 250, None)
        .unwrap();
    assert_eq!(
        session
            .write_stdin(next, next_turn, id, "different\n", 250, None)
            .unwrap()
            .outcome,
        crate::ProcessOutcome::Denied
    );
    assert_eq!(
        session
            .write_stdin(next, next_turn, id, "approved\n", 250, None)
            .unwrap()
            .outcome,
        crate::ProcessOutcome::Denied,
        "a mismatched request consumes the one-use host grant"
    );
    let mut prompt_count = 0;
    let mut approval = |task: Uuid, turn: Uuid, action: &WorkspaceAction| {
        assert_eq!((task, turn), (next, next_turn));
        assert!(
            matches!(action, WorkspaceAction::WriteStdin { session_id, chars, .. } if *session_id == id && chars == "approved\n")
        );
        prompt_count += 1;
        Ok(true)
    };
    let mut gate =
        ActionPermissionGate::with_execution_policy(policy.clone(), false, Some(&mut approval));
    let mut decide = |_: &str, observations: &[WorkspaceObservation]| {
        if observations.is_empty() {
            WorkspaceAction::WriteStdin {
                session_id: id,
                chars: "approved\n".into(),
                yield_time_ms: 1000,
                max_output_tokens: None,
            }
        } else {
            WorkspaceAction::Complete {
                result: "collected background".into(),
            }
        }
    };
    let result = run_goal_turn_with_budget_and_permission_gate(
        &mut session,
        next,
        next_turn,
        "collect background",
        3,
        &mut decide,
        &mut gate,
    )
    .unwrap();
    assert_eq!(prompt_count, 1);
    assert_eq!(result.stop_reason(), GoalTurnStopReason::Completed);
    let WorkspaceObservation::ProcessFinished { result: terminal } = &result.observations()[0]
    else {
        panic!("expected retained terminal result");
    };
    assert_eq!(terminal.outcome, crate::ProcessOutcome::Exited(0));
    assert!(terminal.cleanup_confirmed, "{terminal:?}");
    assert_eq!(terminal.stdout, "accepted:approved");
    assert!(session.retained_background_entries().unwrap().is_empty());
    assert!(!session.retained_process_cleanup_pending());
}

#[cfg(unix)]
#[test]
fn incompatible_plan_selection_closes_background_before_admission() {
    use std::time::Duration;
    let (mut session, workspace, task_id, turn_id) = running_turn();
    session.close_processes_on_retained_turn_end();
    let policy = TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest);
    session
        .prepare_retained_background_access(policy.clone(), true)
        .unwrap();
    session
        .set_task_execution_policy(task_id, policy.clone())
        .unwrap();
    let request = crate::tools::process::HostProcessRequest::new_shell(
        "printf 'ready'; sleep 3; printf late > background-plan-effect.txt".into(),
        None,
        Some("/bin/sh".into()),
        Some(false),
    )
    .unwrap()
    .with_yield_time_ms(250);
    let mut decide = |_: &str, observations: &[WorkspaceObservation]| {
        if observations.is_empty() {
            WorkspaceAction::ExecCommand {
                request: request.clone(),
            }
        } else {
            let WorkspaceObservation::ProcessFinished { result } = &observations[0] else {
                panic!("expected actual background process");
            };
            assert_eq!(result.outcome, crate::ProcessOutcome::Running);
            WorkspaceAction::Complete {
                result: "background running".into(),
            }
        }
    };
    let mut gate = ActionPermissionGate::with_execution_policy(policy, false, None);
    let result = run_goal_turn_with_budget_and_permission_gate(
        &mut session,
        task_id,
        turn_id,
        "background for plan boundary",
        3,
        &mut decide,
        &mut gate,
    )
    .unwrap();
    assert_eq!(result.stop_reason(), GoalTurnStopReason::Completed);
    session
        .get_task_mut(task_id)
        .unwrap()
        .transition(TaskState::Succeeded)
        .unwrap();
    assert_eq!(session.retained_background_entries().unwrap().len(), 1);
    let closed = session
        .prepare_retained_background_access(TaskExecutionPolicy::default(), false)
        .unwrap();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].outcome, crate::ProcessOutcome::Cancelled);
    assert!(closed[0].cleanup_confirmed, "{:?}", closed[0]);
    assert!(session.retained_background_entries().unwrap().is_empty());
    assert!(!session.retained_process_cleanup_pending());
    std::thread::sleep(Duration::from_secs(3));
    assert!(!workspace.path().join("background-plan-effect.txt").exists());
}

#[cfg(unix)]
#[test]
fn two_background_processes_settle_independently_without_releasing_other_mutation_lease() {
    use std::path::Path;
    let (mut session, workspace, first_task, first_turn) = running_turn();
    session.close_processes_on_retained_turn_end();
    let policy = TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest);
    session
        .prepare_retained_background_access(policy.clone(), true)
        .unwrap();

    fn next_turn(session: &mut TaskSession, goal: &str) -> (Uuid, Uuid) {
        let task_id = session.create_task(goal).id();
        let task = session.get_task_mut(task_id).unwrap();
        task.transition(TaskState::Running).unwrap();
        let turn_id = task.create_turn().unwrap();
        task.transition_turn(turn_id, TurnState::Running).unwrap();
        (task_id, turn_id)
    }

    let mut ids = Vec::new();
    let mut current = (first_task, first_turn);
    for index in 0..2 {
        if index > 0 {
            assert!(session
                .prepare_retained_background_access(policy.clone(), true)
                .unwrap()
                .is_empty());
            current = next_turn(&mut session, "second process");
        }
        let (task_id, turn_id) = current;
        session
            .set_task_execution_policy(task_id, policy.clone())
            .unwrap();
        let request = crate::tools::process::HostProcessRequest::new_shell(
            format!(
                "printf 'ready:{index}'; IFS= read -r line; printf 'done:{index}:%s' \"$line\""
            ),
            None,
            Some("/bin/sh".into()),
            Some(false),
        )
        .unwrap()
        .with_yield_time_ms(250);
        let mut decide = |_: &str, observations: &[WorkspaceObservation]| {
            if observations.is_empty() {
                WorkspaceAction::ExecCommand {
                    request: request.clone(),
                }
            } else {
                let WorkspaceObservation::ProcessFinished { result } = &observations[0] else {
                    panic!("expected actual yielded process");
                };
                assert_eq!(result.outcome, crate::ProcessOutcome::Running);
                ids.push(result.session_id.unwrap());
                WorkspaceAction::Complete {
                    result: "background started".into(),
                }
            }
        };
        let mut approval = |_: Uuid, _: Uuid, _: &WorkspaceAction| Ok(true);
        let mut gate =
            ActionPermissionGate::with_execution_policy(policy.clone(), false, Some(&mut approval));
        let result = run_goal_turn_with_budget_and_permission_gate(
            &mut session,
            task_id,
            turn_id,
            "start",
            3,
            &mut decide,
            &mut gate,
        )
        .unwrap();
        assert_eq!(result.stop_reason(), GoalTurnStopReason::Completed);
        session
            .get_task_mut(task_id)
            .unwrap()
            .transition(TaskState::Succeeded)
            .unwrap();
    }
    assert_ne!(ids[0], ids[1]);
    assert_eq!(session.retained_background_entries().unwrap().len(), 2);
    assert!(session
        .prepare_retained_background_access(policy.clone(), true)
        .unwrap()
        .is_empty());
    let (task_id, turn_id) = next_turn(&mut session, "collect first");
    session
        .set_task_execution_policy(task_id, policy.clone())
        .unwrap();

    // The first process's successful result must not be relabeled unknown
    // solely because a different process still owns its workspace lease.
    let mut approval = |_: Uuid, _: Uuid, _: &WorkspaceAction| Ok(true);
    let mut gate =
        ActionPermissionGate::with_execution_policy(policy.clone(), false, Some(&mut approval));
    let mut decide = |_: &str, observations: &[WorkspaceObservation]| {
        if observations.is_empty() {
            WorkspaceAction::WriteStdin {
                session_id: ids[0],
                chars: "first\n".into(),
                yield_time_ms: 1000,
                max_output_tokens: None,
            }
        } else {
            WorkspaceAction::Complete {
                result: "first collected".into(),
            }
        }
    };
    let result = run_goal_turn_with_budget_and_permission_gate(
        &mut session,
        task_id,
        turn_id,
        "collect first",
        3,
        &mut decide,
        &mut gate,
    )
    .unwrap();
    let WorkspaceObservation::ProcessFinished { result: terminal } = &result.observations()[0]
    else {
        panic!("expected first terminal result");
    };
    assert_eq!(terminal.outcome, crate::ProcessOutcome::Exited(0));
    assert!(terminal.cleanup_confirmed);
    assert!(!terminal.recovery_hold);
    assert_eq!(terminal.stdout, "done:0:first");
    let remaining = session.retained_background_entries().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].process_id, ids[1]);
    assert!(!remaining[0].exited);
    assert!(!session.retained_process_cleanup_pending());
    session
        .get_task_mut(task_id)
        .unwrap()
        .transition(TaskState::Succeeded)
        .unwrap();

    let (task_id, turn_id) = next_turn(&mut session, "managed write fenced");
    assert!(session
        .create_workspace_file(
            task_id,
            turn_id,
            Path::new("independent.txt"),
            "must not write"
        )
        .is_err());
    assert!(!workspace.path().join("independent.txt").exists());

    let closed = session.close_retained_background(Some(ids[1])).unwrap();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].outcome, crate::ProcessOutcome::Cancelled);
    assert!(closed[0].cleanup_confirmed);
    assert!(!closed[0].recovery_hold);
    assert!(session.retained_background_entries().unwrap().is_empty());
    assert!(!session.retained_process_cleanup_pending());
    session
        .create_workspace_file(
            task_id,
            turn_id,
            Path::new("independent.txt"),
            "verified write",
        )
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(workspace.path().join("independent.txt")).unwrap(),
        "verified write"
    );
}

#[cfg(unix)]
#[test]
fn matched_background_baseline_authorizes_on_request_and_never_without_extra_prompt() {
    for approval_mode in [ApprovalPolicy::OnRequest, ApprovalPolicy::Never] {
        let (mut session, workspace, task_id, turn_id) = running_turn();
        session.close_processes_on_retained_turn_end();
        let policy = TaskExecutionPolicy::danger_full_access(approval_mode);
        session
            .prepare_retained_background_access(policy.clone(), true)
            .unwrap();
        session
            .set_task_execution_policy(task_id, policy.clone())
            .unwrap();
        let request = crate::tools::process::HostProcessRequest::new(
            "cat".into(),
            Vec::new(),
            workspace.path().display().to_string(),
        )
        .unwrap()
        .with_yield_time_ms(250);
        let mut id = None;
        let mut decide = |_: &str, observations: &[WorkspaceObservation]| {
            if observations.is_empty() {
                WorkspaceAction::ExecCommand {
                    request: request.clone(),
                }
            } else {
                let WorkspaceObservation::ProcessFinished { result } = &observations[0] else {
                    panic!("expected yielded process");
                };
                assert_eq!(result.outcome, crate::ProcessOutcome::Running);
                id = result.session_id;
                WorkspaceAction::Complete {
                    result: "ordinary cat background".into(),
                }
            }
        };
        let mut unexpected_prompt = |_: Uuid, _: Uuid, _: &WorkspaceAction| -> Result<bool, ()> {
            panic!("ordinary matching baseline must not require extra approval");
        };
        let mut gate = ActionPermissionGate::with_execution_policy(
            policy.clone(),
            false,
            Some(&mut unexpected_prompt),
        );
        let result = run_goal_turn_with_budget_and_permission_gate(
            &mut session,
            task_id,
            turn_id,
            "start ordinary background",
            3,
            &mut decide,
            &mut gate,
        )
        .unwrap();
        assert_eq!(
            result.stop_reason(),
            GoalTurnStopReason::Completed,
            "{approval_mode:?}"
        );
        let id = id.unwrap();
        session
            .get_task_mut(task_id)
            .unwrap()
            .transition(TaskState::Succeeded)
            .unwrap();
        assert!(session
            .prepare_retained_background_access(policy.clone(), true)
            .unwrap()
            .is_empty());
        let next = session.create_task("new interaction").id();
        let task = session.get_task_mut(next).unwrap();
        task.transition(TaskState::Running).unwrap();
        let next_turn = task.create_turn().unwrap();
        task.transition_turn(next_turn, TurnState::Running).unwrap();
        session
            .set_task_execution_policy(next, policy.clone())
            .unwrap();
        assert_eq!(
            session
                .write_stdin(next, next_turn, id, "must-not-write\n", 250, None)
                .unwrap()
                .outcome,
            crate::ProcessOutcome::Denied
        );
        let mut decide = |_: &str, observations: &[WorkspaceObservation]| {
            if observations.is_empty() {
                WorkspaceAction::WriteStdin {
                    session_id: id,
                    chars: "baseline-fresh\n".into(),
                    yield_time_ms: 250,
                    max_output_tokens: None,
                }
            } else {
                WorkspaceAction::Complete {
                    result: "ordinary input authorized".into(),
                }
            }
        };
        let mut gate = ActionPermissionGate::with_execution_policy(
            policy,
            false,
            Some(&mut unexpected_prompt),
        );
        let result = run_goal_turn_with_budget_and_permission_gate(
            &mut session,
            next,
            next_turn,
            "current baseline interaction",
            3,
            &mut decide,
            &mut gate,
        )
        .unwrap();
        assert_eq!(result.stop_reason(), GoalTurnStopReason::Completed);
        let WorkspaceObservation::ProcessFinished { result: observed } = &result.observations()[0]
        else {
            panic!("expected real input observation");
        };
        assert_eq!(observed.outcome, crate::ProcessOutcome::Running);
        assert_eq!(observed.stdout, "baseline-fresh\n");
        assert_eq!(observed.stdin_write_queued, Some(true));
        session
            .get_task_mut(next)
            .unwrap()
            .transition(TaskState::Succeeded)
            .unwrap();
        let settled = session.close_retained_background(Some(id)).unwrap();
        assert_eq!(settled.len(), 1);
        assert!(settled[0].cleanup_confirmed);
        assert!(!session.retained_process_cleanup_pending());
    }
}
