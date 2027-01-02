//! The bounded goal-turn loop that drives decisions, actions and turn completion.

use super::action::execute_action_with_revision;
use super::summarize_observation_activity;
use super::types::{ActionExecution, TurnCompletionData};
use crate::contracts::goal_turn::{
    workspace_mutation_target, BoundedDecisionSource, DecisionSource, GoalTurnError,
    GoalTurnResult, GoalTurnStopReason, WorkspaceObservation,
};
use crate::task_lifecycle::{
    CorrelatedTurnActivity, TaskSession, TurnActivitySummary, TurnOutcome,
};
use uuid::Uuid;

/// Host-owned interaction callback for one provider-requested agent question.
/// It carries no workspace or permission authority.
pub type AgentQuestionPrompt<'a> = dyn FnMut(
        Uuid,
        Uuid,
        &crate::contracts::goal_turn::AgentQuestionRequest,
    ) -> crate::contracts::goal_turn::AgentQuestionResponse
    + 'a;

#[path = "turn/permission.rs"]
mod permission;
pub(crate) use self::permission::{
    ActionPermissionGate, PermissionPrompt, ProcessInterruptRegistrar,
};

#[path = "turn/bounded_loop.rs"]
mod bounded_loop;
use self::bounded_loop::run_goal_turn_with_budget_and_gate;
mod observer;
pub(crate) use observer::{ToolDispatchObservation, ToolDispatchObserver};

fn process_result_summary(result: &crate::ProcessResult) -> String {
    match result.profile {
        crate::contracts::process_execution::ProcessExecutionProfile::GitStatusV1 => {
            format!("Git status {:?}", result.outcome)
        }
        crate::contracts::process_execution::ProcessExecutionProfile::OfflineCargoTest => {
            format!("offline Cargo {:?}", result.outcome)
        }
        crate::contracts::process_execution::ProcessExecutionProfile::OfflineReadOnlyExecV1 => {
            format!("offline read-only process {:?}", result.outcome)
        }
        crate::contracts::process_execution::ProcessExecutionProfile::IsolatedLoopbackReadOnlyExecV1 => {
            format!("isolated-loopback read-only process {:?}", result.outcome)
        }
        crate::contracts::process_execution::ProcessExecutionProfile::RestrictedEgressReadOnlyExecV1 => {
            format!("managed CONNECT read-only process {:?}", result.outcome)
        }
        crate::contracts::process_execution::ProcessExecutionProfile::OfflineBoundedWorkspaceExecV1 => {
            format!("offline temporary-workspace process {:?}", result.outcome)
        }
        crate::contracts::process_execution::ProcessExecutionProfile::DangerFullAccessExecCommandV1 => {
            format!("danger-full-access command {:?}", result.outcome)
        }
        crate::contracts::process_execution::ProcessExecutionProfile::ExternalSandboxExecCommandV1 => {
            format!("external-sandbox command {:?}", result.outcome)
        }
        crate::contracts::process_execution::ProcessExecutionProfile::SandboxedExecCommandV1 => {
            format!("sandboxed command {:?}", result.outcome)
        }
    }
}

/// Host-owned extension configuration for an existing goal-turn execution.
///
/// A provider may request a name but cannot supply the registry, grant, or
/// capability context. Unregistered names keep the ordinary fail-closed path.
pub struct TurnExtensions<'a> {
    /// Trusted host handlers and their grants; never supplied by the model.
    pub registry: &'a [super::RegisteredExtensionWithArguments<'a, String>],
    /// Trusted capability context for the active task and generation.
    pub context: crate::tools::capability_policy::CapabilityContext,
}

#[allow(clippy::too_many_arguments)] // Keeps both authorization gates visible at the shared dispatch boundary.
fn execute_with_extensions(
    session: &TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    action: &super::WorkspaceAction,
    extensions: Option<&TurnExtensions<'_>>,
    expected_revision: Option<&str>,
    mut permission_gate: Option<&mut ActionPermissionGate<'_>>,
    extension_approval: Option<&mut super::ExtensionApprovalGate<'_>>,
    observed_tool: bool,
    progress: &mut dyn FnMut(crate::streaming::ToolProgressPhase),
    output: Option<&mut dyn crate::ProcessOutputObserver>,
) -> Result<ActionExecution, GoalTurnError> {
    if let (super::WorkspaceAction::Extension { name, arguments }, Some(extensions)) =
        (action, extensions)
    {
        let result = if let Some(approval) = extension_approval {
            super::dispatch::dispatch_observed_extension(
                session,
                task_id,
                turn_id,
                extensions.registry,
                extensions.context,
                approval,
                name,
                arguments,
                progress,
            )
            .map_err(extension_dispatch_error_to_goal_turn)?
        } else {
            return Err(GoalTurnError::PermissionPromptUnavailable {
                action: "registered extension",
            });
        };
        return Ok(ActionExecution::Observation(
            super::WorkspaceObservation::ExtensionCompleted {
                name: name.clone(),
                result,
            },
        ));
    }
    let _process_interrupt_registration =
        if let Some(permission_gate) = permission_gate.as_deref_mut() {
            let native_build_approval = permission_gate.uses_workspace_build_approval(action);
            let mut prompted = false;
            let authorization = permission_gate.authorize_for_dispatch_observed(
                session,
                task_id,
                turn_id,
                action,
                extensions,
                &mut || {
                    prompted = true;
                    progress(crate::streaming::ToolProgressPhase::AwaitingApproval);
                },
            );
            // An observed invocation that actually requested a host decision
            // has already been admitted. Report a denied or interrupted prompt
            // through the normal authoritative turn settlement, as for the
            // original native Build prompt. Unobserved and nonprompt policy
            // denials retain the existing error contract.
            if native_build_approval || (observed_tool && prompted) {
                // The host prompt can wait after the loop's previous cancellation
                // check. Honour an actual cancellation before dispatching a write.
                if session.task_cancellation_requested(task_id) {
                    return Ok(ActionExecution::Cancel);
                }
                match authorization {
                    // Denial or an unavailable response terminates this admitted
                    // turn through normal failure reporting, not an early I/O exit.
                    Err(
                        error @ (GoalTurnError::PermissionDenied { .. }
                        | GoalTurnError::PermissionPromptFailed { .. }),
                    ) => {
                        return Ok(ActionExecution::Failed {
                            observation: WorkspaceObservation::ActionFailed {
                                action: action.clone(),
                                error: error.clone(),
                            },
                            error,
                        });
                    }
                    result => result?,
                }
            } else {
                authorization?
            }
        } else {
            None
        };
    if !matches!(action, super::WorkspaceAction::Extension { .. }) {
        progress(crate::streaming::ToolProgressPhase::Dispatched);
    }
    let owner_wait = permission_gate.and_then(ActionPermissionGate::owner_wait);
    if let Some(output) = output {
        return super::action::execute_action_with_revision_and_output(
            session,
            task_id,
            turn_id,
            action,
            expected_revision,
            owner_wait,
            output,
        );
    }
    execute_action_with_revision(
        session,
        task_id,
        turn_id,
        action,
        expected_revision,
        owner_wait,
    )
}

fn extension_dispatch_error_to_goal_turn(error: super::ExtensionDispatchError) -> GoalTurnError {
    match error {
        super::ExtensionDispatchError::Turn(error) => GoalTurnError::WorkspaceRead(error),
        super::ExtensionDispatchError::ApprovalPromptFailed => {
            GoalTurnError::PermissionPromptFailed {
                action: "registered extension",
            }
        }
        super::ExtensionDispatchError::ApprovalRequired => {
            GoalTurnError::PermissionPromptUnavailable {
                action: "registered extension",
            }
        }
        super::ExtensionDispatchError::AuthorizationUnavailable
        | super::ExtensionDispatchError::InvalidIntent => GoalTurnError::PermissionUnavailable {
            action: "registered extension",
        },
        super::ExtensionDispatchError::TaskMismatch
        | super::ExtensionDispatchError::Bridge(_)
        | super::ExtensionDispatchError::ApprovalDenied
        | super::ExtensionDispatchError::StaleAuthorization
        | super::ExtensionDispatchError::StaleWorkspace
        | super::ExtensionDispatchError::ExpiredApproval
        | super::ExtensionDispatchError::InvalidApproval => GoalTurnError::PermissionDenied {
            action: "registered extension",
        },
    }
}

/// Runs one decision-selected action for an already running, task-owned turn.
///
/// This preserves the original one-action API. Use [`run_goal_turn_with_budget`] when the
/// decision source should receive prior observations and the caller needs to set an action cap.
/// A rejected directory-creation action returns a failed result with its observation; other
/// pre-existing action errors keep their existing `Err` behavior.
pub fn run_goal_turn<D: DecisionSource + ?Sized>(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    goal: &str,
    decision_source: &mut D,
) -> Result<GoalTurnResult, GoalTurnError> {
    run_goal_turn_with_extensions(session, task_id, turn_id, goal, decision_source, None)
}

/// Run the existing single-action turn with optional host-registered tools.
pub fn run_goal_turn_with_extensions<D: DecisionSource + ?Sized>(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    goal: &str,
    decision_source: &mut D,
    extensions: Option<&TurnExtensions<'_>>,
) -> Result<GoalTurnResult, GoalTurnError> {
    run_goal_turn_with_extensions_and_approval(
        session,
        task_id,
        turn_id,
        goal,
        decision_source,
        extensions,
        None,
    )
}

/// Run the existing single-action turn with host-approved registered effects.
pub fn run_goal_turn_with_approved_extensions<D: DecisionSource + ?Sized>(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    goal: &str,
    decision_source: &mut D,
    extensions: &TurnExtensions<'_>,
    approval: &mut super::ExtensionApprovalGate<'_>,
) -> Result<GoalTurnResult, GoalTurnError> {
    run_goal_turn_with_extensions_and_approval(
        session,
        task_id,
        turn_id,
        goal,
        decision_source,
        Some(extensions),
        Some(approval),
    )
}

fn run_goal_turn_with_extensions_and_approval<D: DecisionSource + ?Sized>(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    goal: &str,
    decision_source: &mut D,
    extensions: Option<&TurnExtensions<'_>>,
    extension_approval: Option<&mut super::ExtensionApprovalGate<'_>>,
) -> Result<GoalTurnResult, GoalTurnError> {
    session
        .validate_running_turn(task_id, turn_id)
        .map_err(GoalTurnError::WorkspaceRead)?;

    if session.task_cancellation_requested(task_id) {
        return cancel_turn(session, task_id, turn_id, Vec::new(), Vec::new(), 0);
    }
    let action = decision_source.choose_action(goal);
    if session.task_cancellation_requested(task_id) {
        return cancel_turn(session, task_id, turn_id, Vec::new(), Vec::new(), 1);
    }
    match execute_with_extensions(
        session,
        task_id,
        turn_id,
        &action,
        extensions,
        None,
        None,
        extension_approval,
        false,
        &mut |_| {},
        None,
    )? {
        ActionExecution::Complete(result) => finish_turn(
            session,
            task_id,
            turn_id,
            Vec::new(),
            TurnCompletionData {
                activity: vec![TurnActivitySummary::Completed.into()],
                actions_taken: 1,
                stop_reason: GoalTurnStopReason::Completed,
                outcome: TurnOutcome::Success { result },
            },
        ),
        ActionExecution::Continue => finish_turn(
            session,
            task_id,
            turn_id,
            Vec::new(),
            TurnCompletionData {
                activity: vec![TurnActivitySummary::Continued.into()],
                actions_taken: 1,
                stop_reason: GoalTurnStopReason::Continued,
                outcome: TurnOutcome::Success {
                    result: "continued".to_owned(),
                },
            },
        ),
        ActionExecution::Cancel => {
            cancel_turn(session, task_id, turn_id, Vec::new(), Vec::new(), 1)
        }
        ActionExecution::Observation(observation) => {
            if session.task_cancellation_requested(task_id) {
                return cancel_turn(session, task_id, turn_id, vec![observation], Vec::new(), 1);
            }
            let result = match &observation {
                WorkspaceObservation::ProcessFinished { result } => process_result_summary(result),
                WorkspaceObservation::FileRead { contents, .. } => contents.clone(),
                WorkspaceObservation::FileRangeRead { excerpt, .. } => excerpt.clone(),
                WorkspaceObservation::DirectoryListed { entries, .. } => {
                    format!("listed {} entries", entries.len())
                }
                WorkspaceObservation::DirectoryCreated { .. } => "created directory".to_owned(),
                WorkspaceObservation::TextSearched { locations, .. } => {
                    format!("found {} matching locations", locations.len())
                }
                WorkspaceObservation::TreeTextSearched { locations, .. } => {
                    format!("found {} matching locations", locations.len())
                }
                WorkspaceObservation::FileCreated { bytes_written, .. } => {
                    format!("created file ({bytes_written} bytes)")
                }
                WorkspaceObservation::TextReplaced { bytes_written, .. } => {
                    format!("replaced text ({bytes_written} bytes)")
                }
                WorkspaceObservation::PatchApplied { bytes_written, .. } => {
                    format!("replaced text ({bytes_written} bytes)")
                }
                WorkspaceObservation::ExtensionCompleted { result, .. } => result.clone(),
                WorkspaceObservation::AgentQuestion { response, .. } => match response {
                    crate::contracts::goal_turn::AgentQuestionResponse::Answered(answer) => {
                        answer.clone()
                    }
                    crate::contracts::goal_turn::AgentQuestionResponse::Dismissed => {
                        "agent question dismissed".to_owned()
                    }
                    crate::contracts::goal_turn::AgentQuestionResponse::Unavailable => {
                        "agent question unavailable in this host".to_owned()
                    }
                    crate::contracts::goal_turn::AgentQuestionResponse::Cancelled => {
                        "agent question cancelled".to_owned()
                    }
                },
                WorkspaceObservation::FileCreationFailed { .. }
                | WorkspaceObservation::DirectoryCreationFailed { .. }
                | WorkspaceObservation::TextReplacementFailed { .. }
                | WorkspaceObservation::PatchFailed { .. }
                | WorkspaceObservation::TextSearchFailed { .. }
                | WorkspaceObservation::TreeTextSearchFailed { .. }
                | WorkspaceObservation::ActionFailed { .. } => String::new(),
            };
            let activity = summarize_observation_activity(&observation)
                .into_iter()
                .map(CorrelatedTurnActivity::from)
                .collect();
            finish_turn(
                session,
                task_id,
                turn_id,
                vec![observation],
                TurnCompletionData {
                    activity,
                    actions_taken: 1,
                    stop_reason: GoalTurnStopReason::ActionCompleted,
                    outcome: TurnOutcome::Success { result },
                },
            )
        }
        ActionExecution::Failed { observation, error } => {
            if session.task_cancellation_requested(task_id) {
                let activity = summarize_observation_activity(&observation);
                return cancel_turn(session, task_id, turn_id, vec![observation], activity, 1);
            }
            let detail = error.to_string();
            let activity = summarize_observation_activity(&observation)
                .into_iter()
                .map(CorrelatedTurnActivity::from)
                .collect();
            let returns_failed_result = matches!(
                &observation,
                WorkspaceObservation::DirectoryCreationFailed { .. }
            );
            let result = finish_turn(
                session,
                task_id,
                turn_id,
                vec![observation],
                TurnCompletionData {
                    activity,
                    actions_taken: 1,
                    stop_reason: GoalTurnStopReason::ActionFailed,
                    outcome: TurnOutcome::Failure { detail },
                },
            )?;
            if returns_failed_result {
                Ok(result)
            } else {
                Err(error)
            }
        }
    }
}

/// Runs up to `max_actions` decisions for one already running, task-owned turn.
///
/// Each decision receives the original goal and every earlier observation in order. The action
/// budget counts decisions, including explicit completion. Workspace read/list/search failures
/// are returned in the observations and recorded as the turn's one failure outcome. Ownership
/// and turn-state errors return `Err` without invoking the decision source or changing lifecycle
/// state.
pub fn run_goal_turn_with_budget<D: BoundedDecisionSource + ?Sized>(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    goal: &str,
    max_actions: usize,
    decision_source: &mut D,
) -> Result<GoalTurnResult, GoalTurnError> {
    run_goal_turn_with_budget_and_extensions(
        session,
        task_id,
        turn_id,
        goal,
        max_actions,
        decision_source,
        None,
    )
}

/// Run the bounded turn through the same action dispatcher with host tools.
pub fn run_goal_turn_with_budget_and_extensions<D: BoundedDecisionSource + ?Sized>(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    goal: &str,
    max_actions: usize,
    decision_source: &mut D,
    extensions: Option<&TurnExtensions<'_>>,
) -> Result<GoalTurnResult, GoalTurnError> {
    run_goal_turn_with_budget_and_gate(
        session,
        task_id,
        turn_id,
        goal,
        max_actions,
        decision_source,
        extensions,
        None,
        None,
        None,
        None,
    )
}

/// Run a bounded turn with host-approved registered effects.
#[allow(clippy::too_many_arguments)] // Mirrors the existing bounded-turn inputs while adding the approval gate.
pub fn run_goal_turn_with_budget_and_approved_extensions<D: BoundedDecisionSource + ?Sized>(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    goal: &str,
    max_actions: usize,
    decision_source: &mut D,
    extensions: &TurnExtensions<'_>,
    approval: &mut super::ExtensionApprovalGate<'_>,
) -> Result<GoalTurnResult, GoalTurnError> {
    run_goal_turn_with_budget_and_gate(
        session,
        task_id,
        turn_id,
        goal,
        max_actions,
        decision_source,
        Some(extensions),
        None,
        Some(approval),
        None,
        None,
    )
}

/// Observe registered, host-approved effects through the same execution contract.
///
/// The observer gets metadata only; registry arguments, output, and private
/// diagnostics remain owned by the host. An admission is not permission to run.
#[allow(clippy::too_many_arguments)]
pub fn run_observed_approved_extension_turn<D: BoundedDecisionSource + ?Sized>(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    goal: &str,
    max_actions: usize,
    decision_source: &mut D,
    extensions: &TurnExtensions<'_>,
    approval: &mut super::ExtensionApprovalGate<'_>,
    emit: &mut dyn FnMut(crate::streaming::StreamEvent),
) -> Result<GoalTurnResult, GoalTurnError> {
    run_goal_turn_with_budget_and_gate(
        session,
        task_id,
        turn_id,
        goal,
        max_actions,
        decision_source,
        Some(extensions),
        None,
        Some(approval),
        Some(&mut observer::TurnObservers {
            progress: &mut |item| emit(item.to_event(false)),
            output: None,
        }),
        None,
    )
}

/// Runs a bounded turn with a host-owned permission gate immediately before dispatch.
///
/// Existing turn APIs remain compatibility wrappers without a permission policy. Policy-aware
/// callers must provide this gate for every planned, verified, or correction execution path.
#[cfg(test)]
pub(crate) fn run_goal_turn_with_budget_and_permission_gate<D: BoundedDecisionSource + ?Sized>(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    goal: &str,
    max_actions: usize,
    decision_source: &mut D,
    permission_gate: &mut ActionPermissionGate<'_>,
) -> Result<GoalTurnResult, GoalTurnError> {
    run_goal_turn_with_budget_and_question_prompt(
        session,
        task_id,
        turn_id,
        goal,
        max_actions,
        decision_source,
        permission_gate,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_goal_turn_with_budget_and_question_prompt<D: BoundedDecisionSource + ?Sized>(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    goal: &str,
    max_actions: usize,
    decision_source: &mut D,
    permission_gate: &mut ActionPermissionGate<'_>,
    question_prompt: Option<&mut AgentQuestionPrompt<'_>>,
) -> Result<GoalTurnResult, GoalTurnError> {
    run_goal_turn_with_budget_and_gate(
        session,
        task_id,
        turn_id,
        goal,
        max_actions,
        decision_source,
        None,
        Some(permission_gate),
        None,
        None,
        question_prompt,
    )
}

/// Same authority and execution path as the ordinary bounded turn. The observer
/// receives changes but cannot authorize effects, select tools, or replace results.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_observed_permission_turn<'obs, D: BoundedDecisionSource + ?Sized>(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    goal: &str,
    max_actions: usize,
    decision_source: &mut D,
    permission_gate: &mut ActionPermissionGate<'_>,
    question_prompt: Option<&mut AgentQuestionPrompt<'_>>,
    observer: &'obs mut ToolDispatchObserver<'obs>,
    output: Option<&'obs mut observer::ToolOutputTap<'obs>>,
) -> Result<GoalTurnResult, GoalTurnError> {
    run_goal_turn_with_budget_and_gate(
        session,
        task_id,
        turn_id,
        goal,
        max_actions,
        decision_source,
        None,
        Some(permission_gate),
        None,
        Some(&mut observer::TurnObservers {
            progress: observer,
            output,
        }),
        question_prompt,
    )
}

#[allow(clippy::too_many_arguments)] // Preserves the execution API while adding host-owned extensions and permission.
pub(crate) fn run_goal_turn_with_budget_and_extensions_and_gate<
    D: BoundedDecisionSource + ?Sized,
>(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    goal: &str,
    max_actions: usize,
    decision_source: &mut D,
    extensions: Option<&TurnExtensions<'_>>,
    permission_gate: Option<&mut ActionPermissionGate<'_>>,
) -> Result<GoalTurnResult, GoalTurnError> {
    run_goal_turn_with_budget_and_gate(
        session,
        task_id,
        turn_id,
        goal,
        max_actions,
        decision_source,
        extensions,
        permission_gate,
        None,
        None,
        None,
    )
}

pub(super) fn cancel_turn(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    observations: Vec<WorkspaceObservation>,
    activity: Vec<TurnActivitySummary>,
    actions_taken: usize,
) -> Result<GoalTurnResult, GoalTurnError> {
    let activity = activity
        .into_iter()
        .map(CorrelatedTurnActivity::from)
        .collect();
    cancel_turn_with_correlated_activity(
        session,
        task_id,
        turn_id,
        observations,
        activity,
        actions_taken,
    )
}

/// Collect actual terminal process results before the retained task turn loses
/// its authority. These results remain part of the existing turn observation
/// and metadata record, never a renderer-owned process or replayable grant.
fn settle_retained_turn(
    session: &TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    observations: &mut Vec<WorkspaceObservation>,
    activity: &mut Vec<CorrelatedTurnActivity>,
) -> Result<(bool, usize), GoalTurnError> {
    let results = session
        .settle_retained_turn_processes(task_id, turn_id)
        .map_err(|message| GoalTurnError::UnsupportedAction {
            action: message.to_owned(),
        })?;
    let all_succeeded = results.iter().all(crate::ProcessResult::succeeded);
    let count = results.len();
    for result in results {
        let observation = WorkspaceObservation::ProcessFinished { result };
        activity.extend(
            summarize_observation_activity(&observation)
                .into_iter()
                .map(CorrelatedTurnActivity::from),
        );
        observations.push(observation);
    }
    Ok((all_succeeded, count))
}

pub(super) fn cancel_turn_with_correlated_activity(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    mut observations: Vec<WorkspaceObservation>,
    mut activity: Vec<CorrelatedTurnActivity>,
    actions_taken: usize,
) -> Result<GoalTurnResult, GoalTurnError> {
    let (_, settled_process_observations) =
        settle_retained_turn(session, task_id, turn_id, &mut observations, &mut activity)?;
    activity.push(TurnActivitySummary::Cancelled.into());
    session
        .cancel_turn_with_correlated_activity(task_id, turn_id, &activity)
        .map_err(GoalTurnError::Lifecycle)?;
    let read_result = observations
        .iter()
        .find_map(|observation| match observation {
            WorkspaceObservation::ProcessFinished { .. } => None,
            WorkspaceObservation::FileRead { contents, .. } => Some(contents.clone()),
            WorkspaceObservation::FileRangeRead { excerpt, .. } => Some(excerpt.clone()),
            _ => None,
        })
        .unwrap_or_default();
    Ok(GoalTurnResult {
        task_id,
        turn_id,
        read_result,
        observations,
        settled_process_observations,
        actions_taken,
        stop_reason: GoalTurnStopReason::Cancelled,
        outcome: None,
    })
}

pub(super) fn finish_turn(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    mut observations: Vec<WorkspaceObservation>,
    mut completion: TurnCompletionData,
) -> Result<GoalTurnResult, GoalTurnError> {
    let retain = completion.stop_reason == GoalTurnStopReason::Completed
        && matches!(completion.outcome, TurnOutcome::Success { .. })
        && session
            .retain_completed_turn_processes(task_id, turn_id)
            .map_err(|action| GoalTurnError::UnsupportedAction {
                action: action.to_owned(),
            })?;
    let (all_succeeded, settled_process_observations) = if retain {
        (true, 0)
    } else {
        settle_retained_turn(
            session,
            task_id,
            turn_id,
            &mut observations,
            &mut completion.activity,
        )?
    };
    if !all_succeeded && matches!(completion.outcome, TurnOutcome::Success { .. }) {
        completion.stop_reason = GoalTurnStopReason::ActionFailed;
        for event in &mut completion.activity {
            if matches!(
                event.summary,
                TurnActivitySummary::Completed | TurnActivitySummary::Continued
            ) {
                event.summary = TurnActivitySummary::ActionFailed {
                    action: crate::task_lifecycle::TurnActivityAction::ExecCommand,
                };
            }
        }
        completion.outcome = TurnOutcome::Failure { detail: "task ended before its authorized process completed successfully; terminal process cleanup was attempted".into() };
    }
    session
        .complete_turn_with_correlated_activity(
            task_id,
            turn_id,
            completion.outcome.clone(),
            &completion.activity,
        )
        .map_err(GoalTurnError::Lifecycle)?;
    let read_result = observations
        .iter()
        .find_map(|observation| match observation {
            WorkspaceObservation::ProcessFinished { .. } => None,
            WorkspaceObservation::FileRead { contents, .. } => Some(contents.clone()),
            WorkspaceObservation::FileRangeRead { excerpt, .. } => Some(excerpt.clone()),
            _ => None,
        })
        .unwrap_or_default();
    Ok(GoalTurnResult {
        task_id,
        turn_id,
        read_result,
        observations,
        settled_process_observations,
        actions_taken: completion.actions_taken,
        stop_reason: completion.stop_reason,
        outcome: Some(completion.outcome),
    })
}

#[cfg(test)]
#[path = "turn/extension_tests.rs"]
mod extension_tests;

#[cfg(test)]
#[path = "turn/permission_tests.rs"]
mod permission_tests;

#[cfg(test)]
#[path = "turn/workspace_action_tests.rs"]
mod workspace_action_tests;

#[cfg(test)]
mod process_result_summary_tests {
    use super::process_result_summary;
    use crate::contracts::process_execution::{
        ProcessExecutionProfile, ProcessOutcome, ProcessResult,
    };

    #[test]
    fn process_summaries_name_the_profile_that_produced_the_result() {
        let cargo = ProcessResult::empty(ProcessOutcome::Exited(0));
        assert_eq!(process_result_summary(&cargo), "offline Cargo Exited(0)");

        let mut read_only = ProcessResult::empty(ProcessOutcome::Exited(0));
        read_only.profile = ProcessExecutionProfile::OfflineReadOnlyExecV1;
        assert_eq!(
            process_result_summary(&read_only),
            "offline read-only process Exited(0)"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod offline_read_only_exec_approval_tests {
    use super::{run_goal_turn_with_budget_and_permission_gate, ActionPermissionGate};
    use crate::contracts::goal_turn::{GoalTurnError, WorkspaceAction, WorkspaceObservation};
    use crate::task_lifecycle::{TaskCancellationBinding, TaskSession, TaskState, TurnState};
    use crate::tools::permission_policy::PermissionMode;
    use crate::tools::process::{OfflineReadOnlyExecRequest, SandboxExecutable};
    use crate::{OfflineCargoPolicy, ProcessExecutionProfile, ProcessOutcome, ProcessResult};
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use uuid::Uuid;

    struct TestInterruptRegistration(Arc<AtomicBool>);

    impl Drop for TestInterruptRegistration {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn running_turn(workspace: &Path) -> (TaskSession, Uuid, Uuid) {
        let mut session = TaskSession::new_in_workspace(workspace).expect("workspace session");
        let task_id = session.create_task("direct argv approval").id();
        let task = session.get_task_mut(task_id).expect("task");
        task.transition(TaskState::Running).expect("running task");
        let turn_id = task.create_turn().expect("turn");
        task.transition_turn(turn_id, TurnState::Running)
            .expect("running turn");
        (session, task_id, turn_id)
    }

    fn policy(toolchain: &Path) -> OfflineCargoPolicy {
        fs::create_dir_all(toolchain.join("bin")).expect("toolchain bin");
        fs::write(toolchain.join("bin/cargo"), b"\x7fELF").expect("fake Cargo identity");
        fs::write(toolchain.join("bin/rustc"), b"\x7fELF").expect("fake rustc identity");
        OfflineCargoPolicy::new(toolchain, toolchain).expect("host process policy")
    }

    fn request() -> OfflineReadOnlyExecRequest {
        OfflineReadOnlyExecRequest::new(
            SandboxExecutable::Cargo,
            vec!["metadata".into(), "--offline".into()],
            ".",
        )
        .expect("bounded direct argv request")
    }

    #[cfg(unix)]
    #[test]
    fn interrupt_registration_targets_only_the_current_grant_and_is_scoped() {
        let workspace = crate::test_support::TempDir::with_prefix("direct-exec-cancel-workspace-");
        let toolchain = crate::test_support::TempDir::with_prefix("direct-exec-cancel-toolchain-");
        let (session, task_id, turn_id) = running_turn(workspace.path());
        session
            .set_task_permission_mode(task_id, PermissionMode::Ask)
            .expect("permission mode");
        let task_cancellation = session
            .task_cancellation_flag(task_id)
            .expect("task cancellation flag");
        let policy = policy(toolchain.path());
        let action = WorkspaceAction::OfflineReadOnlyExec { request: request() };
        let mut prompt = |_, _, _: &WorkspaceAction| Ok(true);
        let registered_cancellation = std::cell::RefCell::new(None);
        let registration_released = Arc::new(AtomicBool::new(false));
        let mut registrar = |cancellation: TaskCancellationBinding| {
            registered_cancellation.replace(Some(cancellation));
            Ok(Box::new(TestInterruptRegistration(Arc::clone(
                &registration_released,
            ))) as Box<dyn std::any::Any>)
        };
        let mut gate = ActionPermissionGate::with_offline_policy(
            PermissionMode::Ask,
            &policy,
            Some(&mut prompt),
        )
        .with_process_interrupt_registrar(&mut registrar);

        let registration = gate
            .authorize_for_dispatch(&session, task_id, turn_id, &action, None)
            .expect("offline action authorized")
            .expect("interrupt registration");
        let grant_cancellation = session
            .offline_process_grant_cancellation(task_id)
            .expect("current grant cancellation flag");
        let registered_cancellation = registered_cancellation
            .borrow()
            .as_ref()
            .cloned()
            .expect("registered cancellation request");
        assert!(Arc::ptr_eq(
            &grant_cancellation,
            &registered_cancellation.flag
        ));
        assert!(!Arc::ptr_eq(&grant_cancellation, &task_cancellation));

        registered_cancellation.request();
        assert!(grant_cancellation.load(Ordering::SeqCst));
        assert!(!task_cancellation.load(Ordering::SeqCst));

        drop(registration);
        assert!(registration_released.load(Ordering::SeqCst));
    }

    #[test]
    fn interrupt_registration_failure_revokes_grant_before_process_dispatch() {
        let workspace = crate::test_support::TempDir::with_prefix("direct-exec-no-hook-workspace-");
        let toolchain = crate::test_support::TempDir::with_prefix("direct-exec-no-hook-toolchain-");
        let (mut session, task_id, turn_id) = running_turn(workspace.path());
        session.queue_offline_cargo_results_for_test(
            task_id,
            [ProcessResult::empty(ProcessOutcome::Exited(0))],
        );
        let policy = policy(toolchain.path());
        let action = WorkspaceAction::OfflineReadOnlyExec { request: request() };
        let mut decisions = |_: &str, _: &[WorkspaceObservation]| action.clone();
        let mut prompt = |_, _, _: &WorkspaceAction| Ok(true);
        let mut registrar = |_cancellation: TaskCancellationBinding| {
            Err(std::io::Error::other("signal registration unavailable"))
        };
        let mut gate = ActionPermissionGate::with_offline_policy(
            PermissionMode::Ask,
            &policy,
            Some(&mut prompt),
        )
        .with_process_interrupt_registrar(&mut registrar);

        let result = run_goal_turn_with_budget_and_permission_gate(
            &mut session,
            task_id,
            turn_id,
            "inspect metadata",
            1,
            &mut decisions,
            &mut gate,
        );

        assert!(matches!(
            result,
            Err(GoalTurnError::PermissionUnavailable {
                action: "offline_read_only_exec"
            })
        ));
        assert!(session.offline_cargo_filters_for_test(task_id).is_empty());
        assert!(session
            .offline_process_grant_cancellation(task_id)
            .is_none());
    }

    #[test]
    fn positive_host_prompt_installs_exact_one_shot_before_harness_dispatch() {
        let workspace = crate::test_support::TempDir::with_prefix("harness-direct-exec-workspace-");
        let toolchain = crate::test_support::TempDir::with_prefix("harness-direct-exec-policy-");
        let (mut session, task_id, turn_id) = running_turn(workspace.path());
        session
            .authorize_offline_cargo_tests(task_id, policy(toolchain.path()))
            .expect("host-installed policy");
        session.queue_offline_cargo_results_for_test(
            task_id,
            [ProcessResult::empty(ProcessOutcome::Exited(0))],
        );

        let approved_request = request();
        let action = WorkspaceAction::OfflineReadOnlyExec {
            request: approved_request.clone(),
        };
        let mut decisions = |_: &str, _: &[WorkspaceObservation]| action.clone();
        let mut prompt = |seen_task, seen_turn, seen_action: &WorkspaceAction| {
            assert_eq!(seen_task, task_id);
            assert_eq!(seen_turn, turn_id);
            assert_eq!(seen_action, &action);
            Ok(true)
        };
        let mut gate = ActionPermissionGate::new(PermissionMode::Ask, true, Some(&mut prompt));

        let result = run_goal_turn_with_budget_and_permission_gate(
            &mut session,
            task_id,
            turn_id,
            "inspect metadata",
            1,
            &mut decisions,
            &mut gate,
        )
        .expect("approved request should dispatch through TaskSession");

        let Some(WorkspaceObservation::ProcessFinished { result }) = result.observations().first()
        else {
            panic!("process result observation expected");
        };
        assert_eq!(
            result.profile,
            ProcessExecutionProfile::OfflineReadOnlyExecV1
        );
        assert_eq!(result.outcome, ProcessOutcome::Exited(0));
        // The approved intent itself was carried through the action and gate unchanged.
        assert_eq!(approved_request.executable(), SandboxExecutable::Cargo);
    }

    #[test]
    fn positive_prompt_without_active_host_policy_fails_before_process_dispatch() {
        let workspace = crate::test_support::TempDir::with_prefix("harness-direct-exec-no-policy-");
        let (mut session, task_id, turn_id) = running_turn(workspace.path());
        let action = WorkspaceAction::OfflineReadOnlyExec { request: request() };
        let mut decisions = |_: &str, _: &[WorkspaceObservation]| action.clone();
        let mut prompt = |_, _, seen_action: &WorkspaceAction| {
            assert_eq!(seen_action, &action);
            Ok(true)
        };
        let mut gate = ActionPermissionGate::new(PermissionMode::Ask, true, Some(&mut prompt));

        let result = run_goal_turn_with_budget_and_permission_gate(
            &mut session,
            task_id,
            turn_id,
            "inspect metadata",
            1,
            &mut decisions,
            &mut gate,
        );

        assert!(matches!(
            result,
            Err(GoalTurnError::PermissionUnavailable {
                action: "offline_read_only_exec"
            })
        ));
    }

    #[test]
    fn bounded_workspace_requires_its_own_prompt_even_in_risk_based_mode() {
        let workspace = crate::test_support::TempDir::with_prefix("harness-bounded-workspace-");
        let toolchain = crate::test_support::TempDir::with_prefix("harness-bounded-toolchain-");
        let (mut session, task_id, turn_id) = running_turn(workspace.path());
        let policy = policy(toolchain.path());
        let request = crate::OfflineBoundedWorkspaceExecRequest::new(
            SandboxExecutable::Rustc,
            vec!["--version".into()],
            ".",
        )
        .unwrap();
        let action = WorkspaceAction::OfflineBoundedWorkspaceExec {
            request: request.clone(),
        };
        let mut no_prompt =
            ActionPermissionGate::with_offline_policy(PermissionMode::RiskBased, &policy, None);
        assert!(matches!(
            no_prompt.authorize_for_dispatch(&session, task_id, turn_id, &action, None),
            Err(GoalTurnError::PermissionPromptUnavailable {
                action: "offline_bounded_workspace_exec"
            })
        ));
        session.queue_offline_cargo_results_for_test(
            task_id,
            [crate::ProcessResult::empty(crate::ProcessOutcome::Exited(
                0,
            ))],
        );
        assert_eq!(
            session
                .run_offline_bounded_workspace_exec(task_id, turn_id, &request)
                .unwrap()
                .outcome,
            crate::ProcessOutcome::Denied
        );
        let mut prompt = |task, turn, candidate: &WorkspaceAction| {
            assert_eq!(task, task_id);
            assert_eq!(turn, turn_id);
            assert_eq!(candidate, &action);
            Ok(true)
        };
        let mut gate = ActionPermissionGate::with_offline_policy(
            PermissionMode::RiskBased,
            &policy,
            Some(&mut prompt),
        );
        gate.authorize_for_dispatch(&session, task_id, turn_id, &action, None)
            .unwrap();
        let result = session
            .run_offline_bounded_workspace_exec(task_id, turn_id, &request)
            .unwrap();
        assert!(result.succeeded());
        assert_eq!(
            result.profile,
            crate::ProcessExecutionProfile::OfflineBoundedWorkspaceExecV1
        );
        assert_eq!(
            session
                .run_offline_bounded_workspace_exec(task_id, turn_id, &request)
                .unwrap()
                .outcome,
            crate::ProcessOutcome::Denied
        );
    }

    #[test]
    fn missing_host_prompt_fails_before_process_dispatch() {
        let workspace = crate::test_support::TempDir::with_prefix("harness-direct-exec-no-prompt-");
        let (mut session, task_id, turn_id) = running_turn(workspace.path());
        let action = WorkspaceAction::OfflineReadOnlyExec { request: request() };
        let mut decisions = |_: &str, _: &[WorkspaceObservation]| action.clone();
        let mut gate = ActionPermissionGate::new(PermissionMode::Ask, true, None);

        let result = run_goal_turn_with_budget_and_permission_gate(
            &mut session,
            task_id,
            turn_id,
            "inspect metadata",
            1,
            &mut decisions,
            &mut gate,
        );

        assert!(matches!(
            result,
            Err(GoalTurnError::PermissionPromptUnavailable {
                action: "offline_read_only_exec"
            })
        ));
    }

    #[test]
    fn missing_process_capability_fails_before_asking_for_direct_argv_approval() {
        let workspace = crate::test_support::TempDir::with_prefix("harness-direct-exec-disabled-");
        let (mut session, task_id, turn_id) = running_turn(workspace.path());
        let action = WorkspaceAction::OfflineReadOnlyExec { request: request() };
        let mut decisions = |_: &str, _: &[WorkspaceObservation]| action.clone();
        let prompt_calls = std::cell::Cell::new(0);
        let mut prompt = |_, _, _: &WorkspaceAction| {
            prompt_calls.set(prompt_calls.get() + 1);
            Ok(true)
        };
        let mut gate =
            ActionPermissionGate::new(PermissionMode::RiskBased, false, Some(&mut prompt));

        let result = run_goal_turn_with_budget_and_permission_gate(
            &mut session,
            task_id,
            turn_id,
            "inspect metadata",
            1,
            &mut decisions,
            &mut gate,
        );

        assert!(matches!(
            result,
            Err(GoalTurnError::PermissionUnavailable {
                action: "offline_read_only_exec"
            })
        ));
        assert_eq!(prompt_calls.get(), 0);
    }

    #[test]
    fn denied_host_prompt_never_installs_or_dispatches_a_process_grant() {
        let workspace = crate::test_support::TempDir::with_prefix("harness-direct-exec-denied-");
        let (mut session, task_id, turn_id) = running_turn(workspace.path());
        let action = WorkspaceAction::OfflineReadOnlyExec { request: request() };
        let mut decisions = |_: &str, _: &[WorkspaceObservation]| action.clone();
        let mut prompt = |_, _, seen_action: &WorkspaceAction| {
            assert_eq!(seen_action, &action);
            Ok(false)
        };
        let mut gate = ActionPermissionGate::new(PermissionMode::Ask, true, Some(&mut prompt));

        let result = run_goal_turn_with_budget_and_permission_gate(
            &mut session,
            task_id,
            turn_id,
            "inspect metadata",
            1,
            &mut decisions,
            &mut gate,
        );

        assert!(matches!(
            result,
            Err(GoalTurnError::PermissionDenied {
                action: "offline_read_only_exec"
            })
        ));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod offline_profile_permission_tests {
    use super::{run_goal_turn_with_budget_and_permission_gate, ActionPermissionGate};
    use crate::contracts::goal_turn::{GoalTurnError, WorkspaceAction, WorkspaceObservation};
    use crate::task_lifecycle::{TaskSession, TaskState, TurnState};
    use crate::tools::permission_policy::PermissionMode;
    use crate::tools::process::{OfflineReadOnlyExecRequest, SandboxExecutable};
    use crate::{OfflineCargoPolicy, ProcessOutcome, ProcessResult};
    use std::cell::Cell;
    use std::fs;
    use std::path::Path;
    use uuid::Uuid;

    fn running_turn(workspace: &Path) -> (TaskSession, Uuid, Uuid) {
        let mut session = TaskSession::new_in_workspace(workspace).expect("workspace session");
        let task_id = session.create_task("offline profile permission gate").id();
        let task = session.get_task_mut(task_id).expect("task");
        task.transition(TaskState::Running).expect("running task");
        let turn_id = task.create_turn().expect("turn");
        task.transition_turn(turn_id, TurnState::Running)
            .expect("running turn");
        (session, task_id, turn_id)
    }

    fn captured_policy() -> (crate::test_support::TempDir, OfflineCargoPolicy) {
        let toolchain = crate::test_support::TempDir::with_prefix("offline-profile-toolchain-");
        let registry = crate::test_support::TempDir::with_prefix("offline-profile-registry-");
        fs::create_dir_all(toolchain.path().join("bin")).expect("toolchain bin");
        for executable in ["cargo", "rustc"] {
            fs::write(toolchain.path().join("bin").join(executable), b"\x7fELF")
                .expect("fake ELF identity");
        }
        let policy = OfflineCargoPolicy::new(toolchain.path(), registry.path())
            .expect("captured offline process policy");
        policy
            .validate_roots_are_disjoint()
            .expect("separate trusted roots");
        (toolchain, policy)
    }

    fn direct_request() -> OfflineReadOnlyExecRequest {
        OfflineReadOnlyExecRequest::new(
            SandboxExecutable::Cargo,
            vec!["metadata".into(), "--offline".into()],
            ".",
        )
        .expect("bounded direct argv request")
    }

    #[test]
    fn direct_argv_requires_a_fresh_prompt_in_ask_and_risk_based_modes() {
        for mode in [PermissionMode::Ask, PermissionMode::RiskBased] {
            let workspace = crate::test_support::TempDir::with_prefix("offline-profile-workspace-");
            let (_toolchain, policy) = captured_policy();
            let (mut session, task_id, turn_id) = running_turn(workspace.path());
            session.queue_offline_cargo_results_for_test(
                task_id,
                [ProcessResult::empty(ProcessOutcome::Exited(0))],
            );
            let action = WorkspaceAction::OfflineReadOnlyExec {
                request: direct_request(),
            };
            let mut decisions = |_: &str, _: &[WorkspaceObservation]| action.clone();
            let prompt_calls = Cell::new(0);
            let mut prompt = |_, _, seen_action: &WorkspaceAction| {
                assert_eq!(seen_action, &action);
                prompt_calls.set(prompt_calls.get() + 1);
                Ok(true)
            };
            let mut gate =
                ActionPermissionGate::with_offline_policy(mode, &policy, Some(&mut prompt));

            let result = run_goal_turn_with_budget_and_permission_gate(
                &mut session,
                task_id,
                turn_id,
                "inspect metadata",
                1,
                &mut decisions,
                &mut gate,
            )
            .expect("approved direct argv should receive a one-shot grant");

            assert_eq!(
                prompt_calls.get(),
                1,
                "{mode:?} must require exact approval"
            );
            assert!(matches!(
                result.observations().first(),
                Some(WorkspaceObservation::ProcessFinished { result })
                    if result.outcome == ProcessOutcome::Exited(0)
            ));
        }
    }

    #[test]
    fn fixed_cargo_preserves_ask_and_risk_based_modes_and_requires_a_new_grant_per_action() {
        for (mode, expected_prompt_calls) in
            [(PermissionMode::Ask, 1), (PermissionMode::RiskBased, 0)]
        {
            let workspace = crate::test_support::TempDir::with_prefix("offline-profile-workspace-");
            let (_toolchain, policy) = captured_policy();
            let (mut session, task_id, turn_id) = running_turn(workspace.path());
            session.queue_offline_cargo_results_for_test(
                task_id,
                [ProcessResult::empty(ProcessOutcome::Exited(0))],
            );
            let action = WorkspaceAction::OfflineCargoTest {
                test_filter: Some("selected_case".to_owned()),
            };
            let mut decisions = |_: &str, _: &[WorkspaceObservation]| action.clone();
            let prompt_calls = Cell::new(0);
            let mut prompt = |_, _, seen_action: &WorkspaceAction| {
                assert_eq!(seen_action, &action);
                prompt_calls.set(prompt_calls.get() + 1);
                Ok(true)
            };
            let mut gate =
                ActionPermissionGate::with_offline_policy(mode, &policy, Some(&mut prompt));

            let result = run_goal_turn_with_budget_and_permission_gate(
                &mut session,
                task_id,
                turn_id,
                "run fixed cargo test",
                1,
                &mut decisions,
                &mut gate,
            )
            .expect("fixed Cargo keeps its existing mode semantics");

            assert_eq!(prompt_calls.get(), expected_prompt_calls);
            assert!(matches!(
                result.observations().first(),
                Some(WorkspaceObservation::ProcessFinished { result })
                    if result.outcome == ProcessOutcome::Exited(0)
            ));
            assert_eq!(
                session.offline_cargo_filters_for_test(task_id),
                vec![Some("selected_case".to_owned())]
            );
        }
    }

    #[test]
    fn fixed_cargo_requires_a_fresh_ask_approval_after_the_previous_one_shot_is_consumed() {
        let workspace = crate::test_support::TempDir::with_prefix("offline-profile-workspace-");
        let (_toolchain, policy) = captured_policy();
        let (mut session, task_id, turn_id) = running_turn(workspace.path());
        session.queue_offline_cargo_results_for_test(
            task_id,
            [ProcessResult::empty(ProcessOutcome::Exited(0))],
        );
        let action = WorkspaceAction::OfflineCargoTest {
            test_filter: Some("selected_case".to_owned()),
        };
        let mut decisions = |_: &str, _: &[WorkspaceObservation]| action.clone();
        let prompt_calls = Cell::new(0);
        let mut prompt = |_, _, seen_action: &WorkspaceAction| {
            assert_eq!(seen_action, &action);
            let call = prompt_calls.get() + 1;
            prompt_calls.set(call);
            Ok(call == 1)
        };
        let mut gate = ActionPermissionGate::with_offline_policy(
            PermissionMode::Ask,
            &policy,
            Some(&mut prompt),
        );

        let result = run_goal_turn_with_budget_and_permission_gate(
            &mut session,
            task_id,
            turn_id,
            "repeat fixed cargo action",
            2,
            &mut decisions,
            &mut gate,
        );

        assert!(matches!(
            result,
            Err(GoalTurnError::PermissionDenied {
                action: "offline_cargo_test"
            })
        ));
        assert_eq!(prompt_calls.get(), 2);
        assert_eq!(
            session.offline_cargo_filters_for_test(task_id),
            vec![Some("selected_case".to_owned())],
            "the declined second action must not replay or dispatch"
        );
    }

    #[test]
    fn full_access_does_not_silently_authorize_direct_argv_profile_actions() {
        let workspace = crate::test_support::TempDir::with_prefix("offline-profile-workspace-");
        let (_toolchain, policy) = captured_policy();
        let (mut session, task_id, turn_id) = running_turn(workspace.path());
        let action = WorkspaceAction::OfflineReadOnlyExec {
            request: direct_request(),
        };
        let mut decisions = |_: &str, _: &[WorkspaceObservation]| action.clone();
        let mut gate = ActionPermissionGate::with_offline_execution_policy(
            crate::tools::permission_policy::TaskExecutionPolicy::danger_full_access(
                crate::tools::permission_policy::ApprovalPolicy::OnRequest,
            ),
            &policy,
            None,
        );

        let result = run_goal_turn_with_budget_and_permission_gate(
            &mut session,
            task_id,
            turn_id,
            "run direct argv with Full Access",
            1,
            &mut decisions,
            &mut gate,
        );

        assert!(matches!(
            result,
            Err(GoalTurnError::PermissionPromptUnavailable {
                action: "offline_read_only_exec"
            })
        ));
    }
}
