use super::super::ExtensionApprovalGate;
use super::{
    cancel_turn_with_correlated_activity, execute_with_extensions, finish_turn,
    summarize_observation_activity, workspace_mutation_target, ActionExecution,
    ActionPermissionGate, BoundedDecisionSource, GoalTurnError, GoalTurnResult, GoalTurnStopReason,
    TaskSession, TurnActivitySummary, TurnCompletionData, TurnExtensions, TurnOutcome, Uuid,
};
use crate::contracts::goal_turn::{AgentQuestionResponse, WorkspaceObservation};
use crate::task_lifecycle::CorrelatedTurnActivity;

fn append_action_activity(
    activity: &mut Vec<CorrelatedTurnActivity>,
    summaries: Vec<TurnActivitySummary>,
    tool_call_id: Option<crate::ToolCallId>,
    invocation_id: Option<Uuid>,
) {
    let mut tool_call_id = tool_call_id;
    activity.extend(summaries.into_iter().map(|summary| CorrelatedTurnActivity {
        summary,
        invocation_id,
        tool_call_id: tool_call_id.take(),
    }));
}

#[allow(clippy::too_many_arguments)] // Keeps the shared execution inputs visible at the dispatch boundary.
pub(super) fn run_goal_turn_with_budget_and_gate<D: BoundedDecisionSource + ?Sized>(
    session: &mut TaskSession,
    task_id: Uuid,
    turn_id: Uuid,
    goal: &str,
    max_actions: usize,
    decision_source: &mut D,
    extensions: Option<&TurnExtensions<'_>>,
    mut permission_gate: Option<&mut ActionPermissionGate<'_>>,
    mut extension_approval: Option<&mut ExtensionApprovalGate<'_>>,
    mut observer: Option<&mut super::observer::TurnObservers<'_>>,
    mut question_prompt: Option<&mut super::AgentQuestionPrompt<'_>>,
) -> Result<GoalTurnResult, GoalTurnError> {
    session
        .validate_running_turn(task_id, turn_id)
        .map_err(GoalTurnError::WorkspaceRead)?;

    let mut observations = Vec::new();
    let mut activity: Vec<CorrelatedTurnActivity> = Vec::new();
    let mut actions_taken = 0;
    let cancellation = session.task_cancellation_flag(task_id);
    let needs_root_project_guidance = permission_gate
        .as_deref()
        .is_none_or(ActionPermissionGate::allows_automatic_project_guidance)
        && decision_source.needs_root_project_guidance();
    let root_project_guidance = if needs_root_project_guidance && max_actions > 0 {
        session
            .read_root_project_guidance(task_id)
            .map_err(GoalTurnError::RootProjectGuidance)?
    } else {
        None
    };
    while actions_taken < max_actions {
        if session.task_cancellation_requested(task_id) {
            return cancel_turn_with_correlated_activity(
                session,
                task_id,
                turn_id,
                observations,
                activity,
                actions_taken,
            );
        }
        let mut decision_guidance = root_project_guidance.clone();
        let selection = loop {
            let selection = decision_source.choose_action_with_metadata(
                goal,
                &observations,
                decision_guidance.as_deref(),
                cancellation.as_deref(),
            );
            actions_taken += 1;

            if needs_root_project_guidance {
                if let Some(target) = workspace_mutation_target(&selection.action) {
                    let applicable_guidance = match session
                        .read_project_guidance_for_targets(task_id, std::slice::from_ref(target))
                    {
                        Ok(guidance) => guidance,
                        Err(
                            crate::task_lifecycle::WorkspaceGuidanceReadError::InvalidTargetPath,
                        ) => break selection,
                        Err(error) => {
                            return Err(GoalTurnError::RootProjectGuidance(error));
                        }
                    };
                    if applicable_guidance != decision_guidance {
                        if !decision_source.discard_unexecuted_action(&selection.action) {
                            return Err(GoalTurnError::UnsupportedAction {
                                action: "could not record discarded model proposal".to_owned(),
                            });
                        }
                        if actions_taken == max_actions {
                            activity.push(
                                TurnActivitySummary::BudgetExhausted {
                                    actions: actions_taken,
                                }
                                .into(),
                            );
                            return finish_turn(
                                session,
                                task_id,
                                turn_id,
                                observations,
                                TurnCompletionData {
                                    activity,
                                    actions_taken,
                                    stop_reason: GoalTurnStopReason::ActionBudgetExhausted,
                                    outcome: TurnOutcome::Failure {
                                        detail: format!(
                                            "action budget exhausted after {actions_taken} actions"
                                        ),
                                    },
                                },
                            );
                        }
                        decision_guidance = applicable_guidance;
                        continue;
                    }
                }
            }
            break selection;
        };
        if session.task_cancellation_requested(task_id) {
            return cancel_turn_with_correlated_activity(
                session,
                task_id,
                turn_id,
                observations,
                activity,
                actions_taken,
            );
        }
        let action = selection.action;
        let tool_call_id = selection.tool_call_id;
        let expected_revision = decision_source.expected_file_revision(&action);
        use crate::contracts::goal_turn::{workspace_action_name, WorkspaceAction};
        use crate::streaming::ToolProgressPhase as Phase;
        let observed_tool = observer.is_some()
            && !matches!(
                action,
                WorkspaceAction::Complete { .. }
                    | WorkspaceAction::Cancel
                    | WorkspaceAction::Continue
                    | WorkspaceAction::Unsupported { .. }
            );
        let identity = observed_tool.then(|| (Uuid::new_v4(), std::time::Instant::now()));
        let session_id = session.id();
        // Opaque provider-proposed names must not reach a metadata recipient.
        // Only use a bounded name present in the host-owned registry.
        let operation = match (&action, extensions) {
            (WorkspaceAction::Extension { name, .. }, Some(ext))
                if ext.registry.iter().any(|entry| {
                    entry.tool.descriptor.qualified_name() == *name
                        && crate::contracts::extensions::validate_descriptors(std::slice::from_ref(
                            &entry.tool.descriptor,
                        ))
                        .is_ok()
                }) =>
            {
                name.as_str()
            }
            _ => workspace_action_name(&action),
        };
        let (mut progress, mut output) = match observer.as_deref_mut() {
            Some(obs) => (Some(&mut *obs.progress), obs.output.as_deref_mut()),
            None => (None, None),
        };
        let observe_output = output.is_some() && identity.is_some();
        let mut output_tap = |run_id, sequence, stream, bytes: &[u8]| {
            if let (Some((invocation, _)), Some(tap)) = (identity, output.as_deref_mut()) {
                tap(
                    invocation,
                    crate::ProcessOutputChunk {
                        run_id,
                        sequence,
                        stream,
                        bytes,
                    },
                );
            }
            // Rendering never owns execution or cancellation.
            std::ops::ControlFlow::Continue(())
        };
        let mut observe = |phase, result| {
            if let (Some((invocation, start)), Some(callback)) = (identity, progress.as_deref_mut())
            {
                callback(super::ToolDispatchObservation {
                    session: session_id,
                    task: task_id,
                    turn: turn_id,
                    invocation,
                    provider_call: tool_call_id.as_ref(),
                    operation,
                    phase,
                    elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                    result,
                });
            }
        };
        observe(Phase::Admitted, None);
        let execution = if let WorkspaceAction::AskUser { request } = &action {
            if session.task_cancellation_requested(task_id) {
                Ok(ActionExecution::Cancel)
            } else {
                let response = if let Some(prompt) = question_prompt.as_deref_mut() {
                    observe(Phase::AwaitingUser, None);
                    prompt(task_id, turn_id, request)
                } else {
                    AgentQuestionResponse::Unavailable
                };
                if response == AgentQuestionResponse::Cancelled
                    || session.task_cancellation_requested(task_id)
                {
                    Ok(ActionExecution::Cancel)
                } else {
                    Ok(ActionExecution::Observation(
                        WorkspaceObservation::AgentQuestion {
                            request: request.clone(),
                            response,
                        },
                    ))
                }
            }
        } else {
            execute_with_extensions(
                session,
                task_id,
                turn_id,
                &action,
                extensions,
                expected_revision.as_deref(),
                permission_gate.as_deref_mut(),
                extension_approval.as_deref_mut(),
                observed_tool,
                &mut |phase| observe(phase, None),
                observe_output.then_some(&mut output_tap),
            )
        };
        match &execution {
            Ok(ActionExecution::Observation(obs)) => {
                observe(super::observer::observation_phase(obs), Some(obs))
            }
            Ok(ActionExecution::Failed { observation, .. }) => observe(
                super::observer::observation_phase(observation),
                Some(observation),
            ),
            Ok(ActionExecution::Cancel) => observe(Phase::Cancelled, None),
            Err(_) => observe(Phase::Failed, None),
            _ => {}
        }
        match execution? {
            ActionExecution::Complete(result) => {
                activity.push(CorrelatedTurnActivity {
                    invocation_id: None,
                    summary: TurnActivitySummary::Completed,
                    tool_call_id,
                });
                return finish_turn(
                    session,
                    task_id,
                    turn_id,
                    observations,
                    TurnCompletionData {
                        activity,
                        actions_taken,
                        stop_reason: GoalTurnStopReason::Completed,
                        outcome: TurnOutcome::Success { result },
                    },
                );
            }
            ActionExecution::Continue => {
                activity.push(CorrelatedTurnActivity {
                    invocation_id: None,
                    summary: TurnActivitySummary::Continued,
                    tool_call_id,
                });
                if actions_taken == max_actions {
                    activity.push(
                        TurnActivitySummary::BudgetExhausted {
                            actions: actions_taken,
                        }
                        .into(),
                    );
                    return finish_turn(
                        session,
                        task_id,
                        turn_id,
                        observations,
                        TurnCompletionData {
                            activity,
                            actions_taken,
                            stop_reason: GoalTurnStopReason::ActionBudgetExhausted,
                            outcome: TurnOutcome::Failure {
                                detail: format!(
                                    "action budget exhausted after {actions_taken} actions"
                                ),
                            },
                        },
                    );
                }
                return finish_turn(
                    session,
                    task_id,
                    turn_id,
                    observations,
                    TurnCompletionData {
                        activity,
                        actions_taken,
                        stop_reason: GoalTurnStopReason::Continued,
                        outcome: TurnOutcome::Success {
                            result: "continued".to_owned(),
                        },
                    },
                );
            }
            ActionExecution::Cancel => {
                return cancel_turn_with_correlated_activity(
                    session,
                    task_id,
                    turn_id,
                    observations,
                    activity,
                    actions_taken,
                );
            }
            ActionExecution::Observation(observation) => {
                append_action_activity(
                    &mut activity,
                    summarize_observation_activity(&observation),
                    tool_call_id,
                    identity.map(|(id, _)| id),
                );
                observations.push(observation);
                if session.task_cancellation_requested(task_id) {
                    return cancel_turn_with_correlated_activity(
                        session,
                        task_id,
                        turn_id,
                        observations,
                        activity,
                        actions_taken,
                    );
                }
            }
            ActionExecution::Failed { observation, error } => {
                let detail = error.to_string();
                append_action_activity(
                    &mut activity,
                    summarize_observation_activity(&observation),
                    tool_call_id,
                    identity.map(|(id, _)| id),
                );
                observations.push(observation);
                if session.task_cancellation_requested(task_id) {
                    return cancel_turn_with_correlated_activity(
                        session,
                        task_id,
                        turn_id,
                        observations,
                        activity,
                        actions_taken,
                    );
                }
                return finish_turn(
                    session,
                    task_id,
                    turn_id,
                    observations,
                    TurnCompletionData {
                        activity,
                        actions_taken,
                        stop_reason: GoalTurnStopReason::ActionFailed,
                        outcome: TurnOutcome::Failure { detail },
                    },
                );
            }
        }
    }

    activity.push(
        TurnActivitySummary::BudgetExhausted {
            actions: actions_taken,
        }
        .into(),
    );
    finish_turn(
        session,
        task_id,
        turn_id,
        observations,
        TurnCompletionData {
            activity,
            actions_taken,
            stop_reason: GoalTurnStopReason::ActionBudgetExhausted,
            outcome: TurnOutcome::Failure {
                detail: format!("action budget exhausted after {actions_taken} actions"),
            },
        },
    )
}
