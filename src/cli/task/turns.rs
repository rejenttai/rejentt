use super::super::checkpoint_files::write_task_checkpoint;
use super::super::fallback_runtime::TaskDecisionSource;
use super::super::outcome::write_observation;
use super::super::task_args::parse_task_action;
use super::verified_task::{run_verified_turn, VerifiedTaskControl, VerifiedTaskReport};
use super::MAX_TASK_ACTION_LINE_BYTES;
use crate::agent_loop::{
    BoundedDecisionSource, GoalTurnStopReason, WorkspaceAction, WorkspaceObservation,
};
use crate::brain::ModelDecisionSource;
use crate::contracts::goal_turn::{task_cancellation_requested, DecisionSelection};
use crate::harness::context::semantic::ActiveContext;
use crate::harness::execution::{
    run_goal_turn_with_budget_and_question_prompt, run_observed_permission_turn,
    workspace_action_name, ActionPermissionGate, AgentQuestionPrompt, GoalTurnResult,
};
use crate::harness::recovery::prepare_checkpoint_for_pause;
use crate::harness::verification::reconcile_task_state;
use crate::streaming::{
    prepare_live_task_history_page, project_task_outcome, EmitError, StreamEvent,
    TaskHistoryCursor, TaskPhase, MAX_HISTORY_PAGE_PER_LOG,
};
use crate::task_lifecycle::{TaskSession, TurnState};
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Instant;

mod output;

pub(super) use output::TaskOutput;
use output::{
    model_usage_diagnostic, record_output_error, write_stream_event, write_usage_stream_event,
};

pub(super) struct TaskTurnOptions<'a, 'question> {
    pub(super) task_id: uuid::Uuid,
    pub(super) goal: &'a str,
    pub(super) pending_chat_context: Option<super::PendingChatContext<'a>>,
    pub(super) max_actions: usize,
    pub(super) verified: bool,
    pub(super) verify_files: &'a [PathBuf],
    pub(super) checkpoint_out: Option<&'a Path>,
    pub(super) activity_jsonl: bool,
    pub(super) stream_events_jsonl: bool,
    pub(super) stream_text_jsonl: bool,
    pub(super) task_start_event: bool,
    pub(super) task_outcome_events: bool,
    pub(super) task_history_events: bool,
    pub(super) history_start: Option<TaskHistoryCursor>,
    pub(super) model_usage_jsonl: bool,
    pub(super) usage_route: Option<(&'static str, &'a str)>,
    pub(super) frontend_progress: bool,
    pub(super) usage_snapshots: bool,
    pub(super) frontend_answers: bool,
    pub(super) question_prompt: Option<&'question mut AgentQuestionPrompt<'question>>,
}

pub(super) struct TaskTurnSources<'a> {
    pub(super) turn_id: uuid::Uuid,
    pub(super) model_source: &'a mut Option<ModelDecisionSource>,
    pub(super) task_decision_source: &'a mut Option<TaskDecisionSource>,
    pub(super) task_cancellation: Option<&'a AtomicBool>,
    pub(super) initial_selection: Option<crate::routing::RoutingSelection>,
}

pub(super) struct TaskTurnRun {
    pub(super) turn_id: uuid::Uuid,
    pub(super) turn_results: Vec<GoalTurnResult>,
    pub(super) verified_report: Option<VerifiedTaskReport>,
    pub(super) paused_checkpoint: Option<PathBuf>,
    pub(super) actions_taken: usize,
    pub(super) usage_delivery_error: Option<io::Error>,
}

pub(super) fn run_task_turns<'a, 'question>(
    session: &mut TaskSession,
    mut reader: BufReader<&mut dyn Read>,
    writers: &mut TaskOutput<'_>,
    permission_gate: &mut ActionPermissionGate<'_>,
    options: TaskTurnOptions<'a, 'question>,
    sources: TaskTurnSources<'_>,
) -> io::Result<TaskTurnRun> {
    let TaskTurnOptions {
        task_id,
        goal,
        pending_chat_context,
        max_actions,
        verified,
        verify_files,
        checkpoint_out,
        activity_jsonl,
        stream_events_jsonl,
        stream_text_jsonl,
        task_start_event,
        task_outcome_events,
        task_history_events,
        history_start,
        model_usage_jsonl,
        usage_route,
        frontend_progress,
        usage_snapshots,
        frontend_answers,
        mut question_prompt,
    } = options;
    let TaskTurnSources {
        mut turn_id,
        model_source,
        task_decision_source,
        task_cancellation,
        initial_selection: mut last_reported_selection,
    } = sources;
    let owner_tool_output = pending_chat_context
        .as_ref()
        .is_some_and(|context| context.owner_tool_output);
    let report_process_settlement = pending_chat_context
        .as_ref()
        .is_some_and(|context| context.report_process_settlement);
    let mut line = Vec::new();
    let mut observation_number = 0;
    let mut decisions = 0;
    let mut output_error = None;
    let mut usage_delivery_error = None;
    let mut usage_stream_damaged = false;
    let mut usage_turn_announced = !frontend_progress;
    let mut actions_taken = 0;
    let mut turn_results = Vec::new();
    let mut verified_report = None;
    let mut correction_used = false;
    let mut paused_checkpoint = None;
    // The emitter's sequence is scoped to this CLI invocation, not TaskSession history.
    let mut stream_event_sequence = 1_u64;
    let mut last_stream_positions = Vec::new();
    let mut live_history_cursor = history_start;
    if task_start_event {
        let task = session
            .get_task(task_id)
            .ok_or_else(|| io::Error::other("task was not found in its session"))?;
        let turn = task
            .get_turn(turn_id)
            .ok_or_else(|| io::Error::other("turn was not found in its task"))?;
        if task.state() == crate::task_lifecycle::TaskState::Running
            && turn.state() == crate::task_lifecycle::TurnState::Running
        {
            let start = StreamEvent::TurnStarted {
                task_id: task_id.to_string(),
                turn_id: turn_id.to_string(),
            };
            // Require the initial boundary before any model decision. Once
            // execution starts, presentation failures must preserve its outcome.
            write_stream_event(writers, &mut stream_event_sequence, start)?;
            usage_turn_announced = true;
        }
    }
    // The initial TurnStarted delivery is the admission fence. No semantic
    // request is dispatched until the runtime has crossed it successfully.
    // Resolve declared capacity on the retained route once; it is not a measured usage value.
    let declared_window = pending_chat_context
        .as_ref()
        .and_then(|p| p.context.report.context_window);
    let mut history_summarized = false;
    let track_usage = usage_snapshots || usage_route.is_some();
    let session_identity = session.id();
    let (mut previous_usage, untracked_prior_turns) = if track_usage {
        session.decision_usage()
    } else {
        Default::default()
    };
    let mut active_context = None;
    let mut semantic_compacted = false;
    let mut pre_turn_cancelled = false;
    let conversation_goal = if let Some(mut pending) = pending_chat_context {
        let Some(TaskDecisionSource::Single { source, .. }) = task_decision_source.as_mut() else {
            return Err(io::Error::other(
                "retained chat requires its pinned model connection",
            ));
        };
        match pending.context.compact(
            &pending.path,
            &pending.model_goal,
            source,
            pending.cancelled,
            task_cancellation,
        ) {
            Ok((projected, compacted)) => {
                history_summarized = pending.context.report.semantic_compacted_exchanges > 0;
                semantic_compacted = compacted;
                active_context = Some(ActiveContext::new(pending.context.budget));
                if source.supports_final_token_usage() {
                    source.enable_final_token_usage();
                }
                pending.report.replace(Some(pending.context.report));
                Some(projected)
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                // Admission succeeded; use the existing Harness cancellation
                // action so the recorded outcome and terminal event agree.
                pre_turn_cancelled = true;
                pending.report.replace(Some(pending.context.report));
                None
            }
            Err(error) => return Err(error),
        }
    } else {
        None
    };
    loop {
        let mut turn_usage = crate::core::usage::DecisionUsage::default();
        let mut displayed_observations = 0;
        let mut preceding_turns = Vec::new();
        let (result, stop_reason, reconcile_after_run, iteration_actions) = if verified {
            let Some(source) = model_source
                .as_mut()
                .and_then(ModelDecisionSource::ollama_source_mut)
            else {
                return Err(io::Error::other(
                    "verified mode requires a local Ollama model",
                ));
            };
            let mut control = VerifiedTaskControl {
                reader: &mut reader,
                line: &mut line,
                error: writers.diagnostic(),
            };
            let mut batch = run_verified_turn(
                session,
                task_id,
                turn_id,
                goal,
                max_actions - actions_taken,
                verify_files,
                !correction_used,
                checkpoint_out.is_some(),
                source,
                &mut control,
                permission_gate,
            )?;
            correction_used |= batch.correction_attempted;
            let stop_reason = batch.stop_reason;
            let report = VerifiedTaskReport {
                show_invalid_operation_hint: batch.invalid_initial_operation
                    && !stream_events_jsonl
                    && !activity_jsonl
                    && !model_usage_jsonl,
                verification: batch.verification,
                correction_status: batch.correction_status,
                stop_reason,
                test_verification: batch.test_verification,
            };
            let iteration_actions = batch.actions_taken;
            let result = batch
                .turns
                .pop()
                .ok_or_else(|| io::Error::other("verified task did not produce a turn result"))?;
            preceding_turns = batch.turns;
            turn_id = result.turn_id();
            verified_report = Some(report);
            (result, stop_reason, false, iteration_actions)
        } else {
            let result = {
                // The decision source and the dispatcher run synchronously and never re-enter
                // one another. Both must use the same admitted transport, failure and sequence.
                let delivery = std::cell::RefCell::new((
                    &mut *writers,
                    &mut stream_event_sequence,
                    &mut usage_stream_damaged,
                    &mut usage_delivery_error,
                ));
                let mut decision_source = CliDecisionSource {
                    source: task_decision_source,
                    decide: |task_decision_source: &mut Option<TaskDecisionSource>,
                             decision_goal: &str,
                             observations: &[WorkspaceObservation],
                             project_guidance: Option<&str>,
                             cancellation: Option<&AtomicBool>| {
                        let mut delivery = delivery.borrow_mut();
                        let (writers, seq, damaged, delivery_error) = &mut *delivery;
                        let cancellation = cancellation.or(task_cancellation);
                        while displayed_observations < observations.len() {
                            if let Err(cause) = write_observation(
                                writers.human(),
                                observation_number + 1,
                                &observations[displayed_observations],
                            ) {
                                record_output_error(&mut output_error, cause);
                                return selection_without_id(WorkspaceAction::Unsupported {
                                    action: "unable to display action observation".to_owned(),
                                });
                            }
                            displayed_observations += 1;
                            observation_number += 1;
                        }
                        if let Err(cause) = writers.human().flush() {
                            record_output_error(&mut output_error, cause);
                            return selection_without_id(WorkspaceAction::Unsupported {
                                action: "unable to display action observation".to_owned(),
                            });
                        }

                        if pre_turn_cancelled || task_cancellation_requested(cancellation) {
                            return selection_without_id(WorkspaceAction::Cancel);
                        }

                        decisions += 1;
                        if let Some(decision_source) = task_decision_source.as_mut() {
                            if let Err(cause) = writeln!(
                                writers.diagnostic(),
                                "model decision {decisions}/{max_actions}"
                            )
                            .and_then(|()| writers.diagnostic().flush())
                            {
                                record_output_error(&mut output_error, cause);
                                return selection_without_id(WorkspaceAction::Unsupported {
                                    action: "unable to display model decision progress".to_owned(),
                                });
                            }
                            if frontend_progress && usage_turn_announced && !**damaged {
                                let event = StreamEvent::TaskPhaseChanged {
                                    task_id: task_id.to_string(),
                                    turn_id: turn_id.to_string(),
                                    decision: decisions as u64,
                                    phase: TaskPhase::SelectingAction,
                                };
                                if let Err(cause) = write_stream_event(writers, seq, event) {
                                    // Presentation failure is not an execution decision.
                                    **damaged = true;
                                    delivery_error.get_or_insert(cause);
                                }
                            }
                            let decision_goal =
                                conversation_goal.as_deref().unwrap_or(decision_goal);
                            let mut bounded_fallback = None;
                            let semantic = if let (
                                Some(context),
                                TaskDecisionSource::Single { source, .. },
                            ) = (active_context.as_mut(), &mut *decision_source)
                            {
                                match context.prepare_with_model(
                                    decision_goal,
                                    observations,
                                    source,
                                    cancellation,
                                ) {
                                    Ok((projection, generated)) => {
                                        semantic_compacted |= generated;
                                        projection
                                    }
                                    Err(error)
                                        if error.kind() == io::ErrorKind::Interrupted
                                            || task_cancellation_requested(cancellation) =>
                                    {
                                        return selection_without_id(WorkspaceAction::Cancel);
                                    }
                                    Err(_) => {
                                        match context.bounded_observation_fallback(observations) {
                                            Ok(projection) => {
                                                bounded_fallback = projection;
                                                None
                                            }
                                            Err(_) => {
                                                return selection_without_id(
                                                    crate::brain::action_from_error(
                                                        crate::brain::ModelError::ObservationsTooLarge,
                                                    ),
                                                );
                                            }
                                        }
                                    }
                                }
                            } else {
                                None
                            };
                            let (decision_goal, model_observations) = semantic.as_ref().map_or(
                                (
                                    decision_goal,
                                    bounded_fallback.as_deref().unwrap_or(observations),
                                ),
                                |(goal, covered)| (goal.as_str(), &observations[*covered..]),
                            );
                            let model_started = Instant::now();
                            let selection = if stream_text_jsonl {
                                let item_id = format!("decision-{decisions}");
                                let mut emit_text = |text| {
                                    if output_error.is_none() && !**damaged {
                                        let event = StreamEvent::TextDelta {
                                            item_id: item_id.clone(),
                                            text,
                                        };
                                        if let Err(cause) = write_stream_event(writers, seq, event)
                                        {
                                            record_output_error(&mut output_error, cause);
                                        }
                                    }
                                };
                                decision_source.choose_action_with_text_deltas(
                                    decision_goal,
                                    model_observations,
                                    project_guidance,
                                    cancellation,
                                    &mut emit_text,
                                )
                            } else if let (true, TaskDecisionSource::Single { source, .. }) =
                                (frontend_answers && frontend_progress, &mut *decision_source)
                            {
                                let mut answer_remaining =
                                    crate::streaming::MAX_FRONTEND_RESULT_BYTES;
                                let mut summary_remaining =
                                    crate::streaming::MAX_FRONTEND_RESULT_BYTES;
                                let mut last_usage_progress = None;
                                let mut usage_progress_budget = 32;
                                source.choose_frontend_action(
                                    decision_goal,
                                    model_observations,
                                    project_guidance,
                                    cancellation,
                                    &mut |delta| {
                                        use crate::brain::FrontendDelta;
                                        let (delta, remaining, summary) = match delta {
                                            FrontendDelta::Usage(usage) => {
                                                if !usage_snapshots
                                                    || !usage_turn_announced
                                                    || **damaged
                                                    || usage_progress_budget == 0
                                                    || task_cancellation_requested(cancellation)
                                                {
                                                    return;
                                                }
                                                let reported = crate::core::usage::ReportedTokens {
                                                    input: usage.prompt_tokens,
                                                    output: usage.completion_tokens,
                                                    total: usage.total_tokens,
                                                };
                                                if reported == Default::default()
                                                    || last_usage_progress == Some(reported)
                                                {
                                                    return;
                                                }
                                                last_usage_progress = Some(reported);
                                                usage_progress_budget -= 1;
                                                let event = StreamEvent::TaskUsageProgress {
                                                    session_id: session_identity.to_string(),
                                                    task_id: task_id.to_string(),
                                                    turn_id: turn_id.to_string(),
                                                    decision: decisions as u64,
                                                    reported,
                                                    estimated_remaining_tokens: declared_window
                                                        .zip(reported.total)
                                                        .and_then(|(w, n)| w.checked_sub(n)),
                                                };
                                                if let Err(cause) =
                                                    write_stream_event(writers, seq, event)
                                                {
                                                    **damaged = true;
                                                    delivery_error.get_or_insert(cause);
                                                }
                                                return;
                                            }
                                            FrontendDelta::Answer(text) => {
                                                (text, &mut answer_remaining, None)
                                            }
                                            FrontendDelta::PublicSummary {
                                                item_index,
                                                part_index,
                                                text,
                                            } => (
                                                text,
                                                &mut summary_remaining,
                                                Some((item_index, part_index)),
                                            ),
                                        };
                                        if !usage_turn_announced
                                            || **damaged
                                            || *remaining == 0
                                            || task_cancellation_requested(cancellation)
                                        {
                                            return;
                                        }
                                        let mut clean = super::answer_chars(&delta).peekable();
                                        // Keep even escaped JSON below the typed frame limit.
                                        while clean.peek().is_some()
                                            && !task_cancellation_requested(cancellation)
                                        {
                                            let mut text = String::new();
                                            for _ in 0..crate::streaming::MAX_FRONTEND_DELTA_CHARS {
                                                let Some(&ch) = clean.peek() else { break };
                                                if ch.len_utf8() > *remaining {
                                                    *remaining = 0;
                                                    break;
                                                }
                                                text.push(ch);
                                                *remaining -= ch.len_utf8();
                                                clean.next();
                                            }
                                            if text.is_empty() {
                                                break;
                                            }
                                            let event =
                                                if let Some((item_index, part_index)) = summary {
                                                    StreamEvent::PublicReasoningSummaryDelta {
                                                        task_id: task_id.to_string(),
                                                        turn_id: turn_id.to_string(),
                                                        decision: decisions as u64,
                                                        item_index,
                                                        part_index,
                                                        text,
                                                    }
                                                } else {
                                                    StreamEvent::AssistantTextDelta {
                                                        task_id: task_id.to_string(),
                                                        turn_id: turn_id.to_string(),
                                                        decision: decisions as u64,
                                                        text,
                                                    }
                                                };
                                            if let Err(cause) =
                                                write_stream_event(writers, seq, event)
                                            {
                                                **damaged = true;
                                                delivery_error.get_or_insert(cause);
                                                break;
                                            }
                                        }
                                    },
                                )
                            } else {
                                decision_source.choose_action_with_metadata(
                                    decision_goal,
                                    model_observations,
                                    project_guidance,
                                    cancellation,
                                )
                            };
                            // Measure the decision, not delivery to a slow consumer.
                            let usage_elapsed_ms = model_usage_jsonl
                                .then(|| model_started.elapsed().as_millis() as u64);
                            let cancelled = task_cancellation_requested(cancellation);
                            let final_usage_route = usage_route.filter(|_| {
                                matches!(decision_source, TaskDecisionSource::Single { .. })
                            });
                            let usage = if track_usage
                                || active_context.is_some()
                                || (!cancelled && model_usage_jsonl)
                                || final_usage_route.is_some()
                            {
                                decision_source.take_token_usage()
                            } else {
                                None
                            };
                            if let Some(context) = active_context.as_mut() {
                                context.record_prompt_usage(
                                    usage.and_then(|usage| usage.prompt_tokens),
                                );
                            }
                            if let (Some((provider, model)), Some(usage)) = (
                                final_usage_route.filter(|_| {
                                    output_error.is_none() && !**damaged && usage_turn_announced
                                }),
                                usage,
                            ) {
                                let event = StreamEvent::TaskModelUsageFinal {
                                    task_id: task_id.to_string(),
                                    turn_id: turn_id.to_string(),
                                    decision: decisions as u64,
                                    attempt: 1,
                                    provider: provider.to_owned(),
                                    model: model.to_owned(),
                                    prompt_tokens: usage.prompt_tokens,
                                    completion_tokens: usage.completion_tokens,
                                    total_tokens: usage.total_tokens,
                                    cached_prompt_tokens: usage.cached_prompt_tokens,
                                    reasoning_completion_tokens: usage.reasoning_completion_tokens,
                                };
                                if let Err((cause, started)) =
                                    write_usage_stream_event(writers, seq, event)
                                {
                                    // Legacy CLI can continue after a wholly unsent report.
                                    // Opt-in frontends detach on any delivery failure.
                                    **damaged |= started || frontend_progress;
                                    if delivery_error.is_none() {
                                        **delivery_error = Some(cause);
                                    }
                                }
                            }
                            if track_usage {
                                // A final fallback attempt is not the cost of all attempted routes.
                                let counts = usage
                                    .filter(|_| {
                                        matches!(decision_source, TaskDecisionSource::Single { .. })
                                    })
                                    .unwrap_or_default();
                                let last = crate::core::usage::ReportedTokens {
                                    input: counts.prompt_tokens,
                                    output: counts.completion_tokens,
                                    total: counts.total_tokens,
                                };
                                turn_usage.observe(last);
                                if usage_snapshots
                                    && output_error.is_none()
                                    && !**damaged
                                    && usage_turn_announced
                                {
                                    let mut aggregate = previous_usage;
                                    aggregate.include(turn_usage);
                                    let event = StreamEvent::TaskUsageSnapshot {
                                        session_id: session_identity.to_string(),
                                        task_id: task_id.to_string(),
                                        turn_id: turn_id.to_string(),
                                        decision: decisions as u64,
                                        last,
                                        turn: turn_usage,
                                        session: aggregate,
                                        untracked_prior_turns,
                                        context: crate::core::usage::RequestContextUsage::new(
                                            last.input,
                                            declared_window,
                                            history_summarized || semantic.is_some(),
                                        ),
                                    };
                                    if let Err(cause) = write_stream_event(writers, seq, event) {
                                        **damaged = true;
                                        delivery_error.get_or_insert(cause);
                                    }
                                }
                            }
                            if cancelled || task_cancellation_requested(cancellation) {
                                return selection_without_id(WorkspaceAction::Cancel);
                            }
                            let action = selection.action.clone();
                            if std::mem::take(&mut semantic_compacted)
                                && frontend_progress
                                && usage_turn_announced
                                && !**damaged
                            {
                                let event = StreamEvent::TaskPhaseChanged {
                                    task_id: task_id.to_string(),
                                    turn_id: turn_id.to_string(),
                                    decision: decisions as u64,
                                    phase: TaskPhase::ContextCompacted,
                                };
                                if let Err(cause) = write_stream_event(writers, seq, event) {
                                    **damaged = true;
                                    delivery_error.get_or_insert(cause);
                                }
                            }
                            if let Some(report) = decision_source.take_observation_compaction() {
                                if frontend_progress && usage_turn_announced && !**damaged {
                                    let event = StreamEvent::TaskPhaseChanged {
                                        task_id: task_id.to_string(),
                                        turn_id: turn_id.to_string(),
                                        decision: decisions as u64,
                                        phase: TaskPhase::ContextCompacted,
                                    };
                                    if let Err(cause) = write_stream_event(writers, seq, event) {
                                        // Presentation failure is not an execution decision.
                                        **damaged = true;
                                        delivery_error.get_or_insert(cause);
                                    }
                                }
                                let event = serde_json::json!({
                                    "type": "observation_context_compacted",
                                    "decision": decisions,
                                    "original_bytes": report.original_bytes,
                                    "sent_bytes": report.sent_bytes,
                                    "compacted_fields": report.compacted_fields,
                                    "omitted_bytes": report.omitted_bytes,
                                });
                                if let Err(cause) = writeln!(
                                    writers.diagnostic(),
                                    "REJENTT_CONTEXT_COMPACTION {event}"
                                )
                                .and_then(|()| writers.diagnostic().flush())
                                {
                                    record_output_error(&mut output_error, cause);
                                    return selection_without_id(WorkspaceAction::Unsupported {
                                        action: "unable to display context compaction report"
                                            .to_owned(),
                                    });
                                }
                            }
                            if let Some(selection) = decision_source.current_selection() {
                                if last_reported_selection.as_ref() != Some(&selection) {
                                    let _ = writeln!(
                                        writers.diagnostic(),
                                        "rejentt: selected route {}/{} ({})",
                                        selection.provider.as_deref().unwrap_or("unknown"),
                                        selection.model,
                                        selection.reason.as_str()
                                    );
                                    last_reported_selection = Some(selection);
                                }
                            }
                            if let Some(elapsed_ms) = usage_elapsed_ms {
                                let event = model_usage_diagnostic(decisions, elapsed_ms, usage);
                                if let Err(cause) =
                                    writeln!(writers.diagnostic(), "REJENTT_MODEL_USAGE {event}")
                                        .and_then(|()| writers.diagnostic().flush())
                                {
                                    record_output_error(&mut output_error, cause);
                                    return selection_without_id(WorkspaceAction::Unsupported {
                                        action: "unable to display model usage event".to_owned(),
                                    });
                                }
                            }
                            if let Err(cause) = writeln!(
                                writers.human(),
                                "Model selected action: {}",
                                workspace_action_name(&action)
                            ) {
                                record_output_error(&mut output_error, cause);
                                return selection_without_id(WorkspaceAction::Unsupported {
                                    action: "unable to display model action".to_owned(),
                                });
                            }
                            if frontend_progress && usage_turn_announced && !**damaged {
                                let event = StreamEvent::TaskPhaseChanged {
                                    task_id: task_id.to_string(),
                                    turn_id: turn_id.to_string(),
                                    decision: decisions as u64,
                                    phase: TaskPhase::ActionSelected {
                                        operation: workspace_action_name(&action).to_owned(),
                                    },
                                };
                                if let Err(cause) = write_stream_event(writers, seq, event) {
                                    // Presentation failure is not an execution decision.
                                    **damaged = true;
                                    delivery_error.get_or_insert(cause);
                                }
                            }
                            return selection;
                        }
                        if let Err(cause) = if activity_jsonl {
                            writeln!(writers.diagnostic(), "action {decisions}/{max_actions}> ")
                        } else {
                            write!(writers.diagnostic(), "action {decisions}/{max_actions}> ")
                        }
                        .and_then(|()| writers.diagnostic().flush())
                        {
                            record_output_error(&mut output_error, cause);
                            return selection_without_id(WorkspaceAction::Unsupported {
                                action: "unable to display action prompt".to_owned(),
                            });
                        }

                        line.clear();
                        let action = match (&mut reader)
                            .take(MAX_TASK_ACTION_LINE_BYTES as u64 + 1)
                            .read_until(b'\n', &mut line)
                        {
                            Ok(0) => WorkspaceAction::Unsupported {
                                action: "end of input before the next action".to_owned(),
                            },
                            Ok(bytes_read) if bytes_read > MAX_TASK_ACTION_LINE_BYTES => {
                                WorkspaceAction::Unsupported {
                                    action: format!(
                                "action line exceeds limit of {MAX_TASK_ACTION_LINE_BYTES} bytes"
                            ),
                                }
                            }
                            Ok(_) => match std::str::from_utf8(&line) {
                                Ok(line) => parse_task_action(line),
                                Err(cause) => WorkspaceAction::Unsupported {
                                    action: format!("input error: {cause}"),
                                },
                            },
                            Err(cause) => WorkspaceAction::Unsupported {
                                action: format!("input error: {cause}"),
                            },
                        };
                        selection_without_id(action)
                    },
                };
                if frontend_progress && usage_turn_announced {
                    let owner_session = session.id();
                    let mut preview: Option<(uuid::Uuid, crate::streaming::ToolOutputPreview)> =
                        None;
                    let mut output =
                        |invocation: uuid::Uuid, chunk: crate::ProcessOutputChunk<'_>| {
                            let mut delivery = delivery.borrow_mut();
                            let (writers, seq, damaged, delivery_error) = &mut *delivery;
                            if **damaged {
                                return;
                            }
                            if preview.as_ref().is_none_or(|(key, _)| *key != invocation) {
                                preview = Some((invocation, Default::default()));
                            }
                            let preview = &mut preview.as_mut().expect("initialized invocation").1;
                            let sent = preview.frames(chunk.stream, chunk.bytes, |part, text| {
                                let event = StreamEvent::TaskToolOutput {
                                    session_id: owner_session.to_string(),
                                    task_id: task_id.to_string(),
                                    turn_id: turn_id.to_string(),
                                    invocation_id: invocation.to_string(),
                                    run_id: chunk.run_id.to_string(),
                                    output_sequence: chunk.sequence,
                                    output_part: part,
                                    stream: chunk.stream,
                                    text,
                                    truncated: false,
                                };
                                write_stream_event(writers, seq, event)
                            });
                            if let Err(error) = sent {
                                **damaged = true;
                                delivery_error.get_or_insert(error);
                            }
                        };
                    run_observed_permission_turn(
                        session,
                        task_id,
                        turn_id,
                        goal,
                        max_actions - actions_taken,
                        &mut decision_source,
                        permission_gate,
                        question_prompt.as_deref_mut(),
                        &mut |observation| {
                            let mut delivery = delivery.borrow_mut();
                            let (writers, seq, damaged, delivery_error) = &mut *delivery;
                            if **damaged {
                                return;
                            }
                            if let Err(error) = observation
                                .emit_events(owner_tool_output, |event| {
                                    write_stream_event(writers, seq, event)
                                })
                            {
                                **damaged = true;
                                delivery_error.get_or_insert(error);
                            }
                        },
                        owner_tool_output.then_some(&mut output),
                    )
                } else {
                    run_goal_turn_with_budget_and_question_prompt(
                        session,
                        task_id,
                        turn_id,
                        goal,
                        max_actions - actions_taken,
                        &mut decision_source,
                        permission_gate,
                        question_prompt.as_deref_mut(),
                    )
                }
                .map_err(io::Error::other)?
            };
            let stop_reason = result.stop_reason();
            let iteration_actions = result.actions_taken();
            (result, stop_reason, true, iteration_actions)
        };
        if track_usage && turn_usage.decisions != 0 {
            session.settle_decision_usage(task_id, turn_id, turn_usage);
            previous_usage.include(turn_usage);
        }
        actions_taken += iteration_actions;

        if reconcile_after_run {
            if stop_reason != GoalTurnStopReason::Cancelled {
                if let Some(decision_source) = task_decision_source.as_mut() {
                    decision_source
                        .reconcile_completed_turn(result.observations())
                        .map_err(io::Error::other)?;
                }
            }
            reconcile_task_state(session, task_id, stop_reason)?;
        }
        // Save an accepted pause before writing reports or events. Disconnecting
        // an output consumer must not discard the checkpoint.
        let pause_progress =
            if checkpoint_out.is_some() && stop_reason == GoalTurnStopReason::Continued {
                Some(advance_task_turn(
                    session,
                    task_id,
                    stop_reason,
                    checkpoint_out,
                ))
            } else {
                None
            };
        if verified {
            let observations = preceding_turns
                .iter()
                .chain(std::iter::once(&result))
                .flat_map(|turn| turn.observations());
            for observation in observations {
                if let Err(cause) =
                    write_observation(writers.human(), observation_number + 1, observation)
                {
                    if pause_progress.is_none() {
                        return Err(cause);
                    }
                    record_output_error(&mut output_error, cause);
                    break;
                }
                observation_number += 1;
            }
        }
        if activity_jsonl {
            if let Err(cause) =
                crate::streaming::write_activity_positions(session, writers.diagnostic())
            {
                record_output_error(&mut output_error, cause);
            }
        }
        if stream_events_jsonl && !usage_stream_damaged {
            // Reuse the authoritative metadata-only positions. Do not project
            // raw model deltas, tool arguments, or workspace observations.
            // This invocation's event stream is bound to the task being run.
            // A retained chat session may contain earlier completed tasks;
            // emitting their positions here makes single-task frontend
            // readers reject the stream before its current TaskOutcome.
            let current_task_id = task_id.to_string();
            let positions = crate::streaming::snapshot_positions(session)
                .into_iter()
                .filter(|position| position.task_id == current_task_id)
                .collect::<Vec<_>>();
            for position in &positions {
                if last_stream_positions
                    .iter()
                    .any(|old: &crate::streaming::ActivityPosition| old == position)
                {
                    continue;
                }
                let event = StreamEvent::ActivityPositionUpdated {
                    task_id: position.task_id.clone(),
                    lifecycle_position: position.lifecycle_position,
                    activity_position: position.activity_position,
                };
                if let Err(cause) = write_stream_event(writers, &mut stream_event_sequence, event) {
                    if frontend_progress {
                        usage_stream_damaged = true;
                        usage_delivery_error.get_or_insert(cause);
                    } else {
                        record_output_error(&mut output_error, cause);
                    }
                    break;
                }
            }
            last_stream_positions = positions;
        }

        // Retained native clients opt into typed cleanup evidence, independent
        // of provisional assistant streaming or raw tool output. Deliver only
        // after the authoritative result exists, before its terminal outcome.
        if report_process_settlement && !usage_stream_damaged {
            let settlement_start = result
                .observations()
                .len()
                .saturating_sub(result.settled_process_observations);
            for result in result
                .observations()
                .iter()
                .skip(settlement_start)
                .filter_map(|observation| match observation {
                    WorkspaceObservation::ProcessFinished { result } => Some(result),
                    _ => None,
                })
            {
                let event = StreamEvent::TaskProcessSettled {
                    task_id: task_id.to_string(),
                    turn_id: turn_id.to_string(),
                    run_id: result.run_id.to_string(),
                    profile: result.profile,
                    outcome: result.outcome,
                    cleanup_confirmed: result.cleanup_confirmed,
                    recovery_hold: result.recovery_hold,
                    retained_output_bytes: result.output_bytes,
                    truncated: result.truncated,
                };
                if let Err(cause) = write_stream_event(writers, &mut stream_event_sequence, event) {
                    usage_stream_damaged = true;
                    usage_delivery_error.get_or_insert(cause);
                    break;
                }
            }
        }

        if task_history_events && output_error.is_none() && !usage_stream_damaged {
            if let Err(cause) = write_live_history(
                session,
                task_id,
                &mut live_history_cursor,
                writers,
                &mut stream_event_sequence,
            ) {
                if frontend_progress {
                    usage_stream_damaged = true;
                    usage_delivery_error.get_or_insert(cause);
                } else {
                    record_output_error(&mut output_error, cause);
                }
            }
        }

        let pause_progress = match pause_progress {
            Some(Ok(progress)) => Some(progress),
            Some(Err(checkpoint_error)) => {
                return match output_error.take() {
                    Some(output_error) => Err(io::Error::other(format!(
                        "pause checkpoint write failed: {checkpoint_error}; output delivery also failed: {output_error}"
                    ))),
                    None => Err(checkpoint_error),
                };
            }
            None => None,
        };
        if let Some(cause) = output_error.take() {
            return Err(cause);
        }
        if !verified {
            for observation in result.observations().iter().skip(displayed_observations) {
                write_observation(writers.human(), observation_number + 1, observation)?;
                observation_number += 1;
            }
        }
        turn_results.extend(preceding_turns);
        turn_results.push(result);

        let progress = match pause_progress {
            Some(progress) => progress,
            None => advance_task_turn(session, task_id, stop_reason, checkpoint_out)?,
        };
        match progress {
            TaskTurnProgress::Next(next_turn_id) => {
                turn_id = next_turn_id;
                // Only the combined opt-in needs each continued turn's
                // start. Preserve the original startup-only event otherwise.
                if task_start_event
                    && (usage_route.is_some() || usage_snapshots)
                    && !usage_stream_damaged
                {
                    let start = StreamEvent::TurnStarted {
                        task_id: task_id.to_string(),
                        turn_id: turn_id.to_string(),
                    };
                    usage_turn_announced = true;
                    if let Err((cause, started)) =
                        write_usage_stream_event(writers, &mut stream_event_sequence, start)
                    {
                        // A missing boundary cannot advertise usage for the
                        // new turn. Neither failure changes execution.
                        usage_turn_announced = false;
                        usage_stream_damaged |= started || frontend_progress;
                        usage_delivery_error.get_or_insert(cause);
                    }
                }
            }
            TaskTurnProgress::Paused(path) => {
                paused_checkpoint = Some(path);
                break;
            }
            TaskTurnProgress::Stopped => break,
        }
    }

    if task_outcome_events && !usage_stream_damaged {
        if let Some(event) =
            project_task_outcome(session, task_id, turn_id, paused_checkpoint.is_some())?
        {
            if let Err(cause) = write_stream_event(writers, &mut stream_event_sequence, event) {
                if !frontend_progress {
                    return Err(cause);
                }
                usage_delivery_error.get_or_insert(cause);
            }
        }
    }
    Ok(TaskTurnRun {
        turn_id,
        turn_results,
        verified_report,
        paused_checkpoint,
        actions_taken,
        usage_delivery_error,
    })
}

fn write_live_history(
    session: &TaskSession,
    task_id: uuid::Uuid,
    cursor: &mut Option<TaskHistoryCursor>,
    writers: &mut TaskOutput<'_>,
    sequence: &mut u64,
) -> io::Result<()> {
    loop {
        let page =
            prepare_live_task_history_page(session, task_id, *cursor, MAX_HISTORY_PAGE_PER_LOG)
                .map_err(io::Error::other)?;
        let progress = page
            .deliver_with(|event| {
                write_stream_event(writers, sequence, event).map_err(EmitError::Sink)
            })
            .map_err(|failure| {
                *cursor = Some(failure.acknowledged);
                match failure.cause {
                    EmitError::Sink(error) => error,
                    EmitError::SequenceExhausted => {
                        io::Error::other("stream event sequence exhausted")
                    }
                }
            })?;
        *cursor = Some(progress.acknowledged);
        if !progress.has_more {
            return Ok(());
        }
    }
}

enum TaskTurnProgress {
    Next(uuid::Uuid),
    Paused(PathBuf),
    Stopped,
}

fn advance_task_turn(
    session: &mut TaskSession,
    task_id: uuid::Uuid,
    stop_reason: GoalTurnStopReason,
    checkpoint_out: Option<&Path>,
) -> io::Result<TaskTurnProgress> {
    if stop_reason != GoalTurnStopReason::Continued {
        return Ok(TaskTurnProgress::Stopped);
    }
    if let Some(path) = checkpoint_out {
        let checkpoint = prepare_checkpoint_for_pause(session, task_id)?;
        write_task_checkpoint(path, &checkpoint)?;
        return Ok(TaskTurnProgress::Paused(path.to_path_buf()));
    }
    let task = session
        .get_task_mut(task_id)
        .ok_or_else(|| io::Error::other("task was not found in its session"))?;
    let turn_id = task.create_turn().map_err(io::Error::other)?;
    task.transition_turn(turn_id, TurnState::Running)
        .map_err(io::Error::other)?;
    Ok(TaskTurnProgress::Next(turn_id))
}

struct CliDecisionSource<'a, F> {
    source: &'a mut Option<TaskDecisionSource>,
    decide: F,
}

impl<F> BoundedDecisionSource for CliDecisionSource<'_, F>
where
    F: FnMut(
        &mut Option<TaskDecisionSource>,
        &str,
        &[WorkspaceObservation],
        Option<&str>,
        Option<&AtomicBool>,
    ) -> DecisionSelection,
{
    fn choose_action(
        &mut self,
        goal: &str,
        observations: &[WorkspaceObservation],
    ) -> WorkspaceAction {
        (self.decide)(self.source, goal, observations, None, None).action
    }

    fn discard_unexecuted_action(&mut self, action: &WorkspaceAction) -> bool {
        self.source
            .as_mut()
            .is_none_or(|source| source.discard_unexecuted_action(action))
    }

    fn needs_root_project_guidance(&self) -> bool {
        self.source.is_some()
    }

    fn choose_action_with_root_project_guidance(
        &mut self,
        goal: &str,
        observations: &[WorkspaceObservation],
        guidance: Option<&str>,
    ) -> WorkspaceAction {
        (self.decide)(self.source, goal, observations, guidance, None).action
    }

    fn choose_action_with_cancellation(
        &mut self,
        goal: &str,
        observations: &[WorkspaceObservation],
        guidance: Option<&str>,
        cancellation: Option<&AtomicBool>,
    ) -> WorkspaceAction {
        self.choose_action_with_metadata(goal, observations, guidance, cancellation)
            .action
    }

    fn choose_action_with_metadata(
        &mut self,
        goal: &str,
        observations: &[WorkspaceObservation],
        guidance: Option<&str>,
        cancellation: Option<&AtomicBool>,
    ) -> DecisionSelection {
        let selection = (self.decide)(self.source, goal, observations, guidance, cancellation);
        if task_cancellation_requested(cancellation) {
            selection_without_id(WorkspaceAction::Cancel)
        } else {
            selection
        }
    }
}

fn selection_without_id(action: WorkspaceAction) -> DecisionSelection {
    DecisionSelection {
        action,
        tool_call_id: None,
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use crate::brain::{AdapterId, ModelDecisionSource, ProviderDecisionSource};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    struct MetadataProbe;

    impl BoundedDecisionSource for MetadataProbe {
        fn choose_action(
            &mut self,
            _goal: &str,
            _observations: &[WorkspaceObservation],
        ) -> WorkspaceAction {
            WorkspaceAction::Continue
        }

        fn choose_action_with_metadata(
            &mut self,
            _goal: &str,
            _observations: &[WorkspaceObservation],
            _guidance: Option<&str>,
            _cancellation: Option<&AtomicBool>,
        ) -> crate::contracts::goal_turn::DecisionSelection {
            crate::contracts::goal_turn::DecisionSelection {
                action: WorkspaceAction::Continue,
                tool_call_id: Some(
                    crate::contracts::tool_call_id::ToolCallId::parse("cli-source-call")
                        .expect("valid fixture call ID"),
                ),
            }
        }
    }

    impl ProviderDecisionSource for MetadataProbe {}

    struct CancellationProbe {
        cancellation: Arc<AtomicBool>,
        forwarded: Arc<AtomicBool>,
    }

    impl BoundedDecisionSource for CancellationProbe {
        fn choose_action(
            &mut self,
            _goal: &str,
            _observations: &[WorkspaceObservation],
        ) -> WorkspaceAction {
            WorkspaceAction::Continue
        }

        fn needs_root_project_guidance(&self) -> bool {
            true
        }

        fn choose_action_with_root_project_guidance(
            &mut self,
            _goal: &str,
            _observations: &[WorkspaceObservation],
            _guidance: Option<&str>,
        ) -> WorkspaceAction {
            self.cancellation.store(true, Ordering::SeqCst);
            WorkspaceAction::Continue
        }

        fn choose_action_with_cancellation(
            &mut self,
            _goal: &str,
            _observations: &[WorkspaceObservation],
            _guidance: Option<&str>,
            cancellation: Option<&AtomicBool>,
        ) -> WorkspaceAction {
            self.forwarded
                .store(cancellation.is_some(), Ordering::SeqCst);
            if let Some(cancellation) = cancellation {
                cancellation.store(true, Ordering::SeqCst);
            }
            WorkspaceAction::Continue
        }
    }

    impl ProviderDecisionSource for CancellationProbe {}

    #[test]
    fn cli_decision_wrapper_forwards_cancellation_to_the_selected_provider() {
        let cancellation = Arc::new(AtomicBool::new(false));
        let forwarded = Arc::new(AtomicBool::new(false));
        let model_source = ModelDecisionSource::from_source_for_test(
            AdapterId::new("cli-cancellation-test"),
            CancellationProbe {
                cancellation: Arc::clone(&cancellation),
                forwarded: Arc::clone(&forwarded),
            },
        );
        let mut task_source = Some(TaskDecisionSource::Single {
            source: model_source,
            selection: None,
        });
        let callback_cancellation = Arc::clone(&cancellation);
        let mut source = CliDecisionSource {
            source: &mut task_source,
            decide: move |source: &mut Option<TaskDecisionSource>,
                          goal: &str,
                          observations: &[WorkspaceObservation],
                          guidance: Option<&str>,
                          cancellation: Option<&AtomicBool>| {
                let selection = source
                    .as_mut()
                    .expect("model decision source")
                    .choose_action_with_metadata(goal, observations, guidance, cancellation);
                if task_cancellation_requested(cancellation)
                    || callback_cancellation.load(Ordering::SeqCst)
                {
                    selection_without_id(WorkspaceAction::Cancel)
                } else {
                    selection
                }
            },
        };

        let action = source.choose_action_with_cancellation("goal", &[], None, Some(&cancellation));

        assert_eq!(action, WorkspaceAction::Cancel);
        assert!(forwarded.load(Ordering::SeqCst));
    }

    #[test]
    fn cli_decision_wrapper_forwards_the_selected_call_id() {
        let model_source = ModelDecisionSource::from_source_for_test(
            AdapterId::new("cli-call-id-test"),
            MetadataProbe,
        );
        let mut task_source = Some(TaskDecisionSource::Single {
            source: model_source,
            selection: None,
        });
        let mut source = CliDecisionSource {
            source: &mut task_source,
            decide: |source: &mut Option<TaskDecisionSource>,
                     goal: &str,
                     observations: &[WorkspaceObservation],
                     guidance: Option<&str>,
                     cancellation: Option<&AtomicBool>| {
                source
                    .as_mut()
                    .expect("task decision source")
                    .choose_action_with_metadata(goal, observations, guidance, cancellation)
            },
        };

        let selection = source.choose_action_with_metadata("goal", &[], None, None);

        assert_eq!(selection.action, WorkspaceAction::Continue);
        assert_eq!(
            selection
                .tool_call_id
                .as_ref()
                .map(crate::contracts::tool_call_id::ToolCallId::as_str),
            Some("cli-source-call")
        );
    }

    #[test]
    fn task_decision_source_forwards_the_selected_call_id() {
        let model_source = ModelDecisionSource::from_source_for_test(
            AdapterId::new("task-call-id-test"),
            MetadataProbe,
        );
        let mut source = TaskDecisionSource::Single {
            source: model_source,
            selection: None,
        };

        let selection = source.choose_action_with_metadata("goal", &[], None, None);

        assert_eq!(selection.action, WorkspaceAction::Continue);
        assert_eq!(
            selection
                .tool_call_id
                .as_ref()
                .map(crate::contracts::tool_call_id::ToolCallId::as_str),
            Some("cli-source-call")
        );
    }
}

#[cfg(test)]
mod text_stream_tests {
    use super::*;
    use crate::brain::{
        AdapterId, ModelDecisionSource, ModelError, ModelTokenUsage, ProviderDecisionSource,
    };
    use crate::streaming::StreamEnvelope;
    use crate::task_lifecycle::{TaskState, TurnOutcome};
    use crate::tools::permission_policy::PermissionMode;
    use serde_json::Value;
    use std::cell::RefCell;
    use std::io::{Cursor, Write};
    use std::rc::Rc;

    #[path = "provider_loopback_tests.rs"]
    mod provider_loopback_tests;

    #[cfg(unix)]
    #[test]
    fn real_retained_process_settlement_is_opt_in_metadata_before_outcome() {
        struct YieldingDecision(crate::tools::process::HostProcessRequest);
        impl BoundedDecisionSource for YieldingDecision {
            fn choose_action(
                &mut self,
                _goal: &str,
                observations: &[WorkspaceObservation],
            ) -> WorkspaceAction {
                if observations.is_empty() {
                    WorkspaceAction::ExecCommand {
                        request: self.0.clone(),
                    }
                } else {
                    assert!(
                        matches!(&observations[0], WorkspaceObservation::ProcessFinished { result } if result.outcome == crate::ProcessOutcome::Running)
                    );
                    std::thread::sleep(std::time::Duration::from_millis(850));
                    WorkspaceAction::Complete {
                        result: "completed".into(),
                    }
                }
            }
        }
        impl ProviderDecisionSource for YieldingDecision {}

        for opt_in in [false, true] {
            let workspace = crate::test_support::TempDir::with_prefix("rejentt-settlement-stream-");
            let state =
                crate::test_support::TempDir::with_prefix("rejentt-settlement-stream-state-");
            let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
            session.close_processes_on_retained_turn_end();
            let task = session.create_task("process settlement fixture");
            let task_id = task.id();
            task.transition(TaskState::Running).unwrap();
            let turn_id = task.create_turn().unwrap();
            task.transition_turn(turn_id, TurnState::Running).unwrap();
            use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};
            let policy = TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest);
            session
                .set_task_execution_policy(task_id, policy.clone())
                .unwrap();
            let request = crate::tools::process::HostProcessRequest::new_shell(
                "printf first; sleep 0.6; printf 'private-fixture-tail'".into(),
                None,
                Some("/bin/sh".into()),
                Some(false),
            )
            .unwrap()
            .with_yield_time_ms(250);
            let source = ModelDecisionSource::from_source_for_test(
                AdapterId::new("retained-settlement-stream-test"),
                YieldingDecision(request),
            );
            let mut model_source = None;
            let mut task_source = Some(TaskDecisionSource::Single {
                source,
                selection: None,
            });
            let route = crate::frontend::session_model::SessionModelRoute {
                provider: "ollama".into(),
                model: "fixture-model".into(),
                connection_binding: None,
            };
            let goal = "process settlement fixture";
            let context = crate::cli::chat_context::prepare(&session, &route, goal).unwrap();
            let report = RefCell::new(None);
            let pending = super::super::PendingChatContext {
                context,
                model_goal: goal.into(),
                report_process_settlement: opt_in,
                owner_tool_output: false,
                path: state.path().join("summary"),
                cancelled: &|| false,
                report: &report,
            };
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut input = io::empty();
            let mut writers = TaskOutput::new(&mut stdout, &mut stderr, true);
            let mut gate = ActionPermissionGate::with_execution_policy(policy, false, None);
            let run = run_task_turns(
                &mut session,
                BufReader::new(&mut input),
                &mut writers,
                &mut gate,
                TaskTurnOptions {
                    task_id,
                    goal,
                    pending_chat_context: Some(pending),
                    max_actions: 3,
                    verified: false,
                    verify_files: &[],
                    checkpoint_out: None,
                    activity_jsonl: false,
                    stream_events_jsonl: true,
                    stream_text_jsonl: false,
                    task_start_event: true,
                    task_outcome_events: true,
                    task_history_events: true,
                    history_start: None,
                    model_usage_jsonl: false,
                    usage_route: None,
                    frontend_progress: true,
                    usage_snapshots: true,
                    frontend_answers: false,
                    question_prompt: None,
                },
                TaskTurnSources {
                    turn_id,
                    model_source: &mut model_source,
                    task_decision_source: &mut task_source,
                    task_cancellation: None,
                    initial_selection: None,
                },
            )
            .unwrap();
            let turn_result = &run.turn_results[0];
            let settlement_start = turn_result
                .observations()
                .len()
                .saturating_sub(turn_result.settled_process_observations);
            let settled = turn_result
                .observations()
                .iter()
                .skip(settlement_start)
                .find_map(|observation| match observation {
                    WorkspaceObservation::ProcessFinished { result } => Some(result),
                    _ => None,
                })
                .unwrap();
            assert_eq!(settled.outcome, crate::ProcessOutcome::Exited(0));
            assert!(settled.cleanup_confirmed);
            assert_eq!(settled.stdout, "private-fixture-tail");
            let events: Vec<StreamEnvelope> = std::str::from_utf8(&stdout)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let outcome_position = events
                .iter()
                .position(|event| {
                    matches!(
                        event.event,
                        StreamEvent::TaskOutcome {
                            outcome: crate::streaming::TaskInvocationOutcome::Succeeded,
                            ..
                        }
                    )
                })
                .unwrap();
            let matching: Vec<_> = events
                .iter()
                .enumerate()
                .filter(|(_, event)| matches!(event.event, StreamEvent::TaskProcessSettled { .. }))
                .collect();
            assert_eq!(matching.len(), usize::from(opt_in));
            if opt_in {
                let (position, event) = matching[0];
                assert!(position < outcome_position);
                assert_eq!(
                    event.event,
                    StreamEvent::TaskProcessSettled {
                        task_id: task_id.to_string(),
                        turn_id: turn_id.to_string(),
                        run_id: settled.run_id.to_string(),
                        profile: settled.profile,
                        outcome: settled.outcome,
                        cleanup_confirmed: true,
                        recovery_hold: false,
                        retained_output_bytes: settled.output_bytes,
                        truncated: settled.truncated,
                    }
                );
            }
            assert!(!String::from_utf8_lossy(&stdout).contains("private-fixture-tail"));
            assert!(String::from_utf8_lossy(&stderr).contains("private-fixture-tail"));
        }
    }

    #[derive(Default)]
    struct TextDecisionCalls {
        metadata: usize,
        streaming: usize,
    }

    struct TextDecisionProbe {
        calls: Rc<RefCell<TextDecisionCalls>>,
        continue_after_text: bool,
    }

    fn text_decision(continue_after_text: bool) -> crate::contracts::goal_turn::DecisionSelection {
        crate::contracts::goal_turn::DecisionSelection {
            action: if continue_after_text {
                WorkspaceAction::Continue
            } else {
                WorkspaceAction::Complete {
                    result: "validated final action".to_owned(),
                }
            },
            tool_call_id: (!continue_after_text).then(|| {
                crate::contracts::tool_call_id::ToolCallId::parse("call_text_turn")
                    .expect("valid fixture call ID")
            }),
        }
    }

    impl BoundedDecisionSource for TextDecisionProbe {
        fn choose_action(
            &mut self,
            _goal: &str,
            _observations: &[WorkspaceObservation],
        ) -> WorkspaceAction {
            text_decision(self.continue_after_text).action
        }

        fn choose_action_with_metadata(
            &mut self,
            _goal: &str,
            _observations: &[WorkspaceObservation],
            _guidance: Option<&str>,
            _cancellation: Option<&AtomicBool>,
        ) -> crate::contracts::goal_turn::DecisionSelection {
            self.calls.borrow_mut().metadata += 1;
            text_decision(self.continue_after_text)
        }
    }

    impl ProviderDecisionSource for TextDecisionProbe {
        fn supports_text_deltas(&self) -> bool {
            true
        }

        fn choose_action_with_text_deltas(
            &mut self,
            _goal: &str,
            _observations: &[WorkspaceObservation],
            _guidance: Option<&str>,
            _cancellation: Option<&AtomicBool>,
            on_text: &mut dyn FnMut(String),
        ) -> Result<crate::contracts::goal_turn::DecisionSelection, ModelError> {
            self.calls.borrow_mut().streaming += 1;
            on_text("preview ".to_owned());
            on_text("text".to_owned());
            Ok(text_decision(self.continue_after_text))
        }
    }

    fn run_text_decision_turn_to_sink(
        stream_text_jsonl: bool,
        checkpoint_out: Option<&Path>,
        continue_after_text: bool,
        stdout: &mut dyn Write,
    ) -> (
        io::Result<TaskTurnRun>,
        TaskSession,
        uuid::Uuid,
        Rc<RefCell<TextDecisionCalls>>,
        crate::test_support::TempDir,
    ) {
        let calls = Rc::new(RefCell::new(TextDecisionCalls::default()));
        let model_source = ModelDecisionSource::from_source_for_test(
            AdapterId::new("cli-text-stream-test"),
            TextDecisionProbe {
                calls: Rc::clone(&calls),
                continue_after_text,
            },
        );
        let (run, session, task_id, workspace) = drive_text_source(
            model_source,
            stream_text_jsonl,
            checkpoint_out,
            continue_after_text,
            false,
            stdout,
        );
        (run, session, task_id, calls, workspace)
    }

    struct TestTaskOutput<'a> {
        stdout: &'a mut dyn Write,
        stderr: &'a mut dyn Write,
        usage_route: Option<(&'static str, &'a str)>,
        model_usage_jsonl: bool,
        task_start_event: bool,
        cancellation: Option<&'a AtomicBool>,
        frontend_progress: bool,
    }

    fn drive_text_source(
        model_source: ModelDecisionSource,
        stream_text_jsonl: bool,
        checkpoint_out: Option<&Path>,
        continue_after_text: bool,
        task_outcome_events: bool,
        stdout: &mut dyn Write,
    ) -> (
        io::Result<TaskTurnRun>,
        TaskSession,
        uuid::Uuid,
        crate::test_support::TempDir,
    ) {
        drive_text_source_to_outputs(
            model_source,
            stream_text_jsonl,
            checkpoint_out,
            continue_after_text,
            task_outcome_events,
            TestTaskOutput {
                frontend_progress: false,
                stdout,
                stderr: &mut Vec::new(),
                usage_route: None,
                model_usage_jsonl: false,
                task_start_event: false,
                cancellation: None,
            },
        )
    }

    fn drive_text_source_to_outputs(
        model_source: ModelDecisionSource,
        stream_text_jsonl: bool,
        checkpoint_out: Option<&Path>,
        continue_after_text: bool,
        task_outcome_events: bool,
        outputs: TestTaskOutput<'_>,
    ) -> (
        io::Result<TaskTurnRun>,
        TaskSession,
        uuid::Uuid,
        crate::test_support::TempDir,
    ) {
        let workspace = crate::test_support::TempDir::with_prefix("rejentt-cli-text-stream-");
        drive_in_workspace(
            model_source,
            stream_text_jsonl,
            checkpoint_out,
            continue_after_text,
            task_outcome_events,
            outputs,
            workspace,
        )
    }

    fn drive_in_workspace(
        model_source: ModelDecisionSource,
        stream_text_jsonl: bool,
        checkpoint_out: Option<&Path>,
        continue_after_text: bool,
        task_outcome_events: bool,
        outputs: TestTaskOutput<'_>,
        workspace: crate::test_support::TempDir,
    ) -> (
        io::Result<TaskTurnRun>,
        TaskSession,
        uuid::Uuid,
        crate::test_support::TempDir,
    ) {
        let mut session = TaskSession::new_in_workspace(workspace.path()).expect("bind workspace");
        let (task_id, turn_id) = {
            let task = session.create_task("render the provider preview");
            task.transition(TaskState::Running).expect("start task");
            let task_id = task.id();
            let turn_id = task.create_turn().expect("create turn");
            task.transition_turn(turn_id, TurnState::Running)
                .expect("start turn");
            (task_id, turn_id)
        };
        if stream_text_jsonl {
            assert!(model_source.supports_text_deltas());
        }
        let run = {
            let mut model_source_for_turn = None;
            let mut task_decision_source = Some(TaskDecisionSource::Single {
                source: model_source,
                selection: None,
            });
            let mut input = Cursor::new(Vec::<u8>::new());
            let mut writers = TaskOutput::new(outputs.stdout, outputs.stderr, true);
            let mut permission_gate = ActionPermissionGate::new(PermissionMode::Ask, false, None);

            run_task_turns(
                &mut session,
                BufReader::new(&mut input),
                &mut writers,
                &mut permission_gate,
                TaskTurnOptions {
                    task_id,
                    goal: "render the provider preview",
                    pending_chat_context: None,
                    // A Continue at the end of the action budget is a failed
                    // turn; leave room for the accepted pause path exercised
                    // by the checkpoint regression below.
                    max_actions: if continue_after_text { 2 } else { 1 },
                    verified: false,
                    verify_files: &[],
                    checkpoint_out,
                    activity_jsonl: false,
                    stream_events_jsonl: true,
                    task_history_events: false,
                    history_start: None,
                    stream_text_jsonl,
                    task_start_event: outputs.task_start_event,
                    task_outcome_events,
                    model_usage_jsonl: outputs.model_usage_jsonl,
                    usage_route: outputs.usage_route,
                    frontend_progress: outputs.frontend_progress,
                    usage_snapshots: outputs.frontend_progress,
                    frontend_answers: outputs.frontend_progress,
                    question_prompt: None,
                },
                TaskTurnSources {
                    turn_id,
                    model_source: &mut model_source_for_turn,
                    task_decision_source: &mut task_decision_source,
                    task_cancellation: outputs.cancellation,
                    initial_selection: None,
                },
            )
        };

        (run, session, task_id, workspace)
    }

    fn run_text_decision_turn(
        stream_text_jsonl: bool,
    ) -> (
        Vec<u8>,
        crate::harness::execution::GoalTurnResult,
        Rc<RefCell<TextDecisionCalls>>,
    ) {
        let mut stdout = Vec::new();
        let (run, _session, _task_id, calls, _workspace) =
            run_text_decision_turn_to_sink(stream_text_jsonl, None, false, &mut stdout);
        let run = run.expect("turn completes");
        let turn = run.turn_results.into_iter().next().unwrap();
        (stdout, turn, calls)
    }

    struct UsageProbe {
        report: Option<ModelTokenUsage>,
        following_report: Option<ModelTokenUsage>,
        ready: bool,
        continue_after_usage: bool,
        cancel_after_usage: Option<std::sync::Arc<AtomicBool>>,
    }
    impl BoundedDecisionSource for UsageProbe {
        fn choose_action(
            &mut self,
            _goal: &str,
            _observations: &[WorkspaceObservation],
        ) -> WorkspaceAction {
            if self.ready {
                self.report = self.following_report.take();
            }
            self.ready = true;
            if let Some(flag) = &self.cancel_after_usage {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            if std::mem::take(&mut self.continue_after_usage) {
                WorkspaceAction::Continue
            } else {
                WorkspaceAction::Complete {
                    result: "task done".to_owned(),
                }
            }
        }
    }
    impl ProviderDecisionSource for UsageProbe {
        fn supports_text_deltas(&self) -> bool {
            true
        }

        fn take_token_usage(&mut self) -> Option<ModelTokenUsage> {
            if self.ready {
                self.report.take()
            } else {
                None
            }
        }
    }

    fn continuing_usage_probe() -> ModelDecisionSource {
        ModelDecisionSource::from_source_for_test(
            AdapterId::new("usage-two-turns"),
            UsageProbe {
                report: Some(ModelTokenUsage {
                    prompt_tokens: Some(7),
                    ..ModelTokenUsage::default()
                }),
                following_report: Some(ModelTokenUsage {
                    completion_tokens: Some(0),
                    ..ModelTokenUsage::default()
                }),
                ready: false,
                continue_after_usage: true,
                cancel_after_usage: None,
            },
        )
    }

    #[test]
    fn frontend_progress_has_correlated_boundaries_even_without_usage() {
        let mut stdout = Vec::new();
        let (run, session, task_id, workspace) = drive_text_source_to_outputs(
            continuing_usage_probe(),
            false,
            None,
            true,
            true,
            TestTaskOutput {
                frontend_progress: true,
                stdout: &mut stdout,
                stderr: &mut Vec::new(),
                usage_route: None,
                model_usage_jsonl: false,
                task_start_event: true,
                cancellation: None,
            },
        );
        let run = run.unwrap();
        let mut reader = crate::streaming::JsonlEventReader::new(
            stdout.as_slice(),
            std::num::NonZeroUsize::new(4096).unwrap(),
        );
        let mut active = None;
        let mut phases = Vec::new();
        let mut sequence = 0;
        let mut snapshots = Vec::new();
        while let Some(frame) = reader.next_event().unwrap() {
            sequence += 1;
            assert_eq!(frame.sequence, sequence);
            match frame.event {
                StreamEvent::TurnStarted {
                    task_id: task,
                    turn_id,
                } => {
                    assert_eq!(task, task_id.to_string());
                    active = Some(turn_id);
                }
                StreamEvent::TaskPhaseChanged {
                    task_id: task,
                    turn_id,
                    decision,
                    phase,
                } => {
                    assert_eq!(task, task_id.to_string());
                    assert_eq!(active.as_ref(), Some(&turn_id));
                    phases.push((decision, phase));
                }
                StreamEvent::TaskUsageSnapshot {
                    session_id,
                    task_id: task,
                    turn_id,
                    decision,
                    last,
                    turn,
                    session: aggregate,
                    untracked_prior_turns,
                    context,
                } => {
                    assert_eq!(session_id, session.id().to_string());
                    assert_eq!(task, task_id.to_string());
                    assert_eq!(active.as_ref(), Some(&turn_id));
                    assert_eq!(untracked_prior_turns, 0);
                    assert_eq!(context.reported_input_tokens, last.input);
                    assert_eq!(context.estimated_remaining_tokens, None);
                    snapshots.push((decision, last, turn, aggregate));
                }
                _ => {}
            }
        }
        assert_eq!(active, Some(run.turn_id.to_string()));
        assert_eq!(snapshots.len(), 2);
        assert_eq!((snapshots[0].0, snapshots[0].1.input), (1, Some(7)));
        assert_eq!((snapshots[1].0, snapshots[1].1.output), (2, Some(0)));
        assert_eq!(snapshots[1].2.decisions, 1);
        assert_eq!(snapshots[1].2.reported.output, Some(0));
        assert_eq!(snapshots[1].3.decisions, 2);
        assert_eq!(snapshots[1].3.reported, Default::default());
        assert_eq!(session.decision_usage(), (snapshots[1].3, 0));
        let root = crate::tools::capture_workspace_root_at(workspace.path()).unwrap();
        let mut bytes = Vec::new();
        session.export_chat_checkpoint(&mut bytes).unwrap();
        let resumed = TaskSession::restore_chat_checkpoint(bytes.as_slice(), &root).unwrap();
        assert_eq!(resumed.decision_usage(), session.decision_usage());
        let legacy = session.export_checkpoint().unwrap();
        let restored = TaskSession::restore_chat_checkpoint(legacy.as_slice(), &root).unwrap();
        assert_eq!(restored.decision_usage(), (Default::default(), 2));
        let mut injected: serde_json::Value = serde_json::from_slice(&legacy).unwrap();
        injected["tasks"][0]["turns"][0]["decision_usage"] =
            serde_json::to_value(snapshots[0].2).unwrap();
        let injected = serde_json::to_vec(&injected).unwrap();
        assert!(TaskSession::restore_chat_checkpoint(injected.as_slice(), &root).is_err());
        assert!(TaskSession::restore_checkpoint_in_workspace(&injected, workspace.path()).is_err());
        assert_eq!(
            phases,
            vec![
                (1, TaskPhase::SelectingAction),
                (
                    1,
                    TaskPhase::ActionSelected {
                        operation: "continue".into(),
                    },
                ),
                (2, TaskPhase::SelectingAction),
                (
                    2,
                    TaskPhase::ActionSelected {
                        operation: "complete_task".into(),
                    },
                ),
            ]
        );
    }

    #[test]
    fn frontend_delivery_failure_respects_execution_boundary() {
        struct RejectFrame {
            target: usize,
            writes: usize,
            partial: bool,
            reject_flush: bool,
            bytes: Vec<u8>,
        }
        impl Write for RejectFrame {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.writes += 1;
                if self.writes == self.target && self.partial {
                    return self.bytes.write(&bytes[..bytes.len().min(7)]);
                }
                if self.writes == self.target + usize::from(self.partial) {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                self.bytes.write(bytes)
            }
            fn flush(&mut self) -> io::Result<()> {
                if self.reject_flush {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                Ok(())
            }
        }

        // A rejected initial boundary must not invoke the decision source,
        // whether delivery fails before writing, mid-frame, or on flush.
        for (partial, reject_flush) in [(false, false), (true, false), (false, true)] {
            let mut stdout = RejectFrame {
                target: if reject_flush { usize::MAX } else { 1 },
                writes: 0,
                partial,
                reject_flush,
                bytes: Vec::new(),
            };
            let calls = Rc::new(RefCell::new(TextDecisionCalls::default()));
            let source = ModelDecisionSource::from_source_for_test(
                AdapterId::new("frontend-start-failure"),
                TextDecisionProbe {
                    calls: Rc::clone(&calls),
                    continue_after_text: false,
                },
            );
            let (run, _, _, _) = drive_text_source_to_outputs(
                source,
                false,
                None,
                false,
                true,
                TestTaskOutput {
                    frontend_progress: true,
                    stdout: &mut stdout,
                    stderr: &mut Vec::new(),
                    usage_route: None,
                    model_usage_jsonl: false,
                    task_start_event: true,
                    cancellation: None,
                },
            );
            let error = run.err().expect("initial delivery must stop execution");
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(calls.borrow().metadata, 0);
            assert_eq!(calls.borrow().streaming, 0);
            assert_eq!(stdout.writes, 1 + usize::from(partial));
        }

        // Obtain the exact normal frame count, including lifecycle/position
        // events between continued turns. Reject each post-start frame in turn.
        let mut baseline = Vec::new();
        let (run, _, _, _) = drive_text_source_to_outputs(
            continuing_usage_probe(),
            false,
            None,
            true,
            true,
            TestTaskOutput {
                frontend_progress: true,
                stdout: &mut baseline,
                stderr: &mut Vec::new(),
                usage_route: None,
                model_usage_jsonl: false,
                task_start_event: true,
                cancellation: None,
            },
        );
        assert!(run.unwrap().usage_delivery_error.is_none());
        let frames = baseline.iter().filter(|byte| **byte == b'\n').count();
        assert!(frames >= 7);
        for target in 2..=frames {
            for partial in [false, true] {
                let mut stdout = RejectFrame {
                    target,
                    writes: 0,
                    partial,
                    reject_flush: false,
                    bytes: Vec::new(),
                };
                let (run, session, task_id, _) = drive_text_source_to_outputs(
                    continuing_usage_probe(),
                    false,
                    None,
                    true,
                    true,
                    TestTaskOutput {
                        frontend_progress: true,
                        stdout: &mut stdout,
                        stderr: &mut Vec::new(),
                        usage_route: None,
                        model_usage_jsonl: false,
                        task_start_event: true,
                        cancellation: None,
                    },
                );
                let run = run.expect("delivery cannot cancel or veto execution");
                assert!(run.usage_delivery_error.is_some(), "frame {target}");
                assert_eq!(
                    session.get_task(task_id).unwrap().state(),
                    TaskState::Succeeded
                );
                assert_eq!(run.turn_results.len(), 2);
                assert!(matches!(
                    run.turn_results.last().unwrap().outcome(),
                    Some(crate::task_lifecycle::TurnOutcome::Success { result })
                        if result == "task done"
                ));
                assert_eq!(stdout.writes, target + usize::from(partial));
            }
        }
    }

    #[test]
    fn continued_usage_turn_emits_a_start_before_its_own_final_report() {
        for (start, usage) in [(true, true), (true, false), (false, true), (false, false)] {
            let mut stdout = Vec::new();
            let (run, _, task_id, _) = drive_text_source_to_outputs(
                continuing_usage_probe(),
                false,
                None,
                true,
                true,
                TestTaskOutput {
                    frontend_progress: false,
                    stdout: &mut stdout,
                    stderr: &mut Vec::new(),
                    usage_route: usage.then_some(("groq", "model")),
                    model_usage_jsonl: false,
                    task_start_event: start,
                    cancellation: None,
                },
            );
            let run = run.unwrap();
            let mut reader = crate::streaming::JsonlEventReader::new(
                stdout.as_slice(),
                std::num::NonZeroUsize::new(4096).unwrap(),
            );
            let mut order = Vec::new();
            let mut starts = Vec::new();
            let mut reports = Vec::new();
            let mut sequence = 0;
            while let Some(envelope) = reader.next_event().unwrap() {
                sequence += 1;
                assert_eq!(envelope.sequence, sequence);
                match envelope.event {
                    StreamEvent::TurnStarted {
                        task_id: observed_task,
                        turn_id,
                    } => {
                        assert_eq!(observed_task, task_id.to_string());
                        starts.push(turn_id);
                        order.push("start");
                    }
                    StreamEvent::TaskModelUsageFinal {
                        task_id: observed_task,
                        turn_id,
                        prompt_tokens,
                        completion_tokens,
                        ..
                    } => {
                        assert_eq!(observed_task, task_id.to_string());
                        reports.push((turn_id, prompt_tokens, completion_tokens));
                        order.push("report");
                    }
                    StreamEvent::TaskOutcome {
                        turn_id, outcome, ..
                    } => {
                        assert_eq!(turn_id, run.turn_id.to_string());
                        assert_eq!(outcome, crate::streaming::TaskInvocationOutcome::Succeeded);
                        order.push("outcome");
                    }
                    _ => {}
                }
            }
            match (start, usage) {
                (true, true) => {
                    assert_eq!(order, ["start", "report", "start", "report", "outcome"]);
                    assert_eq!(starts, [reports[0].0.clone(), reports[1].0.clone()]);
                }
                (true, false) => assert_eq!(order, ["start", "outcome"]),
                (false, true) => assert_eq!(order, ["report", "report", "outcome"]),
                (false, false) => assert_eq!(order, ["outcome"]),
            }
            if usage {
                assert_ne!(reports[0].0, reports[1].0);
                assert_eq!(reports[1].0, run.turn_id.to_string());
                assert_eq!((reports[0].1, reports[0].2), (Some(7), None));
                assert_eq!((reports[1].1, reports[1].2), (None, Some(0)));
            }
        }
    }

    #[test]
    fn continued_usage_start_delivery_does_not_veto_execution() {
        struct FailingStart {
            partial: bool,
            tail_pending: bool,
            starts: usize,
            bytes: Vec<u8>,
        }

        impl Write for FailingStart {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if std::mem::take(&mut self.tail_pending) {
                    return Err(io::Error::other("interrupted continued-turn start"));
                }
                if serde_json::from_slice::<StreamEnvelope>(bytes)
                    .is_ok_and(|frame| matches!(frame.event, StreamEvent::TurnStarted { .. }))
                {
                    self.starts += 1;
                    if self.starts == 2 {
                        if self.partial {
                            self.tail_pending = true;
                            return self.bytes.write(&bytes[..7]);
                        }
                        return Err(io::Error::other("unsent continued-turn start"));
                    }
                }
                self.bytes.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        for partial in [false, true] {
            let mut stdout = FailingStart {
                partial,
                tail_pending: false,
                starts: 0,
                bytes: Vec::new(),
            };
            let (run, session, task, _) = drive_text_source_to_outputs(
                continuing_usage_probe(),
                false,
                None,
                true,
                true,
                TestTaskOutput {
                    frontend_progress: false,
                    stdout: &mut stdout,
                    stderr: &mut Vec::new(),
                    usage_route: Some(("groq", "model")),
                    model_usage_jsonl: false,
                    task_start_event: true,
                    cancellation: None,
                },
            );
            assert_eq!(stdout.starts, 2);
            assert_eq!(
                session.get_task(task).unwrap().state(),
                TaskState::Succeeded
            );
            let run = run.expect("the optional continued-turn boundary cannot veto the task");
            assert!(run.usage_delivery_error.is_some());
            let last_newline = stdout
                .bytes
                .iter()
                .rposition(|byte| *byte == b'\n')
                .unwrap();
            assert_eq!(
                stdout.bytes.len() - last_newline - 1,
                if partial { 7 } else { 0 }
            );
            let mut reader = crate::streaming::JsonlEventReader::new(
                &stdout.bytes[..=last_newline],
                std::num::NonZeroUsize::new(4096).unwrap(),
            );
            let mut kinds = Vec::new();
            let mut sequence = 0;
            while let Some(frame) = reader.next_event().unwrap() {
                sequence += 1;
                assert_eq!(frame.sequence, sequence);
                match frame.event {
                    StreamEvent::TurnStarted { .. } => kinds.push("start"),
                    StreamEvent::TaskModelUsageFinal { .. } => kinds.push("report"),
                    StreamEvent::TaskOutcome { outcome, .. } => {
                        assert_eq!(outcome, crate::streaming::TaskInvocationOutcome::Succeeded);
                        kinds.push("outcome");
                    }
                    _ => {}
                }
            }
            if partial {
                assert_eq!(kinds, ["start", "report"]);
            } else {
                assert_eq!(kinds, ["start", "report", "outcome"]);
            }
        }
    }

    #[test]
    fn task_model_usage_event_reports_only_opted_in_final_provider_counts() {
        let usage = ModelTokenUsage {
            prompt_tokens: Some(5),
            completion_tokens: Some(2),
            total_tokens: Some(7),
            cached_prompt_tokens: Some(0),
            reasoning_completion_tokens: Some(1),
        };
        for (route, report, diagnostic) in [
            (Some(("groq", "openai/gpt-oss-120b")), Some(usage), true),
            (Some(("groq", "openai/gpt-oss-120b")), None, false),
            (None, Some(usage), false),
        ] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let source = ModelDecisionSource::from_source_for_test(
                AdapterId::new("usage-fixture"),
                UsageProbe {
                    report,
                    following_report: None,
                    ready: false,
                    continue_after_usage: false,
                    cancel_after_usage: None,
                },
            );
            let (result, _, task_id, _) = drive_text_source_to_outputs(
                source,
                false,
                None,
                false,
                true,
                TestTaskOutput {
                    frontend_progress: false,
                    stdout: &mut stdout,
                    stderr: &mut stderr,
                    usage_route: route,
                    model_usage_jsonl: diagnostic,
                    task_start_event: false,
                    cancellation: None,
                },
            );
            let turn_id = result.unwrap().turn_id;
            let mut reader = crate::streaming::JsonlEventReader::new(
                stdout.as_slice(),
                std::num::NonZeroUsize::new(4096).unwrap(),
            );
            let mut samples = 0;
            let mut outcome_seen = false;
            while let Some(envelope) = reader.next_event().unwrap() {
                match envelope.event {
                    StreamEvent::TaskModelUsageFinal {
                        task_id: t,
                        turn_id: u,
                        provider,
                        model,
                        decision,
                        attempt,
                        prompt_tokens,
                        completion_tokens,
                        total_tokens,
                        cached_prompt_tokens,
                        reasoning_completion_tokens,
                    } => {
                        assert!(!outcome_seen);
                        samples += 1;
                        assert_eq!((t, u), (task_id.to_string(), turn_id.to_string()));
                        assert_eq!((provider.as_str(), model.as_str()), route.unwrap());
                        assert_eq!((decision, attempt), (1, 1));
                        assert_eq!(
                            (prompt_tokens, completion_tokens, total_tokens),
                            (Some(5), Some(2), Some(7))
                        );
                        assert_eq!(
                            (cached_prompt_tokens, reasoning_completion_tokens),
                            (Some(0), Some(1))
                        );
                    }
                    StreamEvent::TaskOutcome {
                        task_id: t,
                        turn_id: u,
                        outcome,
                    } => {
                        assert_eq!((t, u), (task_id.to_string(), turn_id.to_string()));
                        assert_eq!(outcome, crate::streaming::TaskInvocationOutcome::Succeeded);
                        outcome_seen = true;
                    }
                    _ => {}
                }
            }
            assert_eq!(samples, usize::from(route.is_some() && report.is_some()));
            assert!(outcome_seen);
            let stderr = String::from_utf8(stderr).unwrap();
            let lines: Vec<_> = stderr
                .lines()
                .filter_map(|s| s.strip_prefix("REJENTT_MODEL_USAGE "))
                .collect();
            assert_eq!(lines.len(), usize::from(diagnostic));
            if let Some(line) = lines.first() {
                let event: Value = serde_json::from_str(line).unwrap();
                assert_eq!(event["total_tokens"], 7);
                assert_eq!(event["cached_prompt_tokens"], 0);
            }
        }
    }

    #[test]
    fn cli_text_stream_emits_ordered_jsonl_and_keeps_the_validated_action() {
        let (stdout, turn, calls) = run_text_decision_turn(true);
        let events: Vec<Value> = String::from_utf8(stdout)
            .expect("UTF-8 JSONL")
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSONL envelope"))
            .collect();

        assert_eq!(events[0]["version"], 1);
        assert_eq!(events[0]["sequence"], 1);
        assert_eq!(events[0]["type"], "text_delta");
        assert_eq!(events[0]["item_id"], "decision-1");
        assert_eq!(events[0]["text"], "preview ");
        assert_eq!(events[1]["sequence"], 2);
        assert_eq!(events[1]["type"], "text_delta");
        assert_eq!(events[1]["item_id"], "decision-1");
        assert_eq!(events[1]["text"], "text");
        assert!(events.iter().any(|event| {
            event["type"] == "activity_position_updated" && event["sequence"] == 3
        }));
        assert!(events
            .windows(2)
            .all(|pair| { pair[0]["sequence"].as_u64() < pair[1]["sequence"].as_u64() }));
        assert_eq!(
            turn.outcome(),
            Some(&TurnOutcome::Success {
                result: "validated final action".to_owned()
            })
        );
        assert_eq!(
            calls.borrow().streaming,
            1,
            "one provider decision produces all text chunks and the action"
        );
        assert_eq!(calls.borrow().metadata, 0);
    }

    #[test]
    fn cli_json_without_text_stream_keeps_provider_deltas_out_of_the_output() {
        let (stdout, turn, calls) = run_text_decision_turn(false);
        let events: Vec<Value> = String::from_utf8(stdout)
            .expect("UTF-8 JSONL")
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSONL envelope"))
            .collect();

        assert!(events.iter().all(|event| event["type"] != "text_delta"));
        assert_eq!(
            turn.outcome(),
            Some(&TurnOutcome::Success {
                result: "validated final action".to_owned()
            })
        );
        assert_eq!(calls.borrow().metadata, 1);
        assert_eq!(calls.borrow().streaming, 0);
    }

    #[test]
    fn native_build_rejected_approval_emits_exactly_one_terminal_outcome() {
        use crate::streaming::TaskInvocationOutcome;

        for (approval_result, cancel, expected_state, expected_outcome) in [
            // Denial and timeout share the native callback's false result.
            (
                Ok(false),
                false,
                TaskState::Failed,
                TaskInvocationOutcome::Failed,
            ),
            (
                Err(()),
                false,
                TaskState::Failed,
                TaskInvocationOutcome::Failed,
            ),
            (
                Ok(false),
                true,
                TaskState::Cancelled,
                TaskInvocationOutcome::Cancelled,
            ),
        ] {
            let workspace = crate::test_support::TempDir::with_prefix("rejentt-build-approval-");
            let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
            let (task_id, turn_id) = {
                let task = session.create_task("try a workspace change");
                task.transition(TaskState::Running).unwrap();
                let id = task.id();
                let turn = task.create_turn().unwrap();
                task.transition_turn(turn, TurnState::Running).unwrap();
                (id, turn)
            };
            session
                .set_task_permission_mode(task_id, PermissionMode::Ask)
                .unwrap();
            let flag = session.task_cancellation_flag(task_id).unwrap();
            let mut prompts = 0;
            let mut approval = |task, turn, action: &WorkspaceAction| {
                assert_eq!((task, turn), (task_id, turn_id));
                assert!(matches!(action, WorkspaceAction::CreateDirectory { .. }));
                prompts += 1;
                if cancel {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                approval_result
            };
            let mut gate = ActionPermissionGate::new(PermissionMode::Ask, false, None)
                .with_approved_workspace_build(&mut approval);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut input = &b"mkdir forbidden\n"[..];
            run_task_turns(
                &mut session,
                BufReader::new(&mut input),
                &mut TaskOutput::new(&mut stdout, &mut stderr, true),
                &mut gate,
                TaskTurnOptions {
                    task_id,
                    goal: "try a workspace change",
                    pending_chat_context: None,
                    max_actions: 2,
                    verified: false,
                    verify_files: &[],
                    checkpoint_out: None,
                    activity_jsonl: false,
                    stream_events_jsonl: true,
                    stream_text_jsonl: false,
                    task_start_event: true,
                    task_outcome_events: true,
                    task_history_events: false,
                    history_start: None,
                    model_usage_jsonl: false,
                    frontend_progress: false,
                    usage_snapshots: false,
                    frontend_answers: false,
                    question_prompt: None,
                    usage_route: None,
                },
                TaskTurnSources {
                    turn_id,
                    model_source: &mut None,
                    task_decision_source: &mut None,
                    task_cancellation: Some(flag.as_ref()),
                    initial_selection: None,
                },
            )
            .expect("an admitted native Build turn must end in a report");
            assert_eq!(prompts, 1);
            assert_eq!(session.get_task(task_id).unwrap().state(), expected_state);
            assert!(!workspace.path().join("forbidden").exists());

            let mut reader = crate::streaming::JsonlEventReader::new(
                stdout.as_slice(),
                std::num::NonZeroUsize::new(4096).unwrap(),
            );
            let first = reader.next_event().unwrap().unwrap();
            assert!(matches!(first.event, StreamEvent::TurnStarted { .. }));
            let mut outcomes = Vec::new();
            while let Some(frame) = reader.next_event().unwrap() {
                if let StreamEvent::TaskOutcome { outcome, .. } = frame.event {
                    outcomes.push(outcome);
                }
            }
            assert_eq!(outcomes, [expected_outcome]);
        }
    }

    #[test]
    fn task_model_usage_reports_available_counts_for_a_cancelled_decision() {
        let flag = std::sync::Arc::new(AtomicBool::new(false));
        let source = ModelDecisionSource::from_source_for_test(
            AdapterId::new("usage-cancellation"),
            UsageProbe {
                report: Some(ModelTokenUsage {
                    prompt_tokens: Some(3),
                    ..ModelTokenUsage::default()
                }),
                following_report: None,
                ready: false,
                continue_after_usage: false,
                cancel_after_usage: Some(flag.clone()),
            },
        );
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let (result, session, task, _) = drive_text_source_to_outputs(
            source,
            false,
            None,
            false,
            true,
            TestTaskOutput {
                frontend_progress: false,
                stdout: &mut stdout,
                stderr: &mut stderr,
                usage_route: Some(("groq", "model")),
                model_usage_jsonl: true,
                task_start_event: false,
                cancellation: Some(flag.as_ref()),
            },
        );
        let turn_id = result.unwrap().turn_id;
        assert_eq!(
            session.get_task(task).unwrap().state(),
            TaskState::Cancelled
        );
        let mut reader = crate::streaming::JsonlEventReader::new(
            stdout.as_slice(),
            std::num::NonZeroUsize::new(4096).unwrap(),
        );
        assert!(matches!(
            reader.next_event().unwrap().unwrap().event,
            StreamEvent::TaskModelUsageFinal { prompt_tokens: Some(3), turn_id: id, .. }
                if id == turn_id.to_string()
        ));
        let mut outcome = None;
        while let Some(event) = reader.next_event().unwrap() {
            if let StreamEvent::TaskOutcome { outcome: last, .. } = event.event {
                outcome = Some(last);
            }
        }
        assert_eq!(
            outcome,
            Some(crate::streaming::TaskInvocationOutcome::Cancelled)
        );
        assert!(!String::from_utf8(stderr)
            .unwrap()
            .contains("REJENTT_MODEL_USAGE "));
    }

    #[derive(Default)]
    struct UsageTransientWriter {
        failed: bool,
        bytes: Vec<u8>,
    }
    impl Write for UsageTransientWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if !std::mem::replace(&mut self.failed, true) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "advisory writer unavailable",
                ));
            }
            self.bytes.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn task_model_usage_unsent_does_not_stop_the_next_turn_or_terminal_outcome() {
        let source = ModelDecisionSource::from_source_for_test(
            AdapterId::new("usage-transient"),
            UsageProbe {
                report: Some(ModelTokenUsage {
                    prompt_tokens: Some(4),
                    ..ModelTokenUsage::default()
                }),
                following_report: None,
                ready: false,
                continue_after_usage: true,
                cancel_after_usage: None,
            },
        );
        let mut stdout = UsageTransientWriter::default();
        let (result, session, task, _) = drive_text_source_to_outputs(
            source,
            false,
            None,
            true,
            true,
            TestTaskOutput {
                frontend_progress: false,
                stdout: &mut stdout,
                stderr: &mut Vec::new(),
                usage_route: Some(("groq", "model")),
                model_usage_jsonl: false,
                task_start_event: false,
                cancellation: None,
            },
        );
        let run = result.expect("the optional event cannot veto the task result");
        assert!(run
            .usage_delivery_error
            .as_ref()
            .unwrap()
            .to_string()
            .contains("advisory writer unavailable"));
        assert_eq!(
            session.get_task(task).unwrap().state(),
            TaskState::Succeeded
        );
        let mut reader = crate::streaming::JsonlEventReader::new(
            stdout.bytes.as_slice(),
            std::num::NonZeroUsize::new(4096).unwrap(),
        );
        let mut previous = 0;
        let mut outcome = None;
        while let Some(event) = reader.next_event().unwrap() {
            assert_eq!(event.sequence, previous + 1);
            previous = event.sequence;
            match event.event {
                StreamEvent::TaskModelUsageFinal { .. } => {
                    panic!("unsent telemetry must not replay")
                }
                StreamEvent::TaskOutcome { outcome: last, .. } => outcome = Some(last),
                _ => {}
            }
        }
        assert_eq!(
            outcome,
            Some(crate::streaming::TaskInvocationOutcome::Succeeded)
        );
    }

    #[test]
    fn task_model_usage_partial_frame_is_not_followed_by_other_events() {
        struct PartialWriter {
            bytes: Vec<u8>,
            writes: usize,
        }
        impl Write for PartialWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.writes += 1;
                match self.writes {
                    1 => self.bytes.write(&bytes[..bytes.len().min(7)]),
                    2 => Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "usage frame interrupted",
                    )),
                    _ => self.bytes.write(bytes),
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let source = ModelDecisionSource::from_source_for_test(
            AdapterId::new("usage-partial"),
            UsageProbe {
                report: Some(ModelTokenUsage {
                    prompt_tokens: Some(4),
                    ..ModelTokenUsage::default()
                }),
                following_report: None,
                ready: false,
                continue_after_usage: true,
                cancel_after_usage: None,
            },
        );
        let mut stdout = PartialWriter {
            bytes: Vec::new(),
            writes: 0,
        };
        let (result, session, task, _) = drive_text_source_to_outputs(
            source,
            false,
            None,
            true,
            true,
            TestTaskOutput {
                frontend_progress: false,
                stdout: &mut stdout,
                stderr: &mut Vec::new(),
                usage_route: Some(("groq", "model")),
                model_usage_jsonl: false,
                task_start_event: false,
                cancellation: None,
            },
        );
        let run = result.expect("a partial advisory frame cannot veto the task result");
        assert!(run
            .usage_delivery_error
            .as_ref()
            .unwrap()
            .to_string()
            .contains("usage frame interrupted"));
        assert_eq!(run.turn_results.len(), 2);
        assert!(usage_test_task_report(&run, &session, task).contains("Task outcome: succeeded"));
        assert_eq!(
            session.get_task(task).unwrap().state(),
            TaskState::Succeeded
        );
        assert_eq!(stdout.writes, 2);
        assert_eq!(stdout.bytes.len(), 7);
        assert!(!stdout.bytes.contains(&b'\n'));
    }

    fn usage_test_task_report(
        run: &TaskTurnRun,
        session: &TaskSession,
        task: uuid::Uuid,
    ) -> String {
        let mut report = Vec::new();
        super::super::report::write_task_report(
            &mut report,
            session,
            task,
            run.turn_id,
            super::super::report::TaskReport {
                turn_results: &run.turn_results,
                paused_checkpoint: run.paused_checkpoint.as_deref(),
                verified_report: run.verified_report.as_ref(),
                actions_taken: run.actions_taken,
                max_actions: 2,
            },
        )
        .unwrap();
        String::from_utf8(report).unwrap()
    }

    #[test]
    fn task_model_usage_failure_retains_the_normal_pause_confirmation() {
        let root = crate::test_support::TempDir::with_prefix("rejentt-usage-report-");
        let checkpoint = root.path().join("paused.json");
        let source = ModelDecisionSource::from_source_for_test(
            AdapterId::new("usage-pause-report"),
            UsageProbe {
                report: Some(ModelTokenUsage {
                    prompt_tokens: Some(4),
                    ..ModelTokenUsage::default()
                }),
                following_report: None,
                ready: false,
                continue_after_usage: true,
                cancel_after_usage: None,
            },
        );
        let (result, session, task, _) = drive_text_source_to_outputs(
            source,
            false,
            Some(&checkpoint),
            true,
            false,
            TestTaskOutput {
                frontend_progress: false,
                stdout: &mut UsageTransientWriter::default(),
                stderr: &mut Vec::new(),
                usage_route: Some(("groq", "model")),
                model_usage_jsonl: false,
                task_start_event: false,
                cancellation: None,
            },
        );
        let run = result.expect("the advisory failure must preserve the pause report");
        assert!(run.usage_delivery_error.is_some());
        let report = usage_test_task_report(&run, &session, task);
        assert!(report.contains("Task outcome: paused (still running)"));
        assert!(report.contains("Checkpoint saved:"));
        assert!(checkpoint.is_file());
    }

    struct BrokenJsonlWriter {
        writes: usize,
    }
    impl Write for BrokenJsonlWriter {
        fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "JSONL consumer disconnected",
            ))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn task_model_usage_delivery_failure_preserves_success_and_pause_checkpoint() {
        for accepted_pause in [false, true] {
            let root = crate::test_support::TempDir::with_prefix("rejentt-usage-checkpoint-");
            let checkpoint = root.path().join("paused.json");
            let mut stdout = BrokenJsonlWriter { writes: 0 };
            let mut stderr = Vec::new();
            let source = ModelDecisionSource::from_source_for_test(
                AdapterId::new("usage-fixture"),
                UsageProbe {
                    report: Some(ModelTokenUsage {
                        prompt_tokens: Some(3),
                        ..ModelTokenUsage::default()
                    }),
                    following_report: None,
                    ready: false,
                    continue_after_usage: accepted_pause,
                    cancel_after_usage: None,
                },
            );
            let (result, session, task, workspace) = drive_text_source_to_outputs(
                source,
                false,
                accepted_pause.then_some(checkpoint.as_path()),
                accepted_pause,
                true,
                TestTaskOutput {
                    frontend_progress: false,
                    stdout: &mut stdout,
                    stderr: &mut stderr,
                    usage_route: Some(("groq", "model")),
                    model_usage_jsonl: true,
                    task_start_event: false,
                    cancellation: None,
                },
            );
            let error = result
                .err()
                .expect("usage output failure remains visible to the caller");
            assert!(error.to_string().contains("JSONL consumer disconnected"));
            let diagnostic = String::from_utf8(stderr).unwrap();
            assert_eq!(diagnostic.matches("REJENTT_MODEL_USAGE ").count(), 1);
            assert!(stdout.writes >= 1);
            let state = session.get_task(task).unwrap().state();
            if accepted_pause {
                assert_eq!(state, TaskState::Running);
                let bytes = std::fs::read(&checkpoint).expect("accepted pause is saved");
                let restored =
                    TaskSession::restore_checkpoint_in_workspace(&bytes, workspace.path()).unwrap();
                assert!(restored.get_task(task).is_some());
            } else {
                assert_eq!(state, TaskState::Succeeded);
                assert!(!checkpoint.exists());
            }
        }
    }

    #[test]
    fn cli_text_stream_records_writer_failure_suppresses_later_deltas_and_keeps_action() {
        let mut stdout = BrokenJsonlWriter { writes: 0 };
        let (run, session, task_id, calls, _workspace) =
            run_text_decision_turn_to_sink(true, None, false, &mut stdout);
        let error = match run {
            Err(error) => error,
            Ok(_) => panic!("a broken JSONL writer must be returned to the caller"),
        };

        assert!(error.to_string().contains("JSONL consumer disconnected"));
        assert_eq!(
            stdout.writes, 2,
            "one text event, then one metadata attempt"
        );
        assert_eq!(calls.borrow().streaming, 1);
        assert_eq!(
            session
                .get_task(task_id)
                .expect("task remains recorded")
                .state(),
            TaskState::Succeeded,
            "the final validated action still completed the turn"
        );
    }

    #[test]
    fn cli_text_stream_saves_pause_checkpoint_before_returning_writer_failure() {
        let checkpoint_dir =
            crate::test_support::TempDir::with_prefix("rejentt-cli-text-checkpoint-");
        let checkpoint_path = checkpoint_dir.path().join("paused-task.json");
        let mut stdout = BrokenJsonlWriter { writes: 0 };
        let (run, session, task_id, calls, workspace) =
            run_text_decision_turn_to_sink(true, Some(&checkpoint_path), true, &mut stdout);
        let error = match run {
            Err(error) => error,
            Ok(_) => panic!("a broken JSONL writer must be returned to the caller"),
        };

        assert!(
            error.to_string().contains("JSONL consumer disconnected"),
            "{error}"
        );
        assert_eq!(calls.borrow().streaming, 1);
        assert_eq!(
            session
                .get_task(task_id)
                .expect("task remains recorded")
                .state(),
            TaskState::Running,
            "Continue should leave the task ready to resume"
        );
        let checkpoint = std::fs::read(&checkpoint_path)
            .expect("accepted pause checkpoint is written before the output error returns");
        let restored = TaskSession::restore_checkpoint_in_workspace(&checkpoint, workspace.path())
            .expect("saved pause checkpoint remains valid and restorable");
        assert!(restored.get_task(task_id).is_some());
    }
}
