use crate::task_lifecycle::{TaskActivityKind, TaskState, TurnState};
pub use rejentt_sandbox::ProcessOutputStream;
use serde::{Deserialize, Serialize};

/// Current JSONL event contract. Version 1 remains readable for stored files.
pub(crate) const STREAM_ENVELOPE_VERSION: u8 = 2;

pub(crate) const MIN_SUPPORTED_STREAM_ENVELOPE_VERSION: u8 = 1;

/// A stream-local monotonic sequence. It is not a TaskSession history position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamEnvelope {
    pub version: u8,
    pub sequence: u64,
    #[serde(flatten)]
    pub event: StreamEvent,
}

impl StreamEnvelope {
    /// Version 2 adds provider-exposed owner-question progress and detail.
    /// Version 1 must not carry either strict-enum value.
    pub(crate) fn requires_v2(&self) -> bool {
        matches!(
            &self.event,
            StreamEvent::TaskToolProgress {
                phase: ToolProgressPhase::AwaitingUser,
                ..
            } | StreamEvent::TaskToolProgress {
                detail: Some(super::ToolPresentationDetail::AgentQuestion { .. }),
                ..
            } | StreamEvent::TaskActivityRecorded {
                kind: TaskActivityKind::AgentQuestion,
                ..
            } | StreamEvent::TaskToolDetailPart {
                field: super::ToolDetailField::AgentQuestion | super::ToolDetailField::AgentAnswer,
                ..
            }
        )
    }
}

/// The presentation protocol; payloads must be sanitized before emission.
/// Do not include prompts, secrets, raw workspace paths, or tool arguments
/// in metadata events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamEvent {
    TurnStarted {
        task_id: String,
        turn_id: String,
    },
    /// Transient frontend progress, not a persisted lifecycle transition.
    TaskPhaseChanged {
        task_id: String,
        turn_id: String,
        decision: u64,
        phase: TaskPhase,
    },
    /// Transient observation from the host dispatcher. Neither admission nor dispatch is
    /// proof of a completed effect. The host identity is independent of provider call IDs.
    TaskToolProgress {
        session_id: String,
        task_id: String,
        turn_id: String,
        invocation_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_call_id: Option<String>,
        operation: String,
        phase: ToolProgressPhase,
        /// Time since observed host admission; never a predicted duration.
        elapsed_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run_id: Option<String>,
        /// Only produced on a host-owned, output-authorized connection.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<super::ToolPresentationDetail>,
    },
    /// Transient output from an authorized process observer. Not replayed or checkpointed.
    TaskToolOutput {
        session_id: String,
        task_id: String,
        turn_id: String,
        invocation_id: String,
        run_id: String,
        output_sequence: u64,
        /// Stable sub-frame index when one native chunk expands during safe JSON encoding.
        /// Older single-frame events decode as part zero.
        #[serde(default, skip_serializing_if = "is_zero")]
        output_part: u32,
        stream: ProcessOutputStream,
        text: String,
        truncated: bool,
    },
    /// Ephemeral owner-only piece of an actual captured settlement. Never replayed.
    TaskToolDetailPart {
        session_id: String,
        task_id: String,
        turn_id: String,
        invocation_id: String,
        run_id: Option<String>,
        field: super::ToolDetailField,
        part: u32,
        last: bool,
        text: String,
    },
    ItemStarted {
        item_id: String,
        kind: ItemKind,
    },
    /// Transient assistant answer, scoped to a single frontend decision.
    /// Never a decision preview. Only the host result commits the message.
    AssistantTextDelta {
        task_id: String,
        turn_id: String,
        decision: u64,
        text: String,
    },
    /// Display-only, provider-designated public summary. The numeric indices
    /// are local to this decision, not tool IDs, authorization or answer text.
    PublicReasoningSummaryDelta {
        task_id: String,
        turn_id: String,
        decision: u64,
        item_index: u64,
        part_index: u64,
        text: String,
    },
    TextDelta {
        item_id: String,
        text: String,
    },
    ToolOutputDelta {
        item_id: String,
        text: String,
    },
    /// Raw, bounded bytes read from one process stream. The process-local
    /// sequence records supervisor delivery order, independent of the outer
    /// stream-envelope sequence.
    ProcessOutputDelta {
        item_id: String,
        task_id: String,
        turn_id: String,
        run_id: String,
        output_sequence: u64,
        stream: ProcessOutputStream,
        bytes: Vec<u8>,
    },
    /// Actual bounded process settlement at a retained turn boundary. This
    /// deliberately carries no command, raw output, diagnostic or workspace path.
    TaskProcessSettled {
        task_id: String,
        turn_id: String,
        run_id: String,
        profile: crate::ProcessExecutionProfile,
        outcome: crate::ProcessOutcome,
        cleanup_confirmed: bool,
        recovery_hold: bool,
        retained_output_bytes: usize,
        truncated: bool,
    },
    ItemCompleted {
        item_id: String,
    },
    TurnCompleted {
        task_id: String,
        turn_id: String,
        status: String,
    },
    StreamError {
        code: String,
    },
    /// Final provider-reported counts for one explicitly selected decision.
    /// Details are subsets of their aggregates; absent counts are unknown.
    TaskModelUsageFinal {
        task_id: String,
        turn_id: String,
        decision: u64,
        attempt: u64,
        provider: String,
        model: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_tokens: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        completion_tokens: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        total_tokens: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cached_prompt_tokens: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reasoning_completion_tokens: Option<u64>,
    },
    /// Transient cumulative counts explicitly reported while a provider request is open.
    /// Not a final charge, stored aggregate, or successful completion.
    TaskUsageProgress {
        session_id: String,
        task_id: String,
        turn_id: String,
        decision: u64,
        reported: crate::core::usage::ReportedTokens,
        estimated_remaining_tokens: Option<u64>,
    },
    /// Host-scoped decision usage. Missing provider reports are unknown, not zero.
    /// Session counters cover model decisions, not auxiliary calls (e.g. titles).
    TaskUsageSnapshot {
        session_id: String,
        task_id: String,
        turn_id: String,
        decision: u64,
        last: crate::core::usage::ReportedTokens,
        turn: crate::core::usage::DecisionUsage,
        session: crate::core::usage::DecisionUsage,
        untracked_prior_turns: usize,
        context: crate::core::usage::RequestContextUsage,
    },
    /// Final, metadata-only outcome of a task invocation. A saved pause is not task success.
    TaskOutcome {
        task_id: String,
        turn_id: String,
        outcome: TaskInvocationOutcome,
    },
    /// Read-only high-water marks from the authoritative task snapshot.
    /// Lifecycle and activity positions belong to independent histories.
    ActivityPositionUpdated {
        task_id: String,
        lifecycle_position: u64,
        activity_position: u64,
    },
    /// One authoritative task or turn transition. `history_position` belongs
    /// only to this task's lifecycle history, not to the activity history.
    TaskLifecycleChanged {
        task_id: String,
        history_position: u64,
        transition: TaskLifecycleTransition,
    },
    /// One metadata-only action summary. `activity_position` belongs only to
    /// this task's activity history, not to its lifecycle history.
    TaskActivityRecorded {
        task_id: String,
        turn_id: String,
        activity_position: u64,
        kind: TaskActivityKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invocation_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_call_id: Option<String>,
    },
}

/// Borrowed view of one provider-reported final usage sample. This is a
/// decision/attempt report, not accumulated billing or context occupancy.
/// Missing counts remain unknown, and cached/reasoning counts are subsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalModelUsage<'a> {
    pub task_id: &'a str,
    pub turn_id: &'a str,
    pub decision: u64,
    pub attempt: u64,
    pub provider: &'a str,
    pub model: &'a str,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub cached_prompt_tokens: Option<u64>,
    pub reasoning_completion_tokens: Option<u64>,
}

impl FinalModelUsage<'_> {
    /// True even when a known aggregate is zero. Subsets alone are not
    /// aggregate counts; never synthesize an aggregate from them.
    pub fn has_aggregate_counts(&self) -> bool {
        self.prompt_tokens.is_some()
            || self.completion_tokens.is_some()
            || self.total_tokens.is_some()
    }
}

impl StreamEvent {
    /// Validate only the bounded, terminal process settlement metadata needed
    /// by presentation consumers. This never grants tool authority.
    pub fn is_valid_process_settlement(&self) -> bool {
        matches!(self, Self::TaskProcessSettled { run_id, outcome, .. }
            if *outcome != crate::ProcessOutcome::Running && uuid::Uuid::parse_str(run_id).is_ok())
    }

    /// Read the existing usage event without copying route identifiers,
    /// adding counts, inferring context occupancy, or changing wire format.
    pub fn final_model_usage(&self) -> Option<FinalModelUsage<'_>> {
        let Self::TaskModelUsageFinal {
            task_id,
            turn_id,
            decision,
            attempt,
            provider,
            model,
            prompt_tokens,
            completion_tokens,
            total_tokens,
            cached_prompt_tokens,
            reasoning_completion_tokens,
        } = self
        else {
            return None;
        };
        Some(FinalModelUsage {
            task_id,
            turn_id,
            decision: *decision,
            attempt: *attempt,
            provider,
            model,
            prompt_tokens: *prompt_tokens,
            completion_tokens: *completion_tokens,
            total_tokens: *total_tokens,
            cached_prompt_tokens: *cached_prompt_tokens,
            reasoning_completion_tokens: *reasoning_completion_tokens,
        })
    }
}

/// Host-observed progress of one tool invocation. A yielded process is not finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolProgressPhase {
    Admitted,
    AwaitingApproval,
    AwaitingUser,
    /// Handed to the authorized dispatcher, not evidence of a started or successful effect.
    Dispatched,
    Yielded,
    Completed,
    Failed,
    Cancelled,
    Unconfirmed,
}

/// Host-observed model decision boundaries. A selected action is only a
/// proposal: it is not authorization, dispatch, or evidence of completion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TaskPhase {
    SelectingAction,
    ActionSelected { operation: String },
    ContextCompacted,
}

/// Safe lifecycle data projected from a TaskSession history record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TaskLifecycleTransition {
    Task {
        from: TaskState,
        to: TaskState,
    },
    TurnCreated {
        turn_id: String,
        state: TurnState,
    },
    Turn {
        turn_id: String,
        from: TurnState,
        to: TurnState,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Message,
    Tool,
}

/// A saved continuation boundary or a terminal state from TaskSession.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskInvocationOutcome {
    Paused,
    Succeeded,
    Failed,
    Cancelled,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

#[cfg(test)]
mod usage_tests {
    use super::*;

    #[test]
    fn final_usage_preserves_route_attempt_and_unknown_counts() {
        let mut event = StreamEvent::TaskModelUsageFinal {
            task_id: "task".into(),
            turn_id: "turn".into(),
            decision: 2,
            attempt: 3,
            provider: "fixture".into(),
            model: "model".into(),
            prompt_tokens: None,
            completion_tokens: None,
            total_tokens: None,
            cached_prompt_tokens: Some(4),
            reasoning_completion_tokens: Some(2),
        };
        let usage = event.final_model_usage().unwrap();
        assert_eq!((usage.task_id, usage.turn_id), ("task", "turn"));
        assert_eq!((usage.provider, usage.model), ("fixture", "model"));
        assert_eq!((usage.decision, usage.attempt), (2, 3));
        assert_eq!(usage.cached_prompt_tokens, Some(4));
        assert_eq!(usage.reasoning_completion_tokens, Some(2));
        assert_eq!(usage.total_tokens, None);
        assert!(!usage.has_aggregate_counts());

        if let StreamEvent::TaskModelUsageFinal { prompt_tokens, .. } = &mut event {
            *prompt_tokens = Some(0);
        }
        let usage = event.final_model_usage().unwrap();
        assert!(usage.has_aggregate_counts());
        assert_eq!(usage.prompt_tokens, Some(0));
        assert_eq!(usage.total_tokens, None);
        assert_eq!(
            StreamEvent::StreamError {
                code: "fixture".into()
            }
            .final_model_usage(),
            None
        );
    }
}
