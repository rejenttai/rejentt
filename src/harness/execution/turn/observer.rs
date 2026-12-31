//! Borrowed host observations at the existing dispatch boundary. No authority lives here.
use crate::contracts::goal_turn::WorkspaceObservation;
use crate::streaming::ToolProgressPhase;
use uuid::Uuid;

pub(crate) struct ToolDispatchObservation<'a> {
    pub session: Uuid,
    pub task: Uuid,
    pub turn: Uuid,
    pub invocation: Uuid,
    pub provider_call: Option<&'a crate::ToolCallId>,
    pub operation: &'a str,
    pub phase: ToolProgressPhase,
    pub elapsed_ms: u64,
    pub result: Option<&'a WorkspaceObservation>,
}
impl ToolDispatchObservation<'_> {
    pub(crate) fn to_event(&self, owner_output: bool) -> crate::streaming::StreamEvent {
        crate::streaming::StreamEvent::TaskToolProgress {
            session_id: self.session.to_string(),
            task_id: self.task.to_string(),
            turn_id: self.turn.to_string(),
            invocation_id: self.invocation.to_string(),
            tool_call_id: self.provider_call.map(|id| id.as_str().to_owned()),
            operation: self.operation.to_owned(),
            phase: self.phase,
            elapsed_ms: self.elapsed_ms,
            run_id: self.result.and_then(|obs| match obs {
                WorkspaceObservation::ProcessFinished { result } => Some(result.run_id.to_string()),
                _ => None,
            }),
            detail: if owner_output {
                self.result
                    .and_then(crate::streaming::ToolPresentationDetail::from_observation)
            } else {
                None
            },
        }
    }
}

pub(crate) type ToolOutputTap<'a> = dyn FnMut(Uuid, crate::ProcessOutputChunk<'_>) + 'a;

pub(crate) struct TurnObservers<'a> {
    pub progress: &'a mut ToolDispatchObserver<'a>,
    pub output: Option<&'a mut ToolOutputTap<'a>>,
}
pub(crate) type ToolDispatchObserver<'a> = dyn FnMut(ToolDispatchObservation<'_>) + 'a;

pub(super) fn observation_phase(obs: &WorkspaceObservation) -> ToolProgressPhase {
    use crate::ProcessOutcome as P;
    use ToolProgressPhase as S;
    match obs {
        WorkspaceObservation::ProcessFinished { result } => match result.outcome {
            P::Running => S::Yielded,
            P::OutcomeUnknown => S::Unconfirmed,
            P::Cancelled => S::Cancelled,
            P::Exited(0) if result.cleanup_confirmed && !result.recovery_hold => S::Completed,
            P::Exited(0) => S::Unconfirmed,
            _ => S::Failed,
        },
        WorkspaceObservation::ActionFailed { .. }
        | WorkspaceObservation::FileCreationFailed { .. }
        | WorkspaceObservation::DirectoryCreationFailed { .. }
        | WorkspaceObservation::TextReplacementFailed { .. }
        | WorkspaceObservation::PatchFailed { .. }
        | WorkspaceObservation::TextSearchFailed { .. }
        | WorkspaceObservation::TreeTextSearchFailed { .. } => S::Failed,
        WorkspaceObservation::FileRead { .. }
        | WorkspaceObservation::FileRangeRead { .. }
        | WorkspaceObservation::DirectoryListed { .. }
        | WorkspaceObservation::DirectoryCreated { .. }
        | WorkspaceObservation::TextSearched { .. }
        | WorkspaceObservation::TreeTextSearched { .. }
        | WorkspaceObservation::FileCreated { .. }
        | WorkspaceObservation::TextReplaced { .. }
        | WorkspaceObservation::PatchApplied { .. }
        | WorkspaceObservation::ExtensionCompleted { .. } => S::Completed,
    }
}
