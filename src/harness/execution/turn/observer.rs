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
        WorkspaceObservation::ActionFailed { .. } | WorkspaceObservation::FileCreationFailed { .. }
        | WorkspaceObservation::DirectoryCreationFailed { .. } | WorkspaceObservation::TextReplacementFailed { .. }
        | WorkspaceObservation::PatchFailed { .. } | WorkspaceObservation::TextSearchFailed { .. }
        | WorkspaceObservation::TreeTextSearchFailed { .. } => S::Failed,
        WorkspaceObservation::FileRead { .. } | WorkspaceObservation::FileRangeRead { .. }
        | WorkspaceObservation::DirectoryListed { .. } | WorkspaceObservation::DirectoryCreated { .. }
        | WorkspaceObservation::TextSearched { .. } | WorkspaceObservation::TreeTextSearched { .. }
        | WorkspaceObservation::FileCreated { .. } | WorkspaceObservation::TextReplaced { .. }
        | WorkspaceObservation::PatchApplied { .. } | WorkspaceObservation::ExtensionCompleted { .. } => S::Completed,
    }
}
