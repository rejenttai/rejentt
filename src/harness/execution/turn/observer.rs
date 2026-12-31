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
            P::Exited(0) if result.succeeded() => S::Completed,
            P::Exited(0) if !result.cleanup_confirmed || result.recovery_hold => S::Unconfirmed,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProcessExecutionProfile as Profile, ProcessOutcome as Outcome, ProcessResult};
    use ToolProgressPhase as P;

    #[test]
    fn continuation_and_fixed_profiles_retain_the_observed_settlement() {
        let project = |outcome, profile, truncated, cleanup, hold| {
            let mut result = ProcessResult::empty_for_profile(outcome, profile);
            result.truncated = truncated;
            result.cleanup_confirmed = cleanup;
            result.recovery_hold = hold;
            observation_phase(&WorkspaceObservation::ProcessFinished { result })
        };
        for (outcome, phase) in [
            (Outcome::Cancelled, P::Cancelled),
            (Outcome::OutcomeUnknown, P::Unconfirmed),
            (Outcome::Running, P::Yielded),
            (Outcome::Exited(2), P::Failed),
        ] {
            assert_eq!(
                project(outcome, Profile::SandboxedExecCommandV1, false, true, false),
                phase
            );
        }
        assert_eq!(
            project(
                Outcome::Exited(0),
                Profile::SandboxedExecCommandV1,
                true,
                true,
                false
            ),
            P::Completed
        );
        assert_eq!(
            project(Outcome::Exited(0), Profile::GitStatusV1, true, true, false),
            P::Failed
        );
        assert_eq!(
            project(Outcome::Exited(0), Profile::GitStatusV1, false, false, true),
            P::Unconfirmed
        );
    }
}
