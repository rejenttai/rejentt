//! Owner-only parts of verified, bounded outcomes. Read no workspace files and
//! never include diagnostics, paths, commands, credentials, or process handles.
use super::{framing::TextFrame, ToolPresentationDetail};
use crate::agent_loop::WorkspaceObservation;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolDetailField {
    Stdout,
    Stderr,
    Combined,
    DiffBefore,
    DiffAfter,
    ExtensionResult,
    AgentQuestion,
    AgentAnswer,
}

impl ToolDetailField {
    pub fn label(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
            Self::Combined => "combined output",
            Self::DiffBefore => "before",
            Self::DiffAfter => "after",
            Self::ExtensionResult => "tool result",
            Self::AgentQuestion => "agent question",
            Self::AgentAnswer => "your answer",
        }
    }
}

impl ToolPresentationDetail {
    /// The unchanged small settlement is sufficient unless an excerpt clipped.
    /// For larger results stream the complete *same authorized projection*,
    /// preserving its field boundaries, with constant additional memory.
    pub(crate) fn visit_settled_fields<E>(
        &self,
        observation: &WorkspaceObservation,
        mut emit: impl FnMut(ToolDetailField, u32, bool, String) -> Result<(), E>,
    ) -> Result<(), E> {
        use ToolDetailField as F;
        use WorkspaceObservation as O;
        let mut project = |field: F, input: &str| {
            let mut frame = TextFrame::default();
            let mut deliver = |part, last, text| emit(field, part, last, text);
            for ch in input.chars() {
                frame.push(ch, &mut deliver)?;
            }
            frame.finish(&mut deliver)
        };
        match (self, observation) {
            (
                Self::Process {
                    stdout,
                    stderr,
                    combined,
                    ..
                },
                O::ProcessFinished { result },
            ) if stdout.clipped
                || stderr.clipped
                || combined.as_ref().is_some_and(|c| c.clipped) =>
            {
                project(F::Stdout, &result.stdout)?;
                project(F::Stderr, &result.stderr)?;
                // Mirror the established owner-detail policy: never duplicate
                // raw combined bytes where separately captured pipes exist.
                if let Some(value) = result
                    .combined_output
                    .as_deref()
                    .filter(|_| combined.is_some())
                {
                    project(F::Combined, value)?;
                }
            }
            (
                Self::Patch { before, after, .. },
                O::PatchApplied {
                    before_diff,
                    after_diff,
                    ..
                },
            ) if before.clipped || after.clipped => {
                project(F::DiffBefore, before_diff)?;
                project(F::DiffAfter, after_diff)?;
            }
            (Self::Extension { result }, O::ExtensionCompleted { result: value, .. })
                if result.clipped =>
            {
                project(F::ExtensionResult, value)?
            }
            (
                Self::AgentQuestion {
                    question, answer, ..
                },
                O::AgentQuestion { request, response },
            ) if question.clipped || answer.as_ref().is_some_and(|value| value.clipped) => {
                project(F::AgentQuestion, &request.question)?;
                if let crate::contracts::goal_turn::AgentQuestionResponse::Answered(value) =
                    response
                {
                    project(F::AgentAnswer, value)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}
