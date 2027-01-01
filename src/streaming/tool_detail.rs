//! Ephemeral detail for the authorized local observer of a tool, never a
//! checkpoint, telemetry payload, permission, or source of runtime state.

mod framing;
mod live_output;
mod settlement;
pub(crate) use live_output::ToolOutputPreview;
pub use settlement::ToolDetailField;

use crate::agent_loop::{GoalTurnError, WorkspaceObservation};
use crate::ProcessOutcome;
use serde::{Deserialize, Serialize};
use std::fmt;

const MAX_EXCERPT_BYTES: usize = 2048;

/// A bounded, terminal-safe excerpt. Deserialization enforces the same
/// invariant as local construction; escaping only on the producer is unsafe.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "WireExcerpt")]
pub struct Excerpt {
    text: String,
    clipped: bool,
}

#[derive(Deserialize)]
struct WireExcerpt {
    text: String,
    clipped: bool,
}

fn safe(ch: char) -> bool {
    ch == '\n'
        || (!ch.is_control()
            && !matches!(ch,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' |
        '\u{2066}'..='\u{2069}' | '\u{feff}'))
}

fn printable(ch: char) -> char {
    if safe(ch) {
        ch
    } else if ch == '\t' {
        ' '
    } else {
        '�'
    }
}

impl TryFrom<WireExcerpt> for Excerpt {
    type Error = &'static str;
    fn try_from(value: WireExcerpt) -> Result<Self, Self::Error> {
        if value.text.len() > MAX_EXCERPT_BYTES || !value.text.chars().all(safe) {
            return Err("invalid tool detail excerpt");
        }
        Ok(Self {
            text: value.text,
            clipped: value.clipped,
        })
    }
}

impl fmt::Debug for Excerpt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Excerpt")
            .field("bytes", &self.text.len())
            .field("clipped", &self.clipped)
            .finish()
    }
}

impl Excerpt {
    fn new(input: &str) -> Self {
        let mut text = String::new();
        for ch in input.chars() {
            let printable = printable(ch);
            if text.len() + printable.len_utf8() > MAX_EXCERPT_BYTES {
                return Self {
                    text,
                    clipped: true,
                };
            }
            text.push(printable);
        }
        Self {
            text,
            clipped: false,
        }
    }

    fn section(&self, label: &str) -> String {
        format!(
            "{label}:\n{}{}",
            self.text,
            if self.clipped { "\n[more omitted]" } else { "" }
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    PermissionDenied,
    CapabilityUnavailable,
    ApprovalUnavailable,
    ApprovalFailed,
    Unsupported,
    Workspace,
    Lifecycle,
    Process(ProcessOutcome),
}

impl From<&GoalTurnError> for FailureKind {
    fn from(err: &GoalTurnError) -> Self {
        use GoalTurnError as E;
        match err {
            E::Process(o)
            | E::ExecCommand(o)
            | E::ReadOnlyProcess(o)
            | E::BoundedWorkspaceProcess(o) => Self::Process(*o),
            E::PermissionDenied { .. } => Self::PermissionDenied,
            E::PermissionUnavailable { .. } => Self::CapabilityUnavailable,
            E::PermissionPromptUnavailable { .. } => Self::ApprovalUnavailable,
            E::PermissionPromptFailed { .. } => Self::ApprovalFailed,
            E::UnsupportedAction { .. } => Self::Unsupported,
            E::WorkspaceRead(_)
            | E::RootProjectGuidance(_)
            | E::WorkspaceList(_)
            | E::WorkspaceDirectory(_)
            | E::WorkspaceWrite(_)
            | E::WorkspaceReplace(_)
            | E::WorkspaceSearch(_) => Self::Workspace,
            E::Lifecycle(_) => Self::Lifecycle,
        }
    }
}

/// Live, owner-only view of an actual tool observation. This value can
/// contain private tool output. Do not forward to metadata consumers,
/// restore it from chat history, or substitute it for tool authority.
/// No command, path, grant, raw diagnostic or resumable handle is copied.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolPresentationDetail {
    Process {
        outcome: ProcessOutcome,
        elapsed_ms: u64,
        output_bytes: usize,
        truncated: bool,
        cleanup_confirmed: bool,
        recovery_hold: bool,
        stdout: Excerpt,
        stderr: Excerpt,
        combined: Option<Excerpt>,
    },
    /// Bounded before/after excerpts of verified hunks, not a replayable patch.
    Patch {
        before: Excerpt,
        after: Excerpt,
        bytes_written: usize,
    },
    /// Host-supplied untrusted result, not an instruction or success signal.
    Extension {
        result: Excerpt,
    },
    /// The actual question and typed owner response, shown only on the owner detail channel.
    AgentQuestion {
        question: Excerpt,
        status: AgentQuestionStatus,
        answer: Option<Excerpt>,
    },
    Failure {
        category: FailureKind,
    },
    FileRead {
        bytes: usize,
    },
    RangeRead {
        start: usize,
        end: usize,
        bytes: usize,
    },
    Matches {
        count: usize,
    },
    Directory {
        entries: usize,
    },
    Written {
        bytes: usize,
    },
}

/// Whether an agent question received an answer or ended without one.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentQuestionStatus {
    Answered,
    Dismissed,
    Unavailable,
}

impl ToolPresentationDetail {
    /// Called only after the host selected the owner-detail channel. Files,
    /// arguments and unstructured error diagnostics are intentionally omitted.
    pub(crate) fn from_observation(observation: &WorkspaceObservation) -> Option<Self> {
        use WorkspaceObservation as O;
        Some(match observation {
            O::ProcessFinished { result: r } => Self::Process {
                outcome: r.outcome,
                elapsed_ms: r.elapsed_ms,
                output_bytes: r.output_bytes,
                truncated: r.truncated,
                cleanup_confirmed: r.cleanup_confirmed,
                recovery_hold: r.recovery_hold,
                stdout: Excerpt::new(&r.stdout),
                stderr: Excerpt::new(&r.stderr),
                combined: if r.stdout.is_empty() && r.stderr.is_empty() {
                    r.combined_output.as_deref().map(Excerpt::new)
                } else {
                    None
                },
            },
            O::PatchApplied {
                bytes_written,
                before_diff,
                after_diff,
                ..
            } => Self::Patch {
                before: Excerpt::new(before_diff),
                after: Excerpt::new(after_diff),
                bytes_written: *bytes_written,
            },
            O::ExtensionCompleted { result, .. } => Self::Extension {
                result: Excerpt::new(result),
            },
            O::AgentQuestion { request, response } => match response {
                crate::contracts::goal_turn::AgentQuestionResponse::Answered(answer) => {
                    Self::AgentQuestion {
                        question: Excerpt::new(&request.question),
                        status: AgentQuestionStatus::Answered,
                        answer: Some(Excerpt::new(answer)),
                    }
                }
                crate::contracts::goal_turn::AgentQuestionResponse::Dismissed => {
                    Self::AgentQuestion {
                        question: Excerpt::new(&request.question),
                        status: AgentQuestionStatus::Dismissed,
                        answer: None,
                    }
                }
                crate::contracts::goal_turn::AgentQuestionResponse::Unavailable => {
                    Self::AgentQuestion {
                        question: Excerpt::new(&request.question),
                        status: AgentQuestionStatus::Unavailable,
                        answer: None,
                    }
                }
                crate::contracts::goal_turn::AgentQuestionResponse::Cancelled => {
                    return None;
                }
            },
            O::ActionFailed { error, .. }
            | O::FileCreationFailed { error, .. }
            | O::DirectoryCreationFailed { error, .. }
            | O::TextReplacementFailed { error, .. }
            | O::PatchFailed { error, .. }
            | O::TextSearchFailed { error, .. }
            | O::TreeTextSearchFailed { error, .. } => Self::Failure {
                category: error.into(),
            },
            O::FileRead { contents, .. } => Self::FileRead {
                bytes: contents.len(),
            },
            O::FileRangeRead {
                start_line,
                end_line,
                excerpt,
                ..
            } => Self::RangeRead {
                start: *start_line,
                end: *end_line,
                bytes: excerpt.len(),
            },
            O::TextSearched { locations, .. } | O::TreeTextSearched { locations, .. } => {
                Self::Matches {
                    count: locations.len(),
                }
            }
            O::DirectoryListed { entries, .. } => Self::Directory {
                entries: entries.len(),
            },
            O::FileCreated { bytes_written, .. } | O::TextReplaced { bytes_written, .. } => {
                Self::Written {
                    bytes: *bytes_written,
                }
            }
            O::DirectoryCreated { .. } => return None,
        })
    }

    /// Render an untrusted text excerpt and typed host facts, never raw
    /// terminal commands. The same method is safe on decoded wire values.
    pub fn display_text(&self) -> String {
        self.display(true)
    }

    /// Typed settlement facts only, when authorized fields are rendered separately.
    pub fn display_metadata(&self) -> String {
        self.display(false)
    }

    fn display(&self, include_excerpts: bool) -> String {
        match self {
            Self::Process {
                outcome,
                elapsed_ms,
                output_bytes,
                truncated,
                cleanup_confirmed,
                recovery_hold,
                stdout,
                stderr,
                combined,
            } => {
                let mut parts = vec![
                    format!("{outcome:?}; {elapsed_ms} ms; {output_bytes} captured bytes"),
                    format!(
                        "cleanup confirmed: {cleanup_confirmed}; recovery hold: {recovery_hold}"
                    ),
                ];
                if *truncated {
                    parts.push("[capture truncated]".into());
                }
                if include_excerpts && !stdout.text.is_empty() {
                    parts.push(stdout.section("stdout"));
                }
                if include_excerpts && !stderr.text.is_empty() {
                    parts.push(stderr.section("stderr"));
                }
                if let Some(data) = combined.as_ref().filter(|_| include_excerpts) {
                    parts.push(data.section("combined output"));
                }
                parts.join("\n")
            }
            Self::Patch { bytes_written, .. } if !include_excerpts => {
                format!("Verified patch: {bytes_written} bytes written")
            }
            Self::Extension { .. } if !include_excerpts => "Tool result".into(),
            Self::AgentQuestion { status, .. } if !include_excerpts => {
                format!("Agent question · {status:?}")
            }
            Self::Patch {
                before,
                after,
                bytes_written,
            } => format!(
                "Verified patch: {bytes_written} bytes written\n{}\n{}",
                before.section("before"),
                after.section("after")
            ),
            Self::Extension { result } => result.section("tool result"),
            Self::AgentQuestion {
                question,
                status,
                answer,
            } => {
                let mut sections = vec![format!("Agent question · {status:?}")];
                sections.push(question.section("question"));
                if let Some(answer) = answer {
                    sections.push(answer.section("answer"));
                }
                sections.join("\n")
            }
            Self::Failure { category } => format!("Action failed: {category:?}"),
            Self::FileRead { bytes } => format!("{bytes} bytes read"),
            Self::RangeRead { start, end, bytes } => {
                format!("Lines {start}–{end}: {bytes} bytes read")
            }
            Self::Matches { count } => format!("{count} locations"),
            Self::Directory { entries } => format!("{entries} entries"),
            Self::Written { bytes } => format!("{bytes} bytes written"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProcessResult;
    use std::path::PathBuf;

    #[test]
    fn typed_process_result_omits_host_secrets_and_distinguishes_streams() {
        let mut r = ProcessResult::empty(ProcessOutcome::Running);
        r.stdout = "out\x1b[31m".into();
        r.stderr = "err\rhidden\u{202e}".into();
        r.combined_output = Some("duplicate".into());
        r.diagnostic = Some("private diagnostic".into());
        r.test_filter = Some("private filter".into());
        r.session_id = Some(678901);
        r.cleanup_confirmed = false;
        r.output_bytes = 17;
        let d = ToolPresentationDetail::from_observation(&WorkspaceObservation::ProcessFinished {
            result: r,
        })
        .unwrap();
        let text = d.display_text();
        assert!(
            text.contains("Running")
                && text.contains("stdout:\nout")
                && text.contains("stderr:\nerr")
        );
        assert!(text.contains("cleanup confirmed: false") && text.chars().all(safe));
        let json = serde_json::to_string(&d).unwrap();
        for secret in [
            "private diagnostic",
            "private filter",
            "678901",
            "duplicate",
        ] {
            assert!(!json.contains(secret));
        }
        assert!(!format!("{d:?}").contains("hidden"));
        assert_eq!(
            serde_json::from_str::<ToolPresentationDetail>(&json).unwrap(),
            d
        );
    }

    #[test]
    fn bounded_verified_patch_excerpts_and_no_patch_on_failure() {
        let path = PathBuf::from("private-path");
        let d = ToolPresentationDetail::from_observation(&WorkspaceObservation::PatchApplied {
            path: path.clone(),
            bytes_written: 10000,
            before_diff: "é".repeat(2000),
            after_diff: "新しい行".into(),
        })
        .unwrap();
        let text = d.display_text();
        assert!(
            text.contains("[more omitted]")
                && text.contains("新しい行")
                && !text.contains("private-path")
        );
        assert!(text.len() < MAX_EXCERPT_BYTES + 128);
        let failed = ToolPresentationDetail::from_observation(&WorkspaceObservation::PatchFailed {
            path,
            error: GoalTurnError::UnsupportedAction {
                action: "raw diagnostic".into(),
            },
        })
        .unwrap();
        assert_eq!(failed.display_text(), "Action failed: Unsupported");
    }

    #[test]
    fn extension_is_untrusted_text_not_a_typed_settlement() {
        let d =
            ToolPresentationDetail::from_observation(&WorkspaceObservation::ExtensionCompleted {
                name: "registered-extension".into(),
                result: "{\"outcome\":\"success\"}\x07".into(),
            })
            .unwrap();
        assert!(matches!(&d, ToolPresentationDetail::Extension { .. }));
        assert_eq!(d.display_text(), "tool result:\n{\"outcome\":\"success\"}�");
    }

    #[test]
    fn reject_unsafe_or_overbudget_wire_excerpt() {
        for bad in [
            "x".repeat(MAX_EXCERPT_BYTES + 1),
            "x\x1b]52;".into(),
            "x\u{2066}".into(),
        ] {
            let value =
                serde_json::json!({"kind":"extension","result":{"text":bad,"clipped":false}});
            assert!(serde_json::from_value::<ToolPresentationDetail>(value).is_err());
        }
    }
}
