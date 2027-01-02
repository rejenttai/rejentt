//! Model-facing projection of ordered workspace observations from a task turn.
//!
//! The turn result carries the observations; this module adapts them to the existing
//! model-context contract without changing lifecycle state or prompt policy.

use crate::contracts::goal_turn::WorkspaceObservation;
use crate::harness::execution::workspace_action_name;
use crate::task_lifecycle::WorkspaceSearchLocation;
use serde_json::{json, Value};

fn observation_size(observation: &WorkspaceObservation) -> usize {
    match observation {
        WorkspaceObservation::ProcessFinished { result } => result
            .combined_output
            .as_ref()
            .map_or_else(
                || result.stdout.len().saturating_add(result.stderr.len()),
                String::len,
            )
            .saturating_add(result.test_filter.as_ref().map_or(0, String::len))
            .saturating_add(result.sandbox_evidence.as_ref().map_or(0, |evidence| {
                serde_json::to_vec(evidence).map_or(usize::MAX, |encoded| encoded.len())
            }))
            .saturating_add(512),
        WorkspaceObservation::FileRead { path, contents } => {
            path.to_string_lossy().len().saturating_add(contents.len())
        }
        WorkspaceObservation::FileRangeRead { path, excerpt, .. } => {
            path.to_string_lossy().len().saturating_add(excerpt.len())
        }
        WorkspaceObservation::DirectoryListed { path, entries } => entries
            .iter()
            .fold(path.to_string_lossy().len(), |total, entry| {
                total.saturating_add(entry.to_string_lossy().len())
            }),
        WorkspaceObservation::DirectoryCreated { path }
        | WorkspaceObservation::FileCreated { path, .. }
        | WorkspaceObservation::FileCreationFailed { path, .. }
        | WorkspaceObservation::DirectoryCreationFailed { path, .. } => {
            path.to_string_lossy().len()
        }
        WorkspaceObservation::TextSearched {
            directory,
            locations,
        }
        | WorkspaceObservation::TreeTextSearched {
            directory,
            locations,
        } => locations
            .iter()
            .fold(directory.to_string_lossy().len(), |total, location| {
                total.saturating_add(location.path.to_string_lossy().len())
            }),
        WorkspaceObservation::TextReplaced { path, .. }
        | WorkspaceObservation::TextReplacementFailed { path, .. }
        | WorkspaceObservation::PatchFailed { path, .. } => path.to_string_lossy().len(),
        WorkspaceObservation::PatchApplied {
            path,
            before_diff,
            after_diff,
            ..
        } => path
            .to_string_lossy()
            .len()
            .saturating_add(before_diff.len())
            .saturating_add(after_diff.len()),
        WorkspaceObservation::TextSearchFailed { directory, .. }
        | WorkspaceObservation::TreeTextSearchFailed { directory, .. } => {
            directory.to_string_lossy().len()
        }
        WorkspaceObservation::ActionFailed { error, .. } => error.to_string().len(),
        WorkspaceObservation::ExtensionCompleted { name, result } => {
            name.len().saturating_add(result.len())
        }
        WorkspaceObservation::AgentQuestion { request, response } => request
            .question
            .len()
            .saturating_add(
                request
                    .options
                    .iter()
                    .fold(0_usize, |total, option| total.saturating_add(option.len())),
            )
            .saturating_add(match response {
                crate::contracts::goal_turn::AgentQuestionResponse::Answered(answer) => {
                    answer.len()
                }
                _ => 0,
            }),
    }
}

fn observation_value(observation: &WorkspaceObservation) -> Value {
    match observation {
        WorkspaceObservation::ProcessFinished { result } => {
            let mut result_value = serde_json::to_value(result).unwrap_or(Value::Null);
            if let Some(output) = result.combined_output.as_ref() {
                if let Some(object) = result_value.as_object_mut() {
                    object.remove("stdout");
                    object.remove("stderr");
                    object.remove("combined_output");
                    object.insert("output".to_owned(), Value::String(output.clone()));
                }
            }
            json!({"type":"process_finished", "result":result_value})
        }
        WorkspaceObservation::FileRead { path, contents } => {
            json!({"type":"file_read", "path":path.to_string_lossy(), "contents":contents})
        }
        WorkspaceObservation::FileRangeRead {
            path,
            start_line,
            end_line,
            excerpt,
        } => json!({
            "type":"file_range_read",
            "path":path.to_string_lossy(),
            "start_line":start_line,
            "end_line":end_line,
            "excerpt":excerpt
        }),
        WorkspaceObservation::DirectoryListed { path, entries } => json!({
            "type":"directory_listed",
            "path":path.to_string_lossy(),
            "entries":entries.iter().map(|entry| entry.to_string_lossy().into_owned()).collect::<Vec<_>>()
        }),
        WorkspaceObservation::DirectoryCreated { path } => {
            json!({"type":"directory_created", "path":path.to_string_lossy()})
        }
        WorkspaceObservation::TextSearched {
            directory,
            locations,
        } => json!({
            "type":"text_searched",
            "directory":directory.to_string_lossy(),
            "locations":search_locations(locations)
        }),
        WorkspaceObservation::TreeTextSearched {
            directory,
            locations,
        } => json!({
            "type":"tree_text_searched",
            "directory":directory.to_string_lossy(),
            "locations":search_locations(locations)
        }),
        WorkspaceObservation::FileCreated {
            path,
            bytes_written,
        } => json!({
            "type":"file_created",
            "path":path.to_string_lossy(),
            "bytes_written":bytes_written
        }),
        WorkspaceObservation::FileCreationFailed { path, error } => json!({
            "type":"file_creation_failed",
            "path":path.to_string_lossy(),
            "error":error.to_string()
        }),
        WorkspaceObservation::DirectoryCreationFailed { path, error } => json!({
            "type":"directory_creation_failed",
            "path":path.to_string_lossy(),
            "error":error.to_string()
        }),
        WorkspaceObservation::TextReplaced {
            path,
            bytes_written,
        } => json!({
            "type":"text_replaced",
            "path":path.to_string_lossy(),
            "bytes_written":bytes_written
        }),
        WorkspaceObservation::TextReplacementFailed { path, error } => json!({
            "type":"text_replacement_failed",
            "path":path.to_string_lossy(),
            "error":error.to_string()
        }),
        WorkspaceObservation::PatchApplied {
            path,
            bytes_written,
            before_diff,
            after_diff,
        } => json!({
            "type":"patch_applied",
            "path":path.to_string_lossy(),
            "bytes_written":bytes_written,
            "before_diff":before_diff,
            "after_diff":after_diff
        }),
        WorkspaceObservation::PatchFailed { path, error } => json!({
            "type":"patch_failed",
            "path":path.to_string_lossy(),
            "error":error.to_string()
        }),
        WorkspaceObservation::TextSearchFailed { directory, error } => json!({
            "type":"text_search_failed",
            "directory":directory.to_string_lossy(),
            "error":error.to_string()
        }),
        WorkspaceObservation::TreeTextSearchFailed { directory, error } => json!({
            "type":"tree_text_search_failed",
            "directory":directory.to_string_lossy(),
            "error":error.to_string()
        }),
        WorkspaceObservation::ActionFailed { action, error } => json!({
            "type":"action_failed",
            "action":workspace_action_name(action),
            "error":error.to_string()
        }),
        WorkspaceObservation::ExtensionCompleted { name, result } => json!({
            "type":"extension_completed",
            "name":name,
            "result":result
        }),
        WorkspaceObservation::AgentQuestion { request, response } => {
            let response = match response {
                crate::contracts::goal_turn::AgentQuestionResponse::Answered(answer) => {
                    json!({"status":"answered", "answer":answer})
                }
                crate::contracts::goal_turn::AgentQuestionResponse::Dismissed => {
                    json!({"status":"dismissed"})
                }
                crate::contracts::goal_turn::AgentQuestionResponse::Unavailable => {
                    json!({"status":"unavailable"})
                }
                crate::contracts::goal_turn::AgentQuestionResponse::Cancelled => {
                    json!({"status":"cancelled"})
                }
            };
            json!({
                "type":"agent_question",
                "question":request.question,
                "options":request.options,
                "response":response
            })
        }
    }
}

fn search_locations(locations: &[WorkspaceSearchLocation]) -> Vec<Value> {
    locations
        .iter()
        .map(|location| json!({"path":location.path.to_string_lossy(), "line":location.line}))
        .collect()
}

impl crate::contracts::model_context::ModelObservation for WorkspaceObservation {
    fn to_model_value(&self) -> Value {
        observation_value(self)
    }

    fn estimated_size(&self) -> usize {
        observation_size(self)
    }

    fn compactable_text_count(&self) -> usize {
        match self {
            WorkspaceObservation::ProcessFinished { result } => {
                if result.combined_output.is_some() {
                    1
                } else {
                    2
                }
            }
            WorkspaceObservation::PatchApplied { .. } => 2,
            WorkspaceObservation::FileRead { .. }
            | WorkspaceObservation::FileRangeRead { .. }
            | WorkspaceObservation::ExtensionCompleted { .. } => 1,
            WorkspaceObservation::DirectoryListed { .. }
            | WorkspaceObservation::DirectoryCreated { .. }
            | WorkspaceObservation::TextSearched { .. }
            | WorkspaceObservation::TreeTextSearched { .. }
            | WorkspaceObservation::FileCreated { .. }
            | WorkspaceObservation::FileCreationFailed { .. }
            | WorkspaceObservation::DirectoryCreationFailed { .. }
            | WorkspaceObservation::TextReplaced { .. }
            | WorkspaceObservation::TextReplacementFailed { .. }
            | WorkspaceObservation::PatchFailed { .. }
            | WorkspaceObservation::TextSearchFailed { .. }
            | WorkspaceObservation::TreeTextSearchFailed { .. }
            | WorkspaceObservation::ActionFailed { .. }
            | WorkspaceObservation::AgentQuestion { .. } => 0,
        }
    }

    fn compactable_text_at(&mut self, index: usize) -> Option<&mut String> {
        match self {
            WorkspaceObservation::ProcessFinished { result } => {
                if let Some(output) = result.combined_output.as_mut() {
                    (index == 0).then_some(output)
                } else {
                    match index {
                        0 => Some(&mut result.stdout),
                        1 => Some(&mut result.stderr),
                        _ => None,
                    }
                }
            }
            WorkspaceObservation::FileRead { contents, .. } if index == 0 => Some(contents),
            WorkspaceObservation::FileRangeRead { excerpt, .. } if index == 0 => Some(excerpt),
            WorkspaceObservation::PatchApplied {
                before_diff,
                after_diff,
                ..
            } => match index {
                0 => Some(before_diff),
                1 => Some(after_diff),
                _ => None,
            },
            WorkspaceObservation::ExtensionCompleted { result, .. } if index == 0 => Some(result),
            _ => None,
        }
    }
}
