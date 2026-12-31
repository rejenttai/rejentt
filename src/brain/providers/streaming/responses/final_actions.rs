use super::super::result::ResultText;
use super::arguments::ArgumentsError;
use super::batch::ResponsesCallBatch;
use crate::contracts::sse::SseFrame;

/// Stateful, fail-closed assembler for one OpenAI Responses function-call stream.
///
/// This is a provider-data boundary, not an execution boundary. Callers must
/// validate each returned action against the normal tool schema and permissions.
pub struct ResponsesFinalActions {
    batch: ResponsesCallBatch,
    answer: Option<(u64, ResultText)>,
    finished: bool,
    failed: bool,
}

impl ResponsesFinalActions {
    pub fn new(max_calls: usize, max_bytes_per_call: usize) -> Self {
        Self {
            batch: ResponsesCallBatch::new(max_calls, max_bytes_per_call),
            answer: None,
            finished: false,
            failed: false,
        }
    }

    /// Observe only a frame already accepted by the bounded assembler.
    /// A registered completion is a preview, not a committed action.
    pub(in crate::brain::providers) fn observe_completion(
        &mut self,
        frame: &SseFrame,
    ) -> Option<String> {
        if self.failed || self.finished {
            return None;
        }
        let kind = frame.event.as_deref()?;
        if !matches!(
            kind,
            "response.output_item.added" | "response.function_call_arguments.delta"
        ) {
            return None;
        }
        let value: serde_json::Value = serde_json::from_str(&frame.data).ok()?;
        if value["type"].as_str() != Some(kind) {
            self.answer = None;
            return None;
        }
        let index = value["output_index"].as_u64()?;
        if kind == "response.output_item.added" {
            let item = &value["item"];
            if item["type"] == "function_call"
                && item["name"] == "complete_task"
                && item["arguments"].as_str() == Some("")
                && self.batch.call_ids.get(&index).is_some_and(Option::is_some)
            {
                self.answer = Some((index, ResultText::default()));
            }
            return None;
        }
        let (active, projection) = self.answer.as_mut()?;
        if *active != index {
            self.answer = None;
            return None;
        }
        projection.push(value["delta"].as_str()?)
    }

    #[allow(clippy::type_complexity)]
    /// Consume one frame in provider order, returning untrusted actions only
    /// after successful response completion and all per-call done events.
    pub fn consume(
        &mut self,
        frame: &SseFrame,
    ) -> Result<Option<Vec<(String, String, serde_json::Value)>>, ArgumentsError> {
        self.consume_with_metadata(frame)?
            .map(|calls| {
                calls
                    .into_iter()
                    .map(|(tool_call_id, name, arguments)| {
                        tool_call_id
                            .map(|id| (id.as_str().to_owned(), name, arguments))
                            .ok_or(ArgumentsError::InvalidEvent)
                    })
                    .collect()
            })
            .transpose()
    }

    /// Consume one frame and return validated optional provider call IDs only
    /// after successful response completion and all per-call done events.
    #[allow(clippy::type_complexity)]
    pub fn consume_with_metadata(
        &mut self,
        frame: &SseFrame,
    ) -> Result<
        Option<
            Vec<(
                Option<crate::contracts::tool_call_id::ToolCallId>,
                String,
                serde_json::Value,
            )>,
        >,
        ArgumentsError,
    > {
        if self.finished || self.failed {
            return Err(ArgumentsError::InvalidEvent);
        }
        let event = frame.event.as_deref();
        if matches!(
            event,
            Some("response.failed" | "response.incomplete" | "error")
        ) {
            self.failed = true;
            return Err(ArgumentsError::InvalidEvent);
        }
        // Never accept argument fragments before their registered output item.
        if event == Some("response.function_call_arguments.delta") {
            let value: serde_json::Value =
                serde_json::from_str(&frame.data).map_err(|_| ArgumentsError::InvalidEvent)?;
            let index = value
                .get("output_index")
                .and_then(serde_json::Value::as_u64)
                .ok_or(ArgumentsError::InvalidEvent)?;
            if !self.batch.call_ids.contains_key(&index) {
                self.failed = true;
                return Err(ArgumentsError::UnexpectedIndex);
            }
        }
        let result = match event {
            Some("response.output_item.added") => self
                .batch
                .register_call_with_optional_id(frame)
                .map(|_| None),
            Some("response.function_call_arguments.delta") => self.batch.push(frame).map(|_| None),
            Some("response.function_call_arguments.done") => {
                self.batch.complete(frame).map(|_| None)
            }
            Some("response.output_item.done") => self
                .batch
                .complete_output_item_with_optional_id(frame)
                .map(|_| None),
            Some("response.completed") => {
                if self.batch.calls.is_empty() {
                    Err(ArgumentsError::InvalidEvent)
                } else {
                    self.batch
                        .finalized_named_calls_with_optional_ids(frame)
                        .map(Some)
                }
            }
            _ => Ok(None),
        };
        match result {
            Ok(actions) => {
                if actions.is_some() {
                    self.finished = true;
                }
                Ok(actions)
            }
            Err(error) => {
                self.failed = true;
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ResponsesFinalActions;
    use crate::contracts::sse::SseFrame;
    use serde_json::{json, Value};

    fn frame(kind: &str, mut data: Value) -> SseFrame {
        data["type"] = json!(kind);
        SseFrame {
            event: Some(kind.to_owned()),
            data: data.to_string(),
        }
    }

    #[test]
    fn completion_projection_uses_registered_name_and_index() {
        for (name, expected) in [("complete_task", "ไทย done"), ("read_file", "")] {
            let mut assembly = ResponsesFinalActions::new(1, 128);
            let start = frame(
                "response.output_item.added",
                json!({"output_index": 0, "item": {
                    "type": "function_call", "call_id": "call_fixture",
                    "name": name, "arguments": ""
                }}),
            );
            assembly.consume_with_metadata(&start).unwrap();
            assert_eq!(assembly.observe_completion(&start), None);
            let mut shown = String::new();
            for fragment in [r#"{"result":"ไทย "#, r#"done"}"#] {
                let delta = frame(
                    "response.function_call_arguments.delta",
                    json!({"output_index": 0, "delta": fragment}),
                );
                assembly.consume_with_metadata(&delta).unwrap();
                if let Some(text) = assembly.observe_completion(&delta) {
                    shown.push_str(&text);
                }
            }
            assert_eq!(shown, expected);
        }
    }

    #[test]
    fn large_completion_budget_is_bound_to_registered_name() {
        use crate::brain::limits::MAX_STREAMED_TOOL_ARGUMENT_BYTES;

        for name in ["complete_task", "read_file"] {
            let mut assembly = ResponsesFinalActions::new(1, MAX_STREAMED_TOOL_ARGUMENT_BYTES);
            let start = frame(
                "response.output_item.added",
                json!({"output_index":0,"item":{"type":"function_call","call_id":"call_fixture","name":name}}),
            );
            assembly.consume_with_metadata(&start).unwrap();
            let arguments =
                json!({"result":"x".repeat(MAX_STREAMED_TOOL_ARGUMENT_BYTES)}).to_string();
            let delta = frame(
                "response.function_call_arguments.delta",
                json!({"output_index":0,"delta":arguments}),
            );
            assert_eq!(
                assembly.consume_with_metadata(&delta).is_ok(),
                name == "complete_task"
            );
            if name == "complete_task" {
                assembly
                    .consume_with_metadata(&frame(
                        "response.function_call_arguments.done",
                        json!({"output_index":0}),
                    ))
                    .unwrap();
                assert!(assembly.consume_with_metadata(&frame(
                    "response.output_item.done",
                    json!({"output_index":0,"item":{"type":"function_call","call_id":"call_fixture","name":"read_file"}}),
                )).is_err());
            }
        }
    }

    #[test]
    fn canonical_completion_requires_an_unambiguous_result_object() {
        use super::ArgumentsError;

        for (arguments, valid) in [
            (r#" {"result":"done"}"#, true),
            (r#"["done"]"#, false),
            (r#"{"result":"first","result":"second"}"#, false),
        ] {
            let mut assembly = ResponsesFinalActions::new(1, 128);
            let item = json!({
                "type": "function_call", "call_id": "call_fixture", "name": "complete_task"
            });
            for event in [
                frame(
                    "response.output_item.added",
                    json!({"output_index": 0, "item": item}),
                ),
                frame(
                    "response.function_call_arguments.delta",
                    json!({"output_index": 0, "delta": arguments}),
                ),
                frame(
                    "response.function_call_arguments.done",
                    json!({"output_index": 0}),
                ),
                frame(
                    "response.output_item.done",
                    json!({"output_index": 0, "item": item}),
                ),
            ] {
                assert_eq!(assembly.consume_with_metadata(&event).unwrap(), None);
            }
            let end = frame(
                "response.completed",
                json!({"response": {"status":"completed"}}),
            );
            let outcome = assembly.consume_with_metadata(&end);
            if valid {
                assert_eq!(outcome.unwrap().unwrap()[0].2, json!({"result":"done"}));
            } else {
                assert_eq!(outcome, Err(ArgumentsError::InvalidJson));
            }
        }
    }
}
