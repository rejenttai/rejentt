use super::provider_text_delta;
use super::result::ResultText;
use crate::contracts::sse::SseFrame;
use crate::contracts::tool_call_id::ToolCallId;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Failures while validating or assembling an Anthropic Messages stream.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AnthropicAssemblyError {
    InvalidJson,
    InvalidToolCall(&'static str),
}

/// Stateful, fail-closed assembler for one Anthropic Messages tool-use stream.
///
/// It returns text deltas separately from tool arguments and never executes a
/// tool. The caller remains responsible for validating the final action.
pub(crate) struct AnthropicFinalActions {
    result: Option<ResultText>,
    blocks: BTreeMap<usize, (Option<ToolCallId>, String, String)>,
    text_blocks: BTreeSet<usize>,
    seen_blocks: BTreeSet<usize>,
    closed_blocks: BTreeSet<usize>,
    completed_blocks: BTreeSet<usize>,
    max_bytes_per_call: usize,
    completed: bool,
    failed: bool,
    tool_use_stop: bool,
    seen_usage_start: bool,
    pub(in crate::brain::providers) usage: crate::brain::ModelTokenUsage,
}

impl AnthropicFinalActions {
    pub(crate) fn new(max_bytes_per_call: usize) -> Self {
        Self {
            result: None,
            blocks: BTreeMap::new(),
            text_blocks: BTreeSet::new(),
            seen_blocks: BTreeSet::new(),
            closed_blocks: BTreeSet::new(),
            completed_blocks: BTreeSet::new(),
            max_bytes_per_call,
            completed: false,
            failed: false,
            tool_use_stop: false,
            seen_usage_start: false,
            usage: Default::default(),
        }
    }

    /// Consume one provider frame, returning only decoded display text.
    pub(crate) fn push(
        &mut self,
        frame: &SseFrame,
    ) -> Result<Option<String>, AnthropicAssemblyError> {
        self.push_observed(frame, None)
    }

    pub(crate) fn push_observed(
        &mut self,
        frame: &SseFrame,
        on_result: Option<&mut dyn FnMut(String)>,
    ) -> Result<Option<String>, AnthropicAssemblyError> {
        if self.completed || self.failed {
            self.failed = true;
            return Err(Self::invalid_tool_call());
        }

        let result = self.push_frame(frame, on_result);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    /// Return the single complete tool call only after a valid terminal frame.
    #[allow(dead_code)] // action-only compatibility wrapper retained for internal callers
    pub(crate) fn finish(self) -> Result<(String, Value), AnthropicAssemblyError> {
        let (_, name, arguments) = self.finish_with_metadata()?;
        Ok((name, arguments))
    }

    /// Return the complete call with its optional validated provider ID.
    pub(crate) fn finish_with_metadata(
        self,
    ) -> Result<(Option<ToolCallId>, String, Value), AnthropicAssemblyError> {
        if self.failed
            || !self.completed
            || !self.tool_use_stop
            || self.blocks.len() != 1
            || self.completed_blocks.len() != 1
        {
            return Err(AnthropicAssemblyError::InvalidToolCall(
                "stream ended without one complete tool call",
            ));
        }
        let (_, (tool_call_id, name, arguments)) = self
            .blocks
            .into_iter()
            .next()
            .ok_or(AnthropicAssemblyError::InvalidToolCall("missing tool call"))?;
        let arguments =
            serde_json::from_str(&arguments).map_err(|_| AnthropicAssemblyError::InvalidJson)?;
        Ok((tool_call_id, name, arguments))
    }

    fn push_frame(
        &mut self,
        frame: &SseFrame,
        on_result: Option<&mut dyn FnMut(String)>,
    ) -> Result<Option<String>, AnthropicAssemblyError> {
        let event: Value =
            serde_json::from_str(&frame.data).map_err(|_| AnthropicAssemblyError::InvalidJson)?;
        if frame.event.as_deref() != event["type"].as_str() {
            return Err(Self::invalid_tool_call());
        }
        if self.tool_use_stop
            && matches!(
                frame.event.as_deref(),
                Some("content_block_start" | "content_block_delta" | "content_block_stop")
            )
        {
            return Err(Self::invalid_tool_call());
        }

        match frame.event.as_deref() {
            Some("message_start") => {
                if !self.seen_usage_start && self.seen_blocks.is_empty() && !self.tool_use_stop {
                    self.usage = crate::brain::parse_anthropic::anthropic_input_usage(
                        &event["message"]["usage"],
                    );
                } else {
                    self.usage = Default::default();
                }
                self.seen_usage_start = true;
            }
            Some("content_block_start") => {
                let index = usize::try_from(
                    event["index"]
                        .as_u64()
                        .ok_or_else(Self::invalid_tool_call)?,
                )
                .map_err(|_| Self::invalid_tool_call())?;
                let block = &event["content_block"];
                let block_type = block["type"].as_str().ok_or_else(Self::invalid_tool_call)?;
                if !self.seen_blocks.insert(index) {
                    return Err(Self::invalid_tool_call());
                }
                if block_type == "tool_use" {
                    let name = block["name"].as_str().ok_or_else(Self::invalid_tool_call)?;
                    let tool_call_id = match block.get("id") {
                        None => None,
                        Some(Value::String(id)) => {
                            Some(ToolCallId::parse(id).map_err(|_| Self::invalid_tool_call())?)
                        }
                        Some(_) => return Err(Self::invalid_tool_call()),
                    };
                    if !self.blocks.is_empty() {
                        return Err(Self::invalid_tool_call());
                    }
                    if on_result.is_some()
                        && name == "complete_task"
                        && tool_call_id.is_some()
                        && block["input"]
                            .as_object()
                            .is_some_and(|input| input.is_empty())
                    {
                        self.result = Some(ResultText::default());
                    }
                    self.blocks
                        .insert(index, (tool_call_id, name.to_owned(), String::new()));
                } else if block_type == "text" {
                    self.text_blocks.insert(index);
                }
            }
            Some("content_block_delta") => {
                let delta_type = event["delta"]["type"]
                    .as_str()
                    .ok_or_else(Self::invalid_tool_call)?;
                if delta_type == "text_delta" {
                    let index = usize::try_from(
                        event["index"]
                            .as_u64()
                            .ok_or_else(Self::invalid_tool_call)?,
                    )
                    .map_err(|_| Self::invalid_tool_call())?;
                    if !self.text_blocks.contains(&index) || self.closed_blocks.contains(&index) {
                        return Err(Self::invalid_tool_call());
                    }
                }
                if event["delta"]["type"] == "input_json_delta" {
                    let index = usize::try_from(
                        event["index"]
                            .as_u64()
                            .ok_or_else(Self::invalid_tool_call)?,
                    )
                    .map_err(|_| Self::invalid_tool_call())?;
                    let chunk = event["delta"]["partial_json"]
                        .as_str()
                        .ok_or_else(Self::invalid_tool_call)?;
                    let (_, name, arguments) = self
                        .blocks
                        .get_mut(&index)
                        .ok_or_else(Self::invalid_tool_call)?;
                    if self.completed_blocks.contains(&index)
                        || self.closed_blocks.contains(&index)
                        || arguments.len().saturating_add(chunk.len())
                            > crate::brain::limits::streamed_argument_limit(
                                name,
                                self.max_bytes_per_call,
                            )
                    {
                        return Err(Self::invalid_tool_call());
                    }
                    arguments.push_str(chunk);
                    if let (Some(projection), Some(deliver)) = (&mut self.result, on_result) {
                        if let Some(text) = projection.push(chunk) {
                            deliver(text);
                        }
                    }
                }
            }
            Some("content_block_stop") => {
                let index = usize::try_from(
                    event["index"]
                        .as_u64()
                        .ok_or_else(Self::invalid_tool_call)?,
                )
                .map_err(|_| Self::invalid_tool_call())?;
                if !self.seen_blocks.contains(&index) || !self.closed_blocks.insert(index) {
                    return Err(Self::invalid_tool_call());
                }
                if self.blocks.contains_key(&index) {
                    self.completed_blocks.insert(index);
                }
            }
            Some("message_delta") => {
                if self.tool_use_stop
                    || event["delta"]["stop_reason"] != "tool_use"
                    || self.blocks.len() != 1
                    || self.completed_blocks.len() != 1
                    || self
                        .text_blocks
                        .iter()
                        .any(|index| !self.closed_blocks.contains(index))
                {
                    return Err(Self::invalid_tool_call());
                }
                self.tool_use_stop = true;
                // The terminal delta is cumulative; the message_start output
                // count is preliminary and must never be added to this one.
                self.usage.completion_tokens = event["usage"]["output_tokens"].as_u64();
            }
            Some("message_stop") => {
                if !self.tool_use_stop || self.blocks.len() != 1 || self.completed_blocks.len() != 1
                {
                    return Err(Self::invalid_tool_call());
                }
                self.completed = true;
            }
            Some("error") => return Err(Self::invalid_tool_call()),
            _ => {}
        }

        let text = provider_text_delta(frame);
        if frame.event.as_deref() == Some("content_block_delta")
            && event["delta"]["type"] == "text_delta"
            && text.is_none()
        {
            return Err(AnthropicAssemblyError::InvalidJson);
        }
        Ok(text)
    }

    fn invalid_tool_call() -> AnthropicAssemblyError {
        AnthropicAssemblyError::InvalidToolCall("invalid Anthropic streaming tool call")
    }
}

#[cfg(test)]
mod tests {
    use super::AnthropicFinalActions;
    use crate::contracts::sse::SseFrame;
    use serde_json::{json, Value};

    fn frame(event: &str, mut data: Value) -> SseFrame {
        data["type"] = Value::String(event.to_owned());
        SseFrame {
            event: Some(event.to_owned()),
            data: data.to_string(),
        }
    }

    fn tool_start(index: u64) -> SseFrame {
        frame(
            "content_block_start",
            json!({"index":index,"content_block":{"type":"tool_use","name":"read_file"}}),
        )
    }

    fn argument_delta(index: u64, partial_json: &str) -> SseFrame {
        frame(
            "content_block_delta",
            json!({"index":index,"delta":{"type":"input_json_delta","partial_json":partial_json}}),
        )
    }

    fn text_start(index: u64) -> SseFrame {
        frame(
            "content_block_start",
            json!({"index":index,"content_block":{"type":"text","text":""}}),
        )
    }

    #[test]
    fn result_projection_requires_a_named_identified_empty_completion_block() {
        for block in [
            json!({"type":"tool_use","id":"toolu_other","name":"read_file","input":{}}),
            json!({"type":"tool_use","name":"complete_task","input":{}}),
            json!({"type":"tool_use","id":"toolu_other","name":"complete_task","input":{"extra":"private"}}),
        ] {
            let mut actions = AnthropicFinalActions::new(128);
            let mut reject = |_| panic!("not a qualified completion");
            actions
                .push_observed(
                    &frame(
                        "content_block_start",
                        json!({"index":0,"content_block":block}),
                    ),
                    Some(&mut reject),
                )
                .unwrap();
            actions
                .push_observed(
                    &argument_delta(0, r#"{"result":"not an answer"}"#),
                    Some(&mut reject),
                )
                .unwrap();
        }
    }

    #[test]
    fn result_projection_cannot_cross_a_closed_block_or_failed_stream() {
        let mut actions = AnthropicFinalActions::new(128);
        let mut shown = String::new();
        let mut deliver = |text: String| shown.push_str(&text);
        actions.push_observed(&frame("content_block_start",
            json!({"index":0,"content_block":{"type":"tool_use","id":"toolu_one","name":"complete_task","input":{}}})), Some(&mut deliver)).unwrap();
        actions
            .push_observed(
                &argument_delta(0, r#"{"result":"answer"}"#),
                Some(&mut deliver),
            )
            .unwrap();
        actions
            .push_observed(
                &frame("content_block_stop", json!({"index":0})),
                Some(&mut deliver),
            )
            .unwrap();
        for index in [0, 1] {
            assert!(actions
                .push_observed(&argument_delta(index, "private"), Some(&mut deliver))
                .is_err());
        }
        assert_eq!(shown, "answer");
        assert!(actions.finish_with_metadata().is_err());
    }

    fn complete_tool_prefix() -> AnthropicFinalActions {
        let mut actions = AnthropicFinalActions::new(32);
        actions.push(&tool_start(0)).expect("tool start");
        actions
            .push(&argument_delta(0, r#"{"path":"README.md"}"#))
            .expect("arguments");
        actions
            .push(&frame("content_block_stop", json!({"index":0})))
            .expect("block stop");
        actions
    }

    fn complete_tool_use() -> AnthropicFinalActions {
        let mut actions = complete_tool_prefix();
        actions
            .push(&frame(
                "message_delta",
                json!({"delta":{"stop_reason":"tool_use"}}),
            ))
            .expect("tool-use stop reason");
        actions
            .push(&frame("message_stop", json!({})))
            .expect("message stop");
        actions
    }

    #[test]
    fn returns_one_complete_tool_call_after_message_stop() {
        let (name, arguments) = complete_tool_use().finish().expect("complete call");
        assert_eq!(name, "read_file");
        assert_eq!(arguments, json!({"path":"README.md"}));

        let (tool_call_id, name, arguments) = complete_tool_use()
            .finish_with_metadata()
            .expect("complete call with optional metadata");
        assert!(tool_call_id.is_none());
        assert_eq!(name, "read_file");
        assert_eq!(arguments, json!({"path":"README.md"}));
    }

    #[test]
    fn preserves_optional_validated_tool_use_ids() {
        let mut actions = AnthropicFinalActions::new(32);
        actions
            .push(&frame(
                "content_block_start",
                json!({"index":0,"content_block":{"type":"tool_use","id":"toolu_A-09.:_","name":"read_file"}}),
            ))
            .expect("valid tool start");
        actions
            .push(&argument_delta(0, r#"{"path":"README.md"}"#))
            .expect("arguments");
        actions
            .push(&frame("content_block_stop", json!({"index":0})))
            .expect("block stop");
        actions
            .push(&frame(
                "message_delta",
                json!({"delta":{"stop_reason":"tool_use"}}),
            ))
            .expect("tool-use stop reason");
        actions
            .push(&frame("message_stop", json!({})))
            .expect("message stop");
        let (tool_call_id, name, _) = actions.finish_with_metadata().expect("complete call");
        assert_eq!(
            tool_call_id.as_ref().map(|id| id.as_str()),
            Some("toolu_A-09.:_")
        );
        assert_eq!(name, "read_file");

        for id in [
            json!(""),
            json!("a".repeat(257)),
            json!("toolu/id"),
            json!("é"),
            Value::Null,
            json!(17),
        ] {
            let mut actions = AnthropicFinalActions::new(32);
            assert!(
                actions
                    .push(&frame(
                        "content_block_start",
                        json!({"index":0,"content_block":{"type":"tool_use","id":id,"name":"read_file"}}),
                    ))
                    .is_err(),
                "accepted invalid tool-use ID {id:?}"
            );
        }
    }

    #[test]
    fn returns_text_deltas_but_never_tool_arguments() {
        let mut actions = AnthropicFinalActions::new(32);
        actions.push(&text_start(0)).expect("text block start");
        let text = frame(
            "content_block_delta",
            json!({"index":0,"delta":{"type":"text_delta","text":"hello"}}),
        );
        assert_eq!(
            actions.push(&text).expect("text delta").as_deref(),
            Some("hello")
        );
        actions
            .push(&frame("content_block_stop", json!({"index":0})))
            .expect("text block stop");
        actions.push(&tool_start(1)).expect("tool start");
        assert_eq!(
            actions
                .push(&argument_delta(1, "secret"))
                .expect("tool argument"),
            None
        );
    }

    #[test]
    fn rejects_text_delta_from_a_thinking_block_without_exposing_it() {
        let mut actions = AnthropicFinalActions::new(32);
        actions
            .push(&frame(
                "content_block_start",
                json!({
                    "index": 0,
                    "content_block": {"type": "thinking", "thinking": "", "signature": ""}
                }),
            ))
            .expect("thinking block start");

        let mismatched_delta = frame(
            "content_block_delta",
            json!({"index":0,"delta":{"type":"text_delta","text":"private reasoning"}}),
        );

        assert!(actions.push(&mismatched_delta).is_err());
    }

    #[test]
    fn rejects_event_type_mismatch_and_malformed_text_delta() {
        let mut actions = AnthropicFinalActions::new(32);
        let mismatch = SseFrame {
            event: Some("message_stop".to_owned()),
            data: json!({"type":"message_delta"}).to_string(),
        };
        assert!(actions.push(&mismatch).is_err());

        let mut actions = AnthropicFinalActions::new(32);
        let malformed_text = frame(
            "content_block_delta",
            json!({"index":0,"delta":{"type":"text_delta"}}),
        );
        assert!(actions.push(&malformed_text).is_err());
    }

    #[test]
    fn rejects_second_tool_and_arguments_for_unknown_or_completed_blocks() {
        let mut actions = AnthropicFinalActions::new(32);
        actions.push(&tool_start(0)).expect("first tool");
        assert!(actions.push(&tool_start(1)).is_err());

        let mut actions = AnthropicFinalActions::new(32);
        assert!(actions.push(&argument_delta(0, "{}")).is_err());

        let mut actions = AnthropicFinalActions::new(32);
        actions.push(&tool_start(0)).expect("tool start");
        actions
            .push(&frame("content_block_stop", json!({"index":0})))
            .expect("block stop");
        assert!(actions.push(&argument_delta(0, "{}")).is_err());
    }

    #[test]
    fn typed_completion_retains_large_result_but_other_calls_stay_bounded() {
        use crate::brain::limits::MAX_STREAMED_TOOL_ARGUMENT_BYTES;

        let result = "x".repeat(MAX_STREAMED_TOOL_ARGUMENT_BYTES);
        let arguments = json!({"result":result}).to_string();
        for name in ["complete_task", "read_file"] {
            let mut actions = AnthropicFinalActions::new(MAX_STREAMED_TOOL_ARGUMENT_BYTES);
            actions
                .push(&frame(
                    "content_block_start",
                    json!({"index":0,"content_block":{"type":"tool_use","name":name}}),
                ))
                .unwrap();
            let accepted = actions.push(&argument_delta(0, &arguments)).is_ok();
            assert_eq!(accepted, name == "complete_task");
            if accepted {
                actions
                    .push(&frame("content_block_stop", json!({"index":0})))
                    .unwrap();
                actions
                    .push(&frame(
                        "message_delta",
                        json!({"delta":{"stop_reason":"tool_use"}}),
                    ))
                    .unwrap();
                actions.push(&frame("message_stop", json!({}))).unwrap();
                let (actual_name, value) = actions.finish().unwrap();
                assert_eq!(actual_name, name);
                assert_eq!(value, json!({"result":result}));
            }
        }
    }

    #[test]
    fn rejects_oversized_arguments() {
        let mut actions = AnthropicFinalActions::new(2);
        actions.push(&tool_start(0)).expect("tool start");
        assert!(actions.push(&argument_delta(0, "123")).is_err());
    }

    #[test]
    fn requires_one_completed_tool_before_message_stop_reason_and_end() {
        let mut actions = AnthropicFinalActions::new(32);
        assert!(actions
            .push(&frame(
                "message_delta",
                json!({"delta":{"stop_reason":"tool_use"}}),
            ))
            .is_err());

        let mut actions = AnthropicFinalActions::new(32);
        actions.push(&tool_start(0)).expect("tool start");
        assert!(actions
            .push(&frame(
                "message_delta",
                json!({"delta":{"stop_reason":"tool_use"}}),
            ))
            .is_err());

        let mut actions = AnthropicFinalActions::new(32);
        assert!(actions.push(&frame("message_stop", json!({}))).is_err());

        let actions = complete_tool_prefix();
        assert!(actions.finish().is_err());
    }

    #[test]
    fn rejects_content_after_stop_reason_and_any_frame_after_completion() {
        let mut actions = complete_tool_prefix();
        actions
            .push(&frame(
                "message_delta",
                json!({"delta":{"stop_reason":"tool_use"}}),
            ))
            .expect("tool-use stop reason");
        assert!(actions.push(&tool_start(1)).is_err());

        let mut actions = complete_tool_use();
        assert!(actions.push(&frame("ping", json!({}))).is_err());
    }

    #[test]
    fn rejects_error_events() {
        let mut actions = AnthropicFinalActions::new(32);
        assert!(actions
            .push(&frame("error", json!({"error":{"type":"api_error"}})))
            .is_err());
    }
}
