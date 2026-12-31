//! Bounded assembly of Gemini Developer API GenerateContent SSE candidates.

use crate::brain::limits::MAX_STREAMED_TOOL_ARGUMENT_BYTES;
use crate::brain::parse_gemini::{
    gemini_has_partial_call_fields, gemini_public_part, gemini_response_object,
};
use crate::brain::{ModelError, ModelProvider};
use crate::contracts::sse::SseFrame;
use serde_json::{json, Value};

#[derive(Default)]
pub(in crate::brain::providers) struct GeminiStream {
    function_call: Option<Value>,
    stopped: bool,
    pub(in crate::brain::providers) current_usage: Option<crate::brain::ModelTokenUsage>,
    pub(in crate::brain::providers) usage: Option<crate::brain::ModelTokenUsage>,
}

fn invalid(message: &'static str) -> ModelError {
    ModelError::ProviderInvalidToolCall(ModelProvider::Gemini, message)
}

impl GeminiStream {
    pub(in crate::brain::providers) fn provisional_public_call(&self) -> Option<&Value> {
        if self.stopped {
            return None;
        }
        self.function_call.as_ref()
    }

    pub(in crate::brain::providers) fn push(&mut self, frame: SseFrame) -> Result<(), ModelError> {
        if frame.event.is_some() {
            return Err(invalid("unexpected named Gemini stream event"));
        }
        let response: Value = serde_json::from_str(&frame.data)
            .map_err(|_| ModelError::ProviderInvalidJson(ModelProvider::Gemini))?;
        let object = gemini_response_object(&response)?;
        self.current_usage = object
            .get("usageMetadata")
            .and_then(crate::brain::parse_gemini::gemini_usage);
        // Only terminal or post-terminal usage is a final cumulative report.
        // Earlier snapshots never become a measured final count.
        if self.stopped {
            if let Some(value) = object.get("usageMetadata") {
                self.usage = crate::brain::parse_gemini::gemini_usage(value);
            }
        }
        let candidates = match object.get("candidates") {
            None if object.get("usageMetadata").is_some_and(Value::is_object) => return Ok(()),
            Some(value) => value
                .as_array()
                .ok_or_else(|| invalid("invalid streamed candidates"))?,
            _ => return Err(invalid("missing streamed candidate")),
        };
        if candidates.is_empty() && object.get("usageMetadata").is_some_and(Value::is_object) {
            return Ok(());
        }
        if self.stopped || candidates.len() != 1 {
            return Err(invalid("expected one streamed candidate before completion"));
        }
        let candidate = candidates[0]
            .as_object()
            .ok_or_else(|| invalid("invalid streamed candidate"))?;
        if candidate
            .get("index")
            .is_some_and(|index| index.as_u64() != Some(0))
        {
            return Err(invalid("unexpected streamed candidate index"));
        }
        if let Some(content) = candidate.get("content") {
            let content = content
                .as_object()
                .ok_or_else(|| invalid("invalid streamed candidate content"))?;
            if content
                .get("role")
                .is_some_and(|role| role.as_str() != Some("model"))
            {
                return Err(invalid("unexpected streamed content role"));
            }
            let parts = content
                .get("parts")
                .and_then(Value::as_array)
                .ok_or_else(|| invalid("invalid streamed candidate parts"))?;
            for part in parts {
                let part = part
                    .as_object()
                    .ok_or_else(|| invalid("invalid streamed part"))?;
                if !gemini_public_part(part) {
                    continue;
                }
                if let Some(call) = part.get("functionCall") {
                    if self.function_call.is_some()
                        || !call.get("args").is_some_and(Value::is_object)
                        || gemini_has_partial_call_fields(call)
                    {
                        return Err(invalid("expected one complete streamed function call"));
                    }
                    let size = serde_json::to_vec(&call["args"])
                        .map_err(|_| ModelError::ProviderInvalidJson(ModelProvider::Gemini))?
                        .len();
                    if size
                        > crate::brain::limits::streamed_argument_limit(
                            call.get("name").and_then(Value::as_str).unwrap_or_default(),
                            MAX_STREAMED_TOOL_ARGUMENT_BYTES,
                        )
                    {
                        return Err(ModelError::ProviderResponseTooLarge(ModelProvider::Gemini));
                    }
                    self.function_call = Some(call.clone());
                }
            }
        } else if !candidate.contains_key("finishReason") {
            return Err(invalid("missing streamed content before completion"));
        }
        if let Some(reason) = candidate.get("finishReason") {
            match reason.as_str() {
                Some("") => {}
                Some("STOP") => {
                    self.stopped = true;
                    self.usage = object
                        .get("usageMetadata")
                        .and_then(crate::brain::parse_gemini::gemini_usage);
                }
                Some(_) | None => {
                    return Err(invalid(
                        "provider did not finish the streamed candidate normally",
                    ));
                }
            }
        }
        Ok(())
    }

    pub(in crate::brain::providers) fn finish(self) -> Result<Vec<u8>, ModelError> {
        if !self.stopped {
            return Err(invalid("missing streamed candidate completion"));
        }
        let call = self
            .function_call
            .ok_or_else(|| invalid("missing streamed function call"))?;
        // Feed only the complete call to the existing Gemini action validator.
        serde_json::to_vec(&json!({
            "candidates": [{
                "finishReason": "STOP",
                "content": {"role": "model", "parts": [{"functionCall": call}]}
            }]
        }))
        .map_err(|_| ModelError::ProviderInvalidJson(ModelProvider::Gemini))
    }
}
