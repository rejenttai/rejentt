mod anthropic;
mod compatible;
mod gemini;
mod responses;
mod result;

use crate::contracts::sse::SseFrame;

pub(crate) use anthropic::{AnthropicAssemblyError, AnthropicFinalActions};
pub(super) use compatible::CompatibleStream;
pub(super) use gemini::GeminiStream;
pub use responses::{
    ArgumentsError, ResponsesArguments, ResponsesCallBatch, ResponsesFinalActions,
};

/// Extract text from recognized provider events without exposing tool-call
/// argument fragments. Provider adapters validate those with their own parser.
pub fn provider_text_delta(frame: &SseFrame) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(&frame.data).ok()?;
    match frame.event.as_deref() {
        Some("response.output_text.delta")
            if value.get("type")?.as_str()? == "response.output_text.delta" =>
        {
            value
                .get("delta")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        }
        Some("content_block_delta") if value.get("type")?.as_str()? == "content_block_delta" => {
            let delta = value.get("delta")?;
            if delta.get("type")?.as_str()? != "text_delta" {
                return None;
            }
            delta
                .get("text")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        }
        _ => None,
    }
}

/// This Responses event is specifically intended as a public summary. No
/// other reasoning field, raw content, provider item ID or opaque state is
/// projected. Both the SSE discriminator and payload type must match.
pub(super) fn public_summary_delta(frame: &SseFrame) -> Option<super::FrontendDelta> {
    const EVENT: &str = "response.reasoning_summary_text.delta";
    if frame.event.as_deref() != Some(EVENT) {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(&frame.data).ok()?;
    if value.get("type")?.as_str()? != EVENT {
        return None;
    }
    Some(super::FrontendDelta::PublicSummary {
        item_index: value.get("output_index")?.as_u64()?,
        part_index: value.get("summary_index")?.as_u64()?,
        text: value.get("delta")?.as_str()?.to_owned(),
    })
}

/// Call only after validating the complete bounded Responses decision. Do not
/// walk arbitrary JSON: only explicitly typed summary parts are public.
pub(super) fn visit_completed_public_summaries(
    response: &serde_json::Value,
    deliver: &mut dyn FnMut(super::FrontendDelta),
) {
    let Some(items) = response["output"].as_array() else {
        return;
    };
    for (item_index, item) in items.iter().enumerate() {
        if item["type"] != "reasoning" {
            continue;
        }
        let Some(parts) = item["summary"].as_array() else {
            continue;
        };
        for (part_index, part) in parts.iter().enumerate() {
            if part["type"] == "summary_text" {
                if let Some(text) = part["text"].as_str().filter(|text| !text.is_empty()) {
                    deliver(super::FrontendDelta::PublicSummary {
                        item_index: item_index as u64,
                        part_index: part_index as u64,
                        text: text.to_owned(),
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::provider_text_delta;
    use crate::contracts::sse::SseFrame;

    #[test]
    fn summary_requires_an_explicit_public_discriminator_and_indices() {
        const EVENT: &str = "response.reasoning_summary_text.delta";
        let value = serde_json::json!({"type": EVENT, "output_index": 4, "summary_index": 2,
            "item_id":"opaque-id", "delta":"Public progress", "reasoning_content":"ignored"});
        let frame = |event: &str, value: &serde_json::Value| SseFrame {
            event: Some(event.into()),
            data: value.to_string(),
        };
        assert!(matches!(super::public_summary_delta(&frame(EVENT, &value)),
            Some(super::super::FrontendDelta::PublicSummary { item_index:4, part_index:2, text }) if text == "Public progress"));
        for other in [
            "response.reasoning_text.delta",
            "response.output_text.delta",
            "response.reasoning_summary_text.done",
            "response.reasoning_summary_part.added",
            "response.function_call_arguments.delta",
            "content_block_delta",
        ] {
            assert!(super::public_summary_delta(&frame(other, &value)).is_none());
            let mut mismatched = value.clone();
            mismatched["type"] = other.into();
            assert!(super::public_summary_delta(&frame(EVENT, &mismatched)).is_none());
        }
        for key in ["delta", "summary_index", "output_index"] {
            let mut malformed = value.clone();
            malformed[key] = serde_json::Value::Null;
            assert!(super::public_summary_delta(&frame(EVENT, &malformed)).is_none());
        }
    }

    #[test]
    fn response_text_delta_rejects_a_mismatched_payload_type() {
        let frame = SseFrame {
            event: Some("response.output_text.delta".to_owned()),
            data: serde_json::json!({
                "type": "response.function_call_arguments.delta",
                "delta": r#"{"path":"private-argument"}"#
            })
            .to_string(),
        };

        assert_eq!(provider_text_delta(&frame), None);
    }
}
