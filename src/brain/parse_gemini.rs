//! Parsing of Gemini generateContent payloads.

use crate::contracts::goal_turn::{DecisionSelection, WorkspaceAction};
use serde_json::{Map, Value};

use super::action::*;
use super::errors::*;
use super::providers::*;
use super::tool_set::AdvertisedToolNames;

// A provider-declared failure takes precedence over candidate content in
// both the ordinary response and each streaming frame.
pub(crate) fn gemini_response_object(response: &Value) -> Result<&Map<String, Value>, ModelError> {
    let provider = ModelProvider::Gemini;
    let object = response
        .as_object()
        .ok_or(ModelError::ProviderInvalidToolCall(
            provider,
            "Gemini response is not an object",
        ))?;
    if object.contains_key("error") {
        return Err(ModelError::ProviderInvalidToolCall(
            provider,
            "provider reported a Gemini response error",
        ));
    }
    if response.pointer("/promptFeedback/blockReason").is_some() {
        return Err(ModelError::ProviderInvalidToolCall(
            provider,
            "provider blocked the Gemini prompt",
        ));
    }
    Ok(object)
}

/// Only a public part may contribute to an action, even at final settlement.
/// A thoughtSignature attached to a public function call is opaque metadata;
/// its presence is not a thought flag and its bytes are never presented.
pub(in crate::brain) fn gemini_public_part(part: &Map<String, Value>) -> bool {
    part.get("thought")
        .is_none_or(|marker| marker.as_bool() == Some(false))
}

/// GenerateContent decisions require complete, non-continuing arguments.
pub(crate) fn gemini_has_partial_call_fields(call: &Value) -> bool {
    call.get("partialArgs").is_some() || call.get("willContinue").is_some()
}

#[allow(dead_code)] // action-only compatibility wrapper retained for internal callers
pub(crate) fn parse_gemini_response(
    response: &[u8],
    advertised_tools: &AdvertisedToolNames,
) -> Result<WorkspaceAction, ModelError> {
    parse_gemini_response_with_metadata(response, advertised_tools)
        .map(|selection| selection.action)
}

pub(crate) fn parse_gemini_response_with_metadata(
    response: &[u8],
    advertised_tools: &AdvertisedToolNames,
) -> Result<DecisionSelection, ModelError> {
    parse_gemini_decision_with_usage(response, advertised_tools).map(|(selection, _)| selection)
}

pub(in crate::brain) fn gemini_usage(value: &Value) -> Option<ModelTokenUsage> {
    let object = value.as_object()?;
    let read = |key| object.get(key).and_then(Value::as_u64);
    // Gemini's candidates count excludes separate thoughts/tool-use counts;
    // its reported total is not the sum of the two displayed fields.
    let usage = ModelTokenUsage {
        prompt_tokens: read("promptTokenCount"),
        completion_tokens: read("candidatesTokenCount"),
        total_tokens: read("totalTokenCount"),
        cached_prompt_tokens: read("cachedContentTokenCount"),
        reasoning_completion_tokens: None,
    };
    if usage
        .cached_prompt_tokens
        .zip(usage.prompt_tokens)
        .is_some_and(|(cached, input)| cached > input)
        || usage.total_tokens.is_some_and(|n| {
            [
                usage.prompt_tokens.or(usage.cached_prompt_tokens),
                usage.completion_tokens,
                read("thoughtsTokenCount"),
                read("toolUsePromptTokenCount"),
            ]
            .into_iter()
            .flatten()
            .try_fold(0u64, u64::checked_add)
            .is_none_or(|minimum| minimum > n)
        })
    {
        return None;
    }
    (usage != ModelTokenUsage::default()).then_some(usage)
}

pub(in crate::brain) fn parse_gemini_decision_with_usage(
    response: &[u8],
    advertised_tools: &AdvertisedToolNames,
) -> Result<(DecisionSelection, Option<ModelTokenUsage>), ModelError> {
    let provider = ModelProvider::Gemini;
    let response: Value =
        serde_json::from_slice(response).map_err(|_| ModelError::ProviderInvalidJson(provider))?;
    let candidates = gemini_response_object(&response)?
        .get("candidates")
        .and_then(Value::as_array)
        .ok_or(ModelError::ProviderInvalidToolCall(
            provider,
            "missing response candidates",
        ))?;
    let mut calls = Vec::new();
    for candidate in candidates {
        if let Some(finish_reason) = candidate.get("finishReason") {
            match finish_reason.as_str() {
                Some("STOP") => {}
                Some("MALFORMED_FUNCTION_CALL") => {
                    return Err(ModelError::ProviderInvalidToolCall(
                        provider,
                        "provider reported a malformed function call",
                    ));
                }
                Some(_) => {
                    return Err(ModelError::ProviderInvalidToolCall(
                        provider,
                        "provider did not finish the response candidate normally",
                    ));
                }
                None => {
                    return Err(ModelError::ProviderInvalidToolCall(
                        provider,
                        "response candidate has a malformed finish reason",
                    ));
                }
            }
        }
        let content = candidate.get("content").and_then(Value::as_object).ok_or(
            ModelError::ProviderInvalidToolCall(
                provider,
                "response candidate has malformed content",
            ),
        )?;
        if let Some(role) = content.get("role") {
            if role.as_str() != Some("model") {
                return Err(ModelError::ProviderInvalidToolCall(
                    provider,
                    "response candidate has an unsupported content role",
                ));
            }
        }
        let parts = content.get("parts").and_then(Value::as_array).ok_or(
            ModelError::ProviderInvalidToolCall(
                provider,
                "response candidate has malformed content parts",
            ),
        )?;
        for part in parts {
            let part = part.as_object().ok_or(ModelError::ProviderInvalidToolCall(
                provider,
                "response candidate has a malformed content part",
            ))?;
            if !gemini_public_part(part) {
                continue;
            }
            if let Some(call) = part.get("functionCall") {
                if !call.is_object() {
                    return Err(ModelError::ProviderInvalidToolCall(
                        provider,
                        "function call is malformed",
                    ));
                }
                if gemini_has_partial_call_fields(call) {
                    return Err(ModelError::ProviderInvalidToolCall(
                        provider,
                        "provider returned an unsupported partial function call",
                    ));
                }
                calls.push(call);
            }
        }
    }
    if calls.len() != 1 {
        return Err(ModelError::ProviderInvalidToolCall(
            provider,
            "expected exactly one function call",
        ));
    }
    let call = calls.first().ok_or(ModelError::ProviderInvalidToolCall(
        provider,
        "expected exactly one function call",
    ))?;
    let name =
        call.get("name")
            .and_then(Value::as_str)
            .ok_or(ModelError::ProviderInvalidToolCall(
                provider,
                "function call has no name",
            ))?;
    let arguments = call.get("args").ok_or(ModelError::ProviderInvalidToolCall(
        provider,
        "function call has no arguments",
    ))?;
    let tool_call_id = parse_tool_call_id(call.get("id"), Some(provider))?;
    let action = action_from_provider_call(provider, name, arguments, advertised_tools)?;
    Ok((
        DecisionSelection {
            action,
            tool_call_id,
        },
        response.get("usageMetadata").and_then(gemini_usage),
    ))
}

#[cfg(test)]
mod usage_tests {
    use super::gemini_usage;
    use serde_json::json;

    #[test]
    fn total_must_cover_known_components_without_double_counting_cache() {
        for invalid in [
            json!({"promptTokenCount":8,"candidatesTokenCount":6,"totalTokenCount":10}),
            json!({"cachedContentTokenCount":99,"totalTokenCount":10}),
            json!({"cachedContentTokenCount":5,"promptTokenCount":4}),
            json!({"promptTokenCount":u64::MAX,"candidatesTokenCount":1,"totalTokenCount":u64::MAX}),
            json!({"thoughtsTokenCount":8,"toolUsePromptTokenCount":4,"totalTokenCount":10}),
        ] {
            assert_eq!(gemini_usage(&invalid), None);
        }
        let valid = json!({"promptTokenCount":8,"cachedContentTokenCount":7,"candidatesTokenCount":6,"thoughtsTokenCount":3,"toolUsePromptTokenCount":2,"totalTokenCount":20});
        assert_eq!(gemini_usage(&valid).unwrap().total_tokens, Some(20));
        assert_eq!(
            gemini_usage(&json!({"totalTokenCount":0}))
                .unwrap()
                .total_tokens,
            Some(0)
        );
    }
}
