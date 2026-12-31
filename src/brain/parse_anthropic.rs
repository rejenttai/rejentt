//! Parsing of Anthropic Messages payloads.

use crate::contracts::goal_turn::{DecisionSelection, WorkspaceAction};
use serde_json::Value;

use super::action::*;
use super::errors::*;
use super::providers::*;
use super::tool_set::AdvertisedToolNames;

#[allow(dead_code)] // action-only compatibility wrapper retained for internal callers
pub(crate) fn parse_anthropic_response(
    response: &[u8],
    advertised_tools: &AdvertisedToolNames,
) -> Result<WorkspaceAction, ModelError> {
    parse_anthropic_response_with_metadata(response, advertised_tools)
        .map(|selection| selection.action)
}

pub(crate) fn parse_anthropic_response_with_metadata(
    response: &[u8],
    advertised_tools: &AdvertisedToolNames,
) -> Result<DecisionSelection, ModelError> {
    parse_anthropic_decision_with_usage(response, advertised_tools).map(|(selection, _)| selection)
}

// Messages API input_tokens excludes cache creation and reads. Never use its
// raw value as exact context occupancy when either component is unknown.
pub(in crate::brain) fn anthropic_input_usage(value: &Value) -> ModelTokenUsage {
    let cached = value.get("cache_read_input_tokens").and_then(Value::as_u64);
    let creation = value
        .get("cache_creation_input_tokens")
        .and_then(Value::as_u64);
    let uncached = value.get("input_tokens").and_then(Value::as_u64);
    let prompt_tokens = uncached
        .zip(cached)
        .zip(creation)
        .and_then(|((a, b), c)| a.checked_add(b)?.checked_add(c));
    ModelTokenUsage {
        prompt_tokens,
        cached_prompt_tokens: cached,
        ..Default::default()
    }
}

pub(in crate::brain) fn parse_anthropic_decision_with_usage(
    response: &[u8],
    advertised_tools: &AdvertisedToolNames,
) -> Result<(DecisionSelection, Option<ModelTokenUsage>), ModelError> {
    let provider = ModelProvider::Anthropic;
    let response: Value =
        serde_json::from_slice(response).map_err(|_| ModelError::ProviderInvalidJson(provider))?;
    if response.get("type").and_then(Value::as_str) == Some("error")
        || response.get("error").is_some_and(|value| !value.is_null())
    {
        return Err(ModelError::ProviderInvalidToolCall(
            provider,
            "provider reported a Messages response error",
        ));
    }
    if response.get("stop_reason").and_then(Value::as_str) != Some("tool_use") {
        return Err(ModelError::ProviderInvalidToolCall(
            provider,
            "response did not request a tool use",
        ));
    }
    let content = response.get("content").and_then(Value::as_array).ok_or(
        ModelError::ProviderInvalidToolCall(provider, "missing response content"),
    )?;
    let calls = content
        .iter()
        .filter(|block| {
            block
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|kind| kind.ends_with("tool_use"))
        })
        .collect::<Vec<_>>();
    if calls.len() != 1 {
        return Err(ModelError::ProviderInvalidToolCall(
            provider,
            "expected exactly one tool use",
        ));
    }
    let call = calls.first().ok_or(ModelError::ProviderInvalidToolCall(
        provider,
        "expected exactly one tool use",
    ))?;
    if call.get("type").and_then(Value::as_str) != Some("tool_use") {
        return Err(ModelError::ProviderInvalidToolCall(
            provider,
            "response used an unsupported tool call type",
        ));
    }
    let name =
        call.get("name")
            .and_then(Value::as_str)
            .ok_or(ModelError::ProviderInvalidToolCall(
                provider,
                "tool use has no function name",
            ))?;
    let arguments = call
        .get("input")
        .ok_or(ModelError::ProviderInvalidToolCall(
            provider,
            "tool use has no input",
        ))?;
    let tool_call_id = parse_tool_call_id(call.get("id"), Some(provider))?;
    let action = action_from_provider_call(provider, name, arguments, advertised_tools)?;
    let mut usage = anthropic_input_usage(&response["usage"]);
    usage.completion_tokens = response["usage"]["output_tokens"].as_u64();
    Ok((
        DecisionSelection {
            action,
            tool_call_id,
        },
        (usage != ModelTokenUsage::default()).then_some(usage),
    ))
}
