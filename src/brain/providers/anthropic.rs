use super::*;

/// Identifier sent in the `anthropic-workspace-id` request header.
///
/// The value is restricted to a conservative ASCII set so it can never
/// contain whitespace, control characters or header-injection sequences.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AnthropicWorkspaceId(String);

impl AnthropicWorkspaceId {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for AnthropicWorkspaceId {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_from(value)
    }
}

impl TryFrom<&str> for AnthropicWorkspaceId {
    type Error = &'static str;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(
                "ANTHROPIC_WORKSPACE_ID must be 1-128 ASCII letters, digits, '-', '_' or '.'",
            );
        }
        Ok(Self(value.to_owned()))
    }
}

/// Bounded Anthropic decision source with optional extension declarations.
pub struct AnthropicDecisionSource {
    pub(super) core: HostedSourceCore,
    workspace_id: Option<AnthropicWorkspaceId>,
    text_deltas_supported: bool,
    pub(super) last_usage: Option<ModelTokenUsage>,
}

fn map_anthropic_assembly_error(error: super::streaming::AnthropicAssemblyError) -> ModelError {
    match error {
        super::streaming::AnthropicAssemblyError::InvalidJson => {
            ModelError::ProviderInvalidJson(ModelProvider::Anthropic)
        }
        super::streaming::AnthropicAssemblyError::InvalidToolCall(message) => {
            ModelError::ProviderInvalidToolCall(ModelProvider::Anthropic, message)
        }
    }
}

impl AnthropicDecisionSource {
    pub(super) fn chat_workspace_selector(&self) -> &str {
        self.workspace_id
            .as_ref()
            .map_or("", |workspace| workspace.0.as_str())
    }

    pub(super) fn prepare_metadata_request(
        &self,
        prompt: &str,
        kind: crate::brain::thread_title::MetadataKind,
    ) -> Result<crate::brain::PreparedTitleRequest, ModelError> {
        use crate::brain::thread_title::{parse, request, Protocol};

        let body = request(Protocol::Anthropic, &self.core.model, prompt, kind)?;
        let agent = self.core.agent.clone();
        let endpoint = self.core.endpoint.clone();
        let api_key = self.core.api_key.clone();
        let headers = self
            .workspace_headers()
            .into_iter()
            .map(|(name, value)| (name, value.to_owned()))
            .collect::<Vec<_>>();
        Ok(Box::new(move || {
            let headers = headers
                .iter()
                .map(|(name, value)| (*name, value.as_str()))
                .collect::<Vec<_>>();
            let response = post_hosted_with_headers(
                &agent,
                ModelProvider::Anthropic,
                &endpoint,
                &api_key,
                Some(ANTHROPIC_API_VERSION),
                &headers,
                &body,
            )?;
            parse(Protocol::Anthropic, &response, kind)
        }))
    }

    pub(crate) fn new(model: impl Into<String>, api_key: String, action_budget: usize) -> Self {
        let endpoint = match provider_descriptor(ModelProvider::Anthropic).endpoint {
            ProviderEndpoint::Fixed(url) => url,
            _ => unreachable!("Anthropic provider descriptor uses a fixed endpoint"),
        };
        Self::with_url(
            model,
            api_key,
            action_budget,
            endpoint.to_owned(),
            &[],
            true,
        )
    }

    pub(crate) fn with_profile_endpoint(
        model: impl Into<String>,
        api_key: String,
        action_budget: usize,
        endpoint: String,
    ) -> Self {
        Self::with_url(model, api_key, action_budget, endpoint, &[], false)
    }

    #[cfg(test)]
    pub(crate) fn with_endpoint(
        model: impl Into<String>,
        api_key: impl Into<String>,
        action_budget: usize,
        endpoint: String,
    ) -> Self {
        Self::with_url(model, api_key, action_budget, endpoint, &[], true)
    }

    /// Create a source that advertises host-authorized extension declarations.
    pub fn with_endpoint_and_extensions(
        model: impl Into<String>,
        api_key: impl Into<String>,
        action_budget: usize,
        endpoint: String,
        extension_declarations: &[Value],
    ) -> Self {
        Self::with_url(
            model,
            api_key,
            action_budget,
            endpoint,
            extension_declarations,
            true,
        )
    }

    fn with_url(
        model: impl Into<String>,
        api_key: impl Into<String>,
        action_budget: usize,
        endpoint: String,
        extension_declarations: &[Value],
        text_deltas_supported: bool,
    ) -> Self {
        Self {
            core: HostedSourceCore::new(
                model,
                api_key,
                action_budget,
                endpoint,
                extension_declarations,
            ),
            workspace_id: None,
            last_usage: None,
            text_deltas_supported,
        }
    }

    pub(super) fn supports_cli_text_deltas(&self) -> bool {
        self.text_deltas_supported
    }

    /// Send the `anthropic-workspace-id` header with every request.
    ///
    /// Anthropic requires this header for API keys that are not scoped to a
    /// workspace; it is optional for workspace-scoped keys. Without this call
    /// no such header is sent. Returns an error for an empty, over-long or
    /// non-identifier value.
    pub fn with_workspace_id(mut self, workspace_id: &str) -> Result<Self, &'static str> {
        self.workspace_id = Some(AnthropicWorkspaceId::try_from(workspace_id)?);
        Ok(self)
    }

    pub(crate) fn set_workspace_id(&mut self, workspace_id: &str) -> Result<(), &'static str> {
        self.workspace_id = Some(AnthropicWorkspaceId::try_from(workspace_id)?);
        Ok(())
    }

    fn workspace_headers(&self) -> Vec<(&'static str, &str)> {
        let header = AuthFieldRole::AnthropicWorkspaceId
            .request_header()
            .expect("Anthropic workspace ID has a request header");
        self.workspace_id
            .iter()
            .map(|id| (header, id.as_str()))
            .collect()
    }

    fn choose_with_streaming(
        &mut self,
        goal: &str,
        observations: &[WorkspaceObservation],
        project_guidance: Option<&str>,
        streaming: bool,
    ) -> Result<DecisionSelection, ModelError> {
        if streaming {
            return self.stream_validated_action(goal, observations, project_guidance, None);
        }
        self.choose_nonstreaming(goal, observations, project_guidance)
    }

    #[cfg(test)]
    pub(crate) fn choose_with_streaming_for_test(
        &mut self,
        goal: &str,
        observations: &[WorkspaceObservation],
        project_guidance: Option<&str>,
        streaming: bool,
    ) -> Result<WorkspaceAction, ModelError> {
        self.choose_with_streaming(goal, observations, project_guidance, streaming)
            .map(|selection| selection.action)
    }

    pub(crate) fn stream_validated_action(
        &mut self,
        goal: &str,
        observations: &[WorkspaceObservation],
        project_guidance: Option<&str>,
        cancellation: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<DecisionSelection, ModelError> {
        self.stream_validated_action_with_text(
            goal,
            observations,
            project_guidance,
            cancellation,
            |_| Ok(()),
        )
    }

    /// Deliver only provider text deltas. Tool arguments stay inside the
    /// bounded action assembler and are never forwarded as display text.
    pub(crate) fn stream_validated_action_with_text<F>(
        &mut self,
        goal: &str,
        observations: &[WorkspaceObservation],
        project_guidance: Option<&str>,
        cancellation: Option<&std::sync::atomic::AtomicBool>,
        on_text: F,
    ) -> Result<DecisionSelection, ModelError>
    where
        F: FnMut(String) -> Result<(), ModelError>,
    {
        self.stream_observed(
            goal,
            observations,
            project_guidance,
            cancellation,
            on_text,
            None,
        )
    }

    pub(super) fn stream_observed<F>(
        &mut self,
        goal: &str,
        observations: &[WorkspaceObservation],
        project_guidance: Option<&str>,
        cancellation: Option<&std::sync::atomic::AtomicBool>,
        mut on_text: F,
        mut on_result: Option<&mut dyn FnMut(FrontendDelta)>,
    ) -> Result<DecisionSelection, ModelError>
    where
        F: FnMut(String) -> Result<(), ModelError>,
    {
        self.last_usage = None;
        if task_cancellation_requested(cancellation) {
            return Ok(DecisionSelection {
                action: WorkspaceAction::Cancel,
                tool_call_id: None,
            });
        }
        let remaining = self.core.consume_decision_budget()?;
        let request = build_anthropic_request_with_extensions(
            &self.core.model,
            goal,
            observations,
            remaining,
            project_guidance,
            &self.core.extension_declarations,
        )?;
        let mut body: Value =
            serde_json::from_slice(&request).map_err(|_| ModelError::RequestEncoding)?;
        body["stream"] = Value::Bool(true);
        let request = encode_model_request(&body)?;
        let advertised_tools = AdvertisedToolNames::from_request(&request)?;
        if task_cancellation_requested(cancellation) {
            return Ok(DecisionSelection {
                action: WorkspaceAction::Cancel,
                tool_call_id: None,
            });
        }
        let mut assembly =
            super::streaming::AnthropicFinalActions::new(MAX_STREAMED_TOOL_ARGUMENT_BYTES);
        let workspace_headers = self.workspace_headers();
        super::post_hosted_sse_with_headers_cancellation(
            &self.core.agent,
            ModelProvider::Anthropic,
            &self.core.endpoint,
            &self.core.api_key,
            &workspace_headers,
            &request,
            cancellation,
            |frame| {
                let text = match on_result.as_mut() {
                    Some(deliver) if advertised_tools.contains("complete_task") => assembly
                        .push_observed(
                            &frame,
                            Some(&mut |text| deliver(FrontendDelta::Answer(text))),
                        ),
                    _ => assembly.push(&frame),
                }
                .map_err(map_anthropic_assembly_error)?;
                if matches!(
                    frame.event.as_deref(),
                    Some("message_start" | "message_delta")
                ) && assembly.usage != ModelTokenUsage::default()
                {
                    if let Some(deliver) = on_result.as_mut() {
                        deliver(FrontendDelta::Usage(assembly.usage));
                    }
                }
                if let Some(text) = text {
                    on_text(text)?;
                }
                Ok(())
            },
        )?;
        if task_cancellation_requested(cancellation) {
            return Ok(DecisionSelection {
                action: WorkspaceAction::Cancel,
                tool_call_id: None,
            });
        }
        let usage = assembly.usage;
        let (tool_call_id, name, arguments) = assembly
            .finish_with_metadata()
            .map_err(map_anthropic_assembly_error)?;
        let selection = DecisionSelection {
            action: action_from_provider_call(
                ModelProvider::Anthropic,
                &name,
                &arguments,
                &advertised_tools,
            )?,
            tool_call_id,
        };
        self.last_usage = (usage != ModelTokenUsage::default()).then_some(usage);
        Ok(selection)
    }

    pub(super) fn native_stream_enabled(&self) -> bool {
        ModelProvider::Anthropic
            .capabilities()
            .native_decision_streaming
            && stream_flag_enabled(std::env::var_os("REJENTT_ANTHROPIC_STREAM").as_deref())
    }

    fn choose(
        &mut self,
        goal: &str,
        observations: &[WorkspaceObservation],
        project_guidance: Option<&str>,
    ) -> Result<DecisionSelection, ModelError> {
        self.choose_with_streaming(
            goal,
            observations,
            project_guidance,
            self.native_stream_enabled(),
        )
    }

    fn choose_with_cancellation(
        &mut self,
        goal: &str,
        observations: &[WorkspaceObservation],
        project_guidance: Option<&str>,
        cancellation: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<DecisionSelection, ModelError> {
        self.last_usage = None;
        if task_cancellation_requested(cancellation) {
            return Ok(DecisionSelection {
                action: WorkspaceAction::Cancel,
                tool_call_id: None,
            });
        }
        if cancellation.is_none() {
            return self.choose(goal, observations, project_guidance);
        }
        let streaming = self.native_stream_enabled();
        if streaming {
            self.stream_validated_action(goal, observations, project_guidance, cancellation)
        } else {
            self.choose_with_streaming(goal, observations, project_guidance, false)
        }
    }

    fn choose_nonstreaming(
        &mut self,
        goal: &str,
        observations: &[WorkspaceObservation],
        project_guidance: Option<&str>,
    ) -> Result<DecisionSelection, ModelError> {
        self.last_usage = None;
        let remaining = self.core.consume_decision_budget()?;
        let request = build_anthropic_request_with_extensions(
            &self.core.model,
            goal,
            observations,
            remaining,
            project_guidance,
            &self.core.extension_declarations,
        )?;
        let advertised_tools = AdvertisedToolNames::from_request(&request)?;
        let workspace_headers = self.workspace_headers();
        let response = post_hosted_with_headers(
            &self.core.agent,
            ModelProvider::Anthropic,
            &self.core.endpoint,
            &self.core.api_key,
            Some(ANTHROPIC_API_VERSION),
            &workspace_headers,
            &request,
        )?;
        let (selection, usage) =
            crate::brain::parse_anthropic::parse_anthropic_decision_with_usage(
                &response,
                &advertised_tools,
            )?;
        self.last_usage = usage;
        Ok(selection)
    }
}

super::impl_hosted_bounded_decision_source!(AnthropicDecisionSource);
