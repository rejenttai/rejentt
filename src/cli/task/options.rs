use super::super::model_selection::{parse_provider_selection, ProviderSelection};
use super::verified_task::normalize_verification_path;
use crate::brain::{provider_descriptor, ModelProvider, OpenAiCompatibleProvider};
use crate::harness::context::MAX_OBSERVATION_BYTES;
use crate::harness::verification::MAX_COMPLETION_CHECKS;
use crate::tools::permission_policy::{
    ApprovalPolicy, NetworkPolicy, PermissionMode, ProcessResourceLimits, SandboxMode,
    WindowsSandboxMode,
};
use std::borrow::Cow;
use std::ffi::OsString;
use std::path::PathBuf;

pub(super) struct TaskArguments {
    pub(super) goal: Option<String>,
    pub(super) max_actions: Option<usize>,
    pub(super) model: Option<String>,
    pub(super) provider: Option<ProviderSelection>,
    pub(super) requested_permission_mode: Option<PermissionMode>,
    pub(super) requested_approval_policy: Option<ApprovalPolicy>,
    pub(super) requested_sandbox_mode: Option<SandboxMode>,
    pub(super) requested_windows_sandbox_mode: Option<WindowsSandboxMode>,
    pub(super) requested_windows_mxc_allowed: Option<bool>,
    pub(super) requested_network_policy: Option<NetworkPolicy>,
    pub(super) process_resource_limits: ProcessResourceLimits,
    pub(super) sandbox_profile_offline: bool,
    pub(super) workspace: Option<PathBuf>,
    pub(super) checkpoint_out: Option<PathBuf>,
    pub(super) resume: Option<PathBuf>,
    pub(super) no_config: bool,
    pub(super) activity_jsonl: bool,
    pub(super) stream_events_jsonl: bool,
    pub(super) stream_text_jsonl: bool,
    pub(super) json: bool,
    pub(super) task_start_event: bool,
    pub(super) task_outcome_events: bool,
    pub(super) task_history_events: bool,
    pub(super) task_history_after: Option<String>,
    pub(super) cursor_errors_json: bool,
    pub(super) model_usage_jsonl: bool,
    pub(super) task_model_usage_events: bool,
    pub(super) task_usage_snapshots: bool,
    pub(super) repository_context_json: Option<PathBuf>,
    pub(super) observation_context_budget_bytes: Option<usize>,
    pub(super) verified: bool,
    pub(super) verify_files: Vec<PathBuf>,
}

impl TaskArguments {
    pub(super) fn final_usage_route(&self) -> Option<(&'static str, &str)> {
        if !self.task_model_usage_events {
            return None;
        }
        self.eligible_final_usage_route()
    }

    // Optional frontend reporting must not turn an unsupported route into
    // a task preflight failure. Use the same bounded identity contract.
    pub(super) fn eligible_final_usage_route(&self) -> Option<(&'static str, &str)> {
        let provider = final_usage_provider(self.provider.as_ref())?;
        let model = self.model.as_deref()?;
        if !bounded_usage_model(provider, model) {
            return None;
        }
        Some((provider_descriptor(provider).selector, model))
    }
}

fn bounded_usage_model(provider: ModelProvider, model: &str) -> bool {
    let workers_ai = matches!(
        provider,
        ModelProvider::OpenAiCompatible(
            OpenAiCompatibleProvider::Cloudflare | OpenAiCompatibleProvider::CloudflareAiGateway
        )
    );
    let stem = if workers_ai {
        model.strip_prefix("@cf/").unwrap_or(model)
    } else {
        model
    };
    model.len() <= 256
        && stem
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && model
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._/:@".contains(&byte))
}

fn final_usage_provider(provider: Option<&ProviderSelection>) -> Option<ModelProvider> {
    match provider {
        // The selected adapter, not this parser, verifies reporting support.
        Some(ProviderSelection::BuiltIn(provider)) => Some(*provider),
        _ => None,
    }
}

pub(super) fn parse_task_arguments(
    arguments: &[OsString],
) -> Result<TaskArguments, Cow<'static, str>> {
    let mut goal = None;
    let mut max_actions = None;
    let mut model = None;
    let mut provider = None::<ProviderSelection>;
    let mut requested_permission_mode = None;
    let mut requested_approval_policy = None;
    let mut requested_sandbox_mode = None;
    let mut requested_windows_sandbox_mode = None;
    let mut requested_windows_mxc_allowed = None;
    let mut requested_network_policy = None;
    let mut process_resource_limits = ProcessResourceLimits::default();
    let mut sandbox_profile_offline = false;
    let mut workspace = None;
    let mut checkpoint_out = None;
    let mut resume = None;
    let mut no_config = false;
    let mut activity_jsonl = false;
    let mut stream_events_jsonl = false;
    let mut stream_text_jsonl = false;
    let mut json = false;
    let mut task_start_event = false;
    let mut task_outcome_events = false;
    let mut task_history_events = false;
    let mut task_history_after = None;
    let mut cursor_errors_json = false;
    let mut model_usage_jsonl = false;
    let mut task_model_usage_events = false;
    let mut task_usage_snapshots = false;
    let mut repository_context_json = None;
    let mut observation_context_budget_bytes = None;
    let mut verified = false;
    let mut verify_files = Vec::new();
    let mut position = 0;
    while let Some(argument) = arguments.get(position) {
        let Some(option) = argument.to_str() else {
            return Err(Cow::Borrowed("arguments must be valid UTF-8"));
        };
        position += 1;
        match option {
            "--permission-mode" => {
                if requested_permission_mode.is_some() {
                    return Err(Cow::Borrowed("--permission-mode may be provided only once"));
                }
                let Some(value) = arguments.get(position).and_then(|value| value.to_str()) else {
                    return Err(Cow::Borrowed("--permission-mode needs ask or risk-based"));
                };
                requested_permission_mode = match PermissionMode::parse(value) {
                    Ok(mode) => Some(mode),
                    Err(message) => return Err(Cow::Borrowed(message)),
                };
                position += 1;
            }
            "--approval-policy" => {
                if requested_approval_policy.is_some() {
                    return Err(Cow::Borrowed("--approval-policy may be provided only once"));
                }
                let Some(value) = arguments.get(position).and_then(|value| value.to_str()) else {
                    return Err(Cow::Borrowed(
                        "--approval-policy needs untrusted, on-request, granular[:CATEGORIES], or never",
                    ));
                };
                requested_approval_policy =
                    Some(ApprovalPolicy::parse(value).map_err(Cow::Borrowed)?);
                position += 1;
            }
            "--sandbox-mode" => {
                if requested_sandbox_mode.is_some() {
                    return Err(Cow::Borrowed("--sandbox-mode may be provided only once"));
                }
                let Some(value) = arguments.get(position).and_then(|value| value.to_str()) else {
                    return Err(Cow::Borrowed(
                        "--sandbox-mode needs read-only, workspace-write, external-sandbox, or danger-full-access",
                    ));
                };
                requested_sandbox_mode = Some(SandboxMode::parse(value).map_err(Cow::Borrowed)?);
                position += 1;
            }
            "--process-limit" => {
                let value = arguments
                    .get(position)
                    .and_then(|value| value.to_str())
                    .ok_or(Cow::Borrowed("--process-limit needs AXIS=VALUE"))?;
                let (axis, value) = value
                    .split_once('=')
                    .ok_or(Cow::Borrowed("--process-limit needs AXIS=VALUE"))?;
                let value = value
                    .parse::<u64>()
                    .ok()
                    .filter(|value| *value > 0)
                    .ok_or(Cow::Borrowed("--process-limit needs a positive integer"))?;
                let already_set = match axis {
                    "timeout-ms" => process_resource_limits.timeout_ms.replace(value).is_some(),
                    "output-bytes" => process_resource_limits.output_bytes.replace(
                        usize::try_from(value).map_err(|_| Cow::Borrowed("--process-limit output-bytes exceeds platform range"))?
                    ).is_some(),
                    "cpu-ms" => process_resource_limits.cpu_ms.replace(value).is_some(),
                    "memory-bytes" => process_resource_limits.memory_bytes.replace(value).is_some(),
                    "process-count" => process_resource_limits.process_count.replace(value).is_some(),
                    _ => return Err(Cow::Borrowed("--process-limit axis must be timeout-ms, output-bytes, cpu-ms, memory-bytes, or process-count")),
                };
                if already_set {
                    return Err(Cow::Borrowed(
                        "--process-limit may select each axis only once",
                    ));
                }
                position += 1;
            }
            "--network-policy" => {
                if requested_network_policy.is_some() {
                    return Err(Cow::Borrowed("--network-policy may be provided only once"));
                }
                let Some(value) = arguments.get(position).and_then(|value| value.to_str()) else {
                    return Err(Cow::Borrowed(
                        "--network-policy needs restricted, enabled, isolated-loopback, or scoped:RULES",
                    ));
                };
                requested_network_policy =
                    Some(NetworkPolicy::parse(value).map_err(Cow::Borrowed)?);
                position += 1;
            }
            "--windows-sandbox-mode" => {
                if requested_windows_sandbox_mode.is_some() {
                    return Err(Cow::Borrowed(
                        "--windows-sandbox-mode may be provided only once",
                    ));
                }
                let Some(value) = arguments.get(position).and_then(|value| value.to_str()) else {
                    return Err(Cow::Borrowed(
                        "--windows-sandbox-mode needs auto, mxc, elevated, or unelevated",
                    ));
                };
                requested_windows_sandbox_mode =
                    Some(WindowsSandboxMode::parse(value).map_err(Cow::Borrowed)?);
                position += 1;
            }
            "--windows-allow-mxc" => {
                if requested_windows_mxc_allowed.is_some() {
                    return Err(Cow::Borrowed(
                        "--windows-allow-mxc may be provided only once",
                    ));
                }
                let Some(value) = arguments.get(position).and_then(|value| value.to_str()) else {
                    return Err(Cow::Borrowed("--windows-allow-mxc needs true or false"));
                };
                requested_windows_mxc_allowed = match value {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => return Err(Cow::Borrowed("--windows-allow-mxc needs true or false")),
                };
                position += 1;
            }
            "--sandbox-profile" => {
                if sandbox_profile_offline {
                    return Err(Cow::Borrowed("--sandbox-profile may be provided only once"));
                }
                let Some(value) = arguments.get(position).and_then(|value| value.to_str()) else {
                    return Err(Cow::Borrowed("--sandbox-profile needs offline"));
                };
                if value != "offline" {
                    return Err(Cow::Borrowed(
                        "the only supported sandbox profile is offline",
                    ));
                }
                sandbox_profile_offline = true;
                position += 1;
            }
            "--goal" => {
                if goal.is_some() {
                    return Err(Cow::Borrowed("--goal may be provided only once"));
                }
                let Some(value) = arguments.get(position) else {
                    return Err(Cow::Borrowed("the following argument is required: --goal"));
                };
                let Some(value) = value.to_str() else {
                    return Err(Cow::Borrowed("goal must be valid UTF-8"));
                };
                goal = Some(value.to_owned());
                position += 1;
            }
            "--max-actions" => {
                if max_actions.is_some() {
                    return Err(Cow::Borrowed("--max-actions may be provided only once"));
                }
                let Some(value) = arguments.get(position) else {
                    return Err(Cow::Borrowed(
                        "the following argument is required: --max-actions",
                    ));
                };
                let limit = value
                    .to_str()
                    .and_then(|value| value.parse::<usize>().ok())
                    .filter(|limit| *limit > 0);
                let Some(limit) = limit else {
                    return Err(Cow::Borrowed("action limit must be a positive integer"));
                };
                max_actions = Some(limit);
                position += 1;
            }
            "--model" => {
                if model.is_some() {
                    return Err(Cow::Borrowed("--model may be provided only once"));
                }
                let Some(value) = arguments.get(position) else {
                    return Err(Cow::Borrowed("the following argument is required: --model"));
                };
                let Some(value) = value.to_str() else {
                    return Err(Cow::Borrowed("model name must be valid UTF-8"));
                };
                model = Some(value.to_owned());
                position += 1;
            }
            "--provider" => {
                if provider.is_some() {
                    return Err(Cow::Borrowed("--provider may be provided only once"));
                }
                let Some(value) = arguments.get(position) else {
                    return Err(Cow::Borrowed(
                        "the following argument is required: --provider",
                    ));
                };
                let Some(value) = value.to_str() else {
                    return Err(Cow::Borrowed("provider name must be valid UTF-8"));
                };
                let Some(selected_provider) = parse_provider_selection(value) else {
                    return Err(Cow::Owned(format!(
                        "unsupported provider or invalid profile ID '{value}'"
                    )));
                };
                provider = Some(selected_provider);
                position += 1;
            }
            "--workspace" => {
                if workspace.is_some() {
                    return Err(Cow::Borrowed("--workspace may be provided only once"));
                }
                let Some(value) = arguments.get(position) else {
                    return Err(Cow::Borrowed(
                        "the following argument is required: --workspace",
                    ));
                };
                workspace = Some(PathBuf::from(value.as_os_str()));
                position += 1;
            }
            "--checkpoint-out" => {
                if checkpoint_out.is_some() {
                    return Err(Cow::Borrowed("--checkpoint-out may be provided only once"));
                }
                let Some(value) = arguments.get(position) else {
                    return Err(Cow::Borrowed(
                        "the following argument is required: --checkpoint-out",
                    ));
                };
                checkpoint_out = Some(PathBuf::from(value.as_os_str()));
                position += 1;
            }
            "--resume" => {
                if resume.is_some() {
                    return Err(Cow::Borrowed("--resume may be provided only once"));
                }
                let Some(value) = arguments.get(position) else {
                    return Err(Cow::Borrowed(
                        "the following argument is required: --resume",
                    ));
                };
                resume = Some(PathBuf::from(value.as_os_str()));
                position += 1;
            }
            "--stream-events-jsonl" => {
                if stream_events_jsonl {
                    return Err(Cow::Borrowed(
                        "--stream-events-jsonl may be provided only once",
                    ));
                }
                stream_events_jsonl = true;
            }
            "--stream-text-jsonl" => {
                if stream_text_jsonl {
                    return Err(Cow::Borrowed(
                        "--stream-text-jsonl may be provided only once",
                    ));
                }
                stream_text_jsonl = true;
            }
            "--json" => {
                if json {
                    return Err(Cow::Borrowed("--json may be provided only once"));
                }
                json = true;
            }
            "--task-start-event" => {
                if task_start_event {
                    return Err(Cow::Borrowed(
                        "--task-start-event may be provided only once",
                    ));
                }
                task_start_event = true;
            }
            "--task-outcome-events" => {
                if task_outcome_events {
                    return Err(Cow::Borrowed(
                        "--task-outcome-events may be provided only once",
                    ));
                }
                task_outcome_events = true;
            }
            "--task-history-events" => {
                if task_history_events {
                    return Err(Cow::Borrowed(
                        "--task-history-events may be provided only once",
                    ));
                }
                task_history_events = true;
            }
            "--cursor-errors" => {
                if cursor_errors_json {
                    return Err(Cow::Borrowed("--cursor-errors may be provided only once"));
                }
                if arguments.get(position).and_then(|arg| arg.to_str()) != Some("json") {
                    return Err(Cow::Borrowed("--cursor-errors requires json"));
                }
                position += 1;
                cursor_errors_json = true;
            }
            "--task-history-after" => {
                if task_history_after.is_some() {
                    return Err(Cow::Borrowed(
                        "--task-history-after may be provided only once",
                    ));
                }
                let Some(value) = arguments.get(position).and_then(|arg| arg.to_str()) else {
                    return Err(Cow::Borrowed("--task-history-after requires a cursor"));
                };
                task_history_after = Some(value.to_owned());
                position += 1;
            }
            "--activity-jsonl" => {
                if activity_jsonl {
                    return Err(Cow::Borrowed("--activity-jsonl may be provided only once"));
                }
                activity_jsonl = true;
            }
            "--task-usage-snapshots" => {
                if task_usage_snapshots {
                    return Err(Cow::Borrowed(
                        "--task-usage-snapshots may be provided only once",
                    ));
                }
                task_usage_snapshots = true;
            }
            "--task-model-usage-events" => {
                if task_model_usage_events {
                    return Err(Cow::Borrowed(
                        "--task-model-usage-events may be provided only once",
                    ));
                }
                task_model_usage_events = true;
            }
            "--model-usage-jsonl" => {
                if model_usage_jsonl {
                    return Err(Cow::Borrowed(
                        "--model-usage-jsonl may be provided only once",
                    ));
                }
                model_usage_jsonl = true;
            }
            "--repository-context-json" => {
                if repository_context_json.is_some() {
                    return Err(Cow::Borrowed(
                        "--repository-context-json may be provided only once",
                    ));
                }
                let Some(value) = arguments.get(position) else {
                    return Err(Cow::Borrowed(
                        "the following argument is required: --repository-context-json",
                    ));
                };
                let Some(value) = value.to_str() else {
                    return Err(Cow::Borrowed("repository context path must be valid UTF-8"));
                };
                repository_context_json = Some(PathBuf::from(value));
                position += 1;
            }
            "--observation-context-budget-bytes" => {
                if observation_context_budget_bytes.is_some() {
                    return Err(Cow::Borrowed(
                        "--observation-context-budget-bytes may be provided only once",
                    ));
                }
                let Some(value) = arguments.get(position) else {
                    return Err(Cow::Borrowed(
                        "the following argument is required: --observation-context-budget-bytes",
                    ));
                };
                let budget = value
                    .to_str()
                    .and_then(|value| value.parse::<usize>().ok())
                    .filter(|budget| (1..=MAX_OBSERVATION_BYTES).contains(budget));
                let Some(budget) = budget else {
                    return Err(Cow::Borrowed("observation context budget must be an integer from 1 through 2097152 bytes"));
                };
                observation_context_budget_bytes = Some(budget);
                position += 1;
            }
            "--verified" => {
                if verified {
                    return Err(Cow::Borrowed("--verified may be provided only once"));
                }
                verified = true;
            }
            "--verify-file" => {
                let Some(value) = arguments.get(position) else {
                    return Err(Cow::Borrowed(
                        "the following argument is required: --verify-file",
                    ));
                };
                let Some(value) = value.to_str() else {
                    return Err(Cow::Borrowed("verification file paths must be valid UTF-8"));
                };
                let path = match normalize_verification_path(value) {
                    Ok(path) => path,
                    Err(message) => return Err(Cow::Borrowed(message)),
                };
                if verify_files.iter().any(|existing| existing == &path) {
                    return Err(Cow::Borrowed(
                        "each --verify-file path may be provided only once",
                    ));
                }
                if verify_files.len() == MAX_COMPLETION_CHECKS {
                    return Err(Cow::Borrowed(
                        "at most 32 --verify-file paths may be provided",
                    ));
                }
                verify_files.push(path);
                position += 1;
            }
            "--no-config" => {
                if no_config {
                    return Err(Cow::Borrowed("--no-config may be provided only once"));
                }
                no_config = true;
            }
            _ => {
                return Err(Cow::Owned(format!("unrecognized arguments: {option}")));
            }
        }
    }
    if json && stream_events_jsonl {
        return Err(Cow::Borrowed(
            "--json cannot be combined with --stream-events-jsonl",
        ));
    }
    if task_start_event && !json {
        return Err(Cow::Borrowed("--task-start-event requires --json"));
    }
    if task_usage_snapshots && (!json || verified) {
        return Err(Cow::Borrowed(
            "--task-usage-snapshots needs --json and a non-verified decision route",
        ));
    }
    if task_model_usage_events {
        if verified {
            return Err(Cow::Borrowed(
                "--task-model-usage-events is not supported with --verified",
            ));
        }
        if !json {
            return Err(Cow::Borrowed("--task-model-usage-events requires --json"));
        }
        let eligible = final_usage_provider(provider.as_ref())
            .zip(model.as_deref())
            .is_some_and(|(provider, model)| bounded_usage_model(provider, model));
        if !eligible {
            return Err(Cow::Borrowed(
                "--task-model-usage-events requires an explicit built-in --provider and bounded model ID",
            ));
        }
    }
    if task_outcome_events && !json {
        return Err(Cow::Borrowed("--task-outcome-events requires --json"));
    }
    if task_history_events && !json {
        return Err(Cow::Borrowed("--task-history-events requires --json"));
    }
    if task_history_after.is_some() && (!task_history_events || resume.is_none()) {
        return Err(Cow::Borrowed(
            "--task-history-after requires --task-history-events and --resume",
        ));
    }
    if cursor_errors_json && task_history_after.is_none() {
        return Err(Cow::Borrowed(
            "--cursor-errors requires --task-history-after",
        ));
    }
    if stream_text_jsonl && !json {
        return Err(Cow::Borrowed("--stream-text-jsonl requires --json"));
    }
    Ok(TaskArguments {
        goal,
        max_actions,
        model,
        provider,
        requested_permission_mode,
        requested_approval_policy,
        requested_sandbox_mode,
        requested_windows_sandbox_mode,
        requested_windows_mxc_allowed,
        requested_network_policy,
        process_resource_limits,
        sandbox_profile_offline,
        workspace,
        checkpoint_out,
        resume,
        no_config,
        activity_jsonl,
        stream_events_jsonl,
        stream_text_jsonl,
        json,
        task_start_event,
        task_outcome_events,
        task_history_events,
        task_history_after,
        cursor_errors_json,
        model_usage_jsonl,
        task_model_usage_events,
        task_usage_snapshots,
        repository_context_json,
        observation_context_budget_bytes,
        verified,
        verify_files,
    })
}

#[cfg(test)]
mod usage_tests {
    use super::*;

    #[test]
    fn task_parser_keeps_approval_sandbox_and_network_choices_independent() {
        let args = [
            "--approval-policy",
            "never",
            "--sandbox-mode",
            "danger-full-access",
            "--windows-sandbox-mode",
            "mxc",
            "--windows-allow-mxc",
            "false",
            "--network-policy",
            "enabled",
        ]
        .map(OsString::from);

        let parsed = parse_task_arguments(&args).expect("valid independent policy axes");

        assert_eq!(
            parsed.requested_approval_policy,
            Some(ApprovalPolicy::Never)
        );
        assert_eq!(
            parsed.requested_sandbox_mode,
            Some(SandboxMode::DangerFullAccess)
        );
        assert_eq!(
            parsed.requested_windows_sandbox_mode,
            Some(WindowsSandboxMode::Mxc)
        );
        assert_eq!(parsed.requested_windows_mxc_allowed, Some(false));
        assert_eq!(
            parsed.requested_network_policy,
            Some(NetworkPolicy::Enabled)
        );
    }

    #[test]
    fn task_parser_accepts_external_sandbox_as_a_distinct_selection() {
        let args = ["--sandbox-mode", "external-sandbox"].map(OsString::from);
        let parsed = parse_task_arguments(&args).expect("external sandbox mode is valid");
        assert_eq!(
            parsed.requested_sandbox_mode,
            Some(SandboxMode::ExternalSandbox)
        );
    }

    #[test]
    fn task_parser_rejects_duplicate_policy_axes_and_invalid_modes() {
        for args in [
            vec![
                "--approval-policy",
                "on-request",
                "--approval-policy",
                "never",
            ],
            vec![
                "--sandbox-mode",
                "read-only",
                "--sandbox-mode",
                "workspace-write",
            ],
            vec![
                "--network-policy",
                "enabled",
                "--network-policy",
                "restricted",
            ],
            vec![
                "--windows-sandbox-mode",
                "mxc",
                "--windows-sandbox-mode",
                "elevated",
            ],
            vec![
                "--windows-allow-mxc",
                "true",
                "--windows-allow-mxc",
                "false",
            ],
            vec!["--windows-allow-mxc", "sometimes"],
            vec!["--sandbox-mode", "full-access"],
            vec!["--windows-sandbox-mode", "unsupported"],
        ] {
            assert!(
                parse_task_arguments(&args.iter().map(OsString::from).collect::<Vec<_>>()).is_err(),
                "{args:?}"
            );
        }
    }

    #[test]
    fn task_parser_preserves_the_existing_full_access_permission_mode() {
        let args = [
            "--goal",
            "review",
            "--max-actions",
            "1",
            "--permission-mode",
            "full-access",
        ]
        .map(OsString::from);
        let parsed = parse_task_arguments(&args).expect("Full Access remains a Rejentt mode");
        assert_eq!(
            parsed.requested_permission_mode,
            Some(PermissionMode::FullAccess)
        );
    }

    #[test]
    fn advisory_usage_route_does_not_require_the_cli_opt_in() {
        for (provider, model, eligible) in [
            ("ollama", "qwen3:8b", true),
            ("groq", "model", true),
            ("anthropic", "model", true),
            ("gemini", "model", true),
            ("xai", "model", true),
            ("cloudflare", "@cf/meta/model", true),
            ("groq", "/tmp/fixture", false),
        ] {
            let args = ["--json", "--provider", provider, "--model", model].map(OsString::from);
            let parsed = parse_task_arguments(&args).unwrap();
            assert_eq!(parsed.final_usage_route(), None);
            assert_eq!(parsed.eligible_final_usage_route().is_some(), eligible);
        }
    }

    #[test]
    fn typed_usage_requires_json_and_an_explicit_bounded_supported_route() {
        let parse = |args: &[&str]| {
            parse_task_arguments(&args.iter().map(OsString::from).collect::<Vec<_>>())
        };
        let arguments = parse(&[
            "--json",
            "--task-model-usage-events",
            "--provider",
            "groq",
            "--model",
            "openai/gpt-oss-120b",
        ])
        .unwrap();
        assert_eq!(
            arguments.final_usage_route(),
            Some(("groq", "openai/gpt-oss-120b"))
        );
        let ollama = parse(&[
            "--json",
            "--task-model-usage-events",
            "--provider",
            "ollama",
            "--model",
            "qwen3:8b",
        ])
        .unwrap();
        assert_eq!(ollama.final_usage_route(), Some(("ollama", "qwen3:8b")));
        let openai = parse(&[
            "--json",
            "--task-model-usage-events",
            "--provider",
            "openai",
            "--model",
            "test-model",
        ])
        .unwrap();
        assert_eq!(openai.final_usage_route(), Some(("openai", "test-model")));
        assert!(parse(&[
            "--json",
            "--task-model-usage-events",
            "--provider",
            "xai",
            "--model",
            "test-model",
        ])
        .is_ok());
        for provider in ["cloudflare", "cloudflare-ai-gateway"] {
            let model = "@cf/meta/llama-3.1-8b-instruct";
            let arguments = parse(&[
                "--json",
                "--task-model-usage-events",
                "--provider",
                provider,
                "--model",
                model,
            ])
            .unwrap();
            assert_eq!(arguments.final_usage_route(), Some((provider, model)));
        }
        assert!(parse(&[
            "--json",
            "--task-model-usage-events",
            "--provider",
            "cloudflare",
            "--model",
            "@cf/",
        ])
        .is_err());
        for args in [
            vec![
                "--json",
                "--task-model-usage-events",
                "--provider",
                "ollama",
                "--model",
                "model",
                "--verified",
                "--verify-file",
                "Cargo.toml",
            ],
            vec![
                "--task-model-usage-events",
                "--provider",
                "groq",
                "--model",
                "model",
            ],
            vec!["--json", "--task-model-usage-events", "--model", "model"],
            vec![
                "--json",
                "--task-model-usage-events",
                "--provider",
                "groq",
                "--model",
                "/tmp/fixture",
            ],
            vec![
                "--json",
                "--task-model-usage-events",
                "--provider",
                "local-profile",
                "--model",
                "model",
            ],
            vec![
                "--json",
                "--task-model-usage-events",
                "--task-model-usage-events",
            ],
        ] {
            assert!(parse(&args).is_err(), "{args:?}");
        }
    }
}
