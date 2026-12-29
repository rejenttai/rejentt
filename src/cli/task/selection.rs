//! Task option resolution and model-source preparation.

#[cfg(any(windows, test))]
use super::super::config::load_windows_sandbox_defaults;
#[cfg(any(windows, test))]
use super::super::config::WindowsSandboxDefaults;
use super::super::config::{ModelDefaults, RoutingMode};
use super::super::help::usage_error;
use super::super::model_routing::{ModelRoutingService, RouteResolution};
use super::super::model_selection::{
    parse_provider_selection, prepare_model_source_for_selection, ConfiguredModelSelectionError,
    ProviderSelection,
};
use super::super::settings::{
    load_offline_process_configuration, load_permission_mode, user_settings_paths,
    OfflineProcessConfiguration,
};
use super::options::TaskArguments;
use super::repository_context::read_repository_context_json;
use crate::brain::{ModelDecisionSource, ModelProvider};
#[cfg(any(windows, test))]
use crate::tools::permission_policy::WindowsSandboxMode;
use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};
use std::borrow::Cow;
use std::io::{self, Write};
use std::net::SocketAddr;
#[cfg(any(windows, target_os = "linux", test))]
use std::path::Path;
use std::path::PathBuf;

pub(super) struct ResolvedTaskOptions {
    pub(super) arguments: TaskArguments,
    pub(super) max_actions: usize,
    pub(super) execution_policy: TaskExecutionPolicy,
    pub(super) offline_process_configuration: Option<OfflineProcessConfiguration>,
    pub(super) offline_process_settings_path: Option<PathBuf>,
    pub(super) repository_context: Option<serde_json::Value>,
    pub(super) configured_defaults: Option<ModelDefaults>,
    pub(super) automatic_resolution: Option<RouteResolution>,
    use_saved_credentials: bool,
}

#[derive(Debug)]
pub(super) enum TaskOptionError {
    Usage(Cow<'static, str>),
    DiagnosticIo(io::Error),
}

impl TaskOptionError {
    fn usage(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Usage(message.into())
    }
}

pub(super) fn report_task_option_error(
    cause: TaskOptionError,
    error: &mut dyn Write,
) -> io::Result<i32> {
    match cause {
        TaskOptionError::Usage(message) => usage_error(error, Some("task"), message.as_ref()),
        TaskOptionError::DiagnosticIo(cause) => Err(cause),
    }
}

pub(super) fn resolve_task_options<F>(
    mut arguments: TaskArguments,
    use_config: bool,
    error: &mut dyn Write,
    mut load_configured_selection: F,
) -> Result<ResolvedTaskOptions, TaskOptionError>
where
    F: FnMut(&mut dyn Write) -> Result<Option<ModelDefaults>, ConfiguredModelSelectionError>,
{
    // The existing specialized profiles retain their exact resource contract.
    // Do not accept an additional host ceiling until that route composes it.
    if arguments.sandbox_profile_offline && !arguments.process_resource_limits.is_empty() {
        return Err(TaskOptionError::usage(
            "--process-limit is not supported with --sandbox-profile offline",
        ));
    }
    if arguments.sandbox_profile_offline
        && arguments
            .requested_network_policy
            .as_ref()
            .is_some_and(|network| network.requires_native_scope())
    {
        return Err(TaskOptionError::usage(
            "native scoped networking is not supported with --sandbox-profile offline",
        ));
    }
    let (offline_process_configuration, offline_process_settings_path) = if arguments
        .sandbox_profile_offline
    {
        if !cfg!(target_os = "linux") {
            return Err(TaskOptionError::usage(
                    "the offline sandbox profile is currently available only on Linux; no task was started",
                ));
        }
        let Some(paths) = user_settings_paths() else {
            return Err(TaskOptionError::usage(
                    "the offline sandbox profile needs a per-user settings directory; configure HOME or XDG_CONFIG_HOME",
                ));
        };
        let configuration = match load_offline_process_configuration(&paths.offline_process) {
            Ok(Some(configuration)) => configuration,
            Ok(None) => {
                return Err(TaskOptionError::usage(
                        "the offline sandbox profile is not configured; run `rejentt setup --offline-process --toolchain-root PATH --registry-root PATH`",
                    ));
            }
            Err(message) => return Err(TaskOptionError::usage(message.to_string())),
        };
        (Some(configuration), Some(paths.offline_process))
    } else {
        (None, None)
    };
    #[cfg(not(target_os = "linux"))]
    let _ = &offline_process_settings_path;
    #[cfg(target_os = "linux")]
    if let (Some(configuration), Some(settings_path)) = (
        offline_process_configuration.as_ref(),
        offline_process_settings_path.as_deref(),
    ) {
        if let Err(message) = configuration
            .policy
            .validate_profile_settings_outside_workspace_path(
                arguments
                    .workspace
                    .as_deref()
                    .unwrap_or_else(|| Path::new(".")),
                settings_path,
            )
        {
            return Err(TaskOptionError::usage(message));
        }
    }

    let approval_policy = match arguments.requested_permission_mode {
        Some(mode) => mode.approval_policy(),
        None if use_config && !arguments.no_config => {
            match user_settings_paths().map(|paths| load_permission_mode(&paths.permission_mode)) {
                Some(Ok(policy)) => policy,
                Some(Err(cause)) => return Err(TaskOptionError::usage(cause.to_string())),
                None => ApprovalPolicy::OnRequest,
            }
        }
        None => ApprovalPolicy::OnRequest,
    };
    let mut execution_policy = TaskExecutionPolicy::for_approval(approval_policy);
    if arguments.requested_permission_mode
        == Some(crate::tools::permission_policy::PermissionMode::FullAccess)
    {
        execution_policy.sandbox = crate::tools::permission_policy::SandboxMode::DangerFullAccess;
        execution_policy.network = crate::tools::permission_policy::NetworkPolicy::Enabled;
    }
    #[cfg(windows)]
    if use_config && !arguments.no_config {
        if let Some(paths) = user_settings_paths() {
            load_and_apply_windows_sandbox_defaults(&mut execution_policy, &paths.model)
                .map_err(TaskOptionError::usage)?;
        }
    }
    if let Some(approval) = arguments.requested_approval_policy {
        execution_policy.approval = approval;
    }
    if let Some(sandbox) = arguments.requested_sandbox_mode {
        execution_policy.sandbox = sandbox;
        if sandbox == crate::tools::permission_policy::SandboxMode::DangerFullAccess
            && arguments.requested_network_policy.is_none()
        {
            execution_policy.network = crate::tools::permission_policy::NetworkPolicy::Enabled;
        }
    }
    if let Some(windows_sandbox) = arguments.requested_windows_sandbox_mode {
        execution_policy.windows_sandbox = windows_sandbox;
    }
    if let Some(allow_mxc) = arguments.requested_windows_mxc_allowed {
        execution_policy.windows_mxc_allowed = allow_mxc;
    }
    if let Some(network) = arguments.requested_network_policy.clone() {
        execution_policy.network = network;
    }
    execution_policy = execution_policy
        .with_resource_ceiling(arguments.process_resource_limits)
        .map_err(TaskOptionError::usage)?;
    execution_policy
        .validate()
        .map_err(TaskOptionError::usage)?;
    let Some(max_actions) = arguments.max_actions else {
        return Err(TaskOptionError::usage(
            "the following argument is required: --max-actions",
        ));
    };
    if arguments.resume.is_some() && arguments.goal.is_some() {
        return Err(TaskOptionError::usage(
            "--goal cannot be used with --resume; the checkpoint stores the task description",
        ));
    }
    if arguments.repository_context_json.is_some()
        && (arguments.resume.is_some() || arguments.checkpoint_out.is_some())
    {
        return Err(TaskOptionError::usage(
            "--repository-context-json cannot be combined with --resume or --checkpoint-out",
        ));
    }
    if arguments.resume.is_none() {
        let Some(goal) = arguments.goal.as_deref() else {
            return Err(TaskOptionError::usage(
                "the following argument is required: --goal",
            ));
        };
        if goal.trim().is_empty() {
            return Err(TaskOptionError::usage("goal must not be empty"));
        }
    }
    if arguments.verified {
        if arguments.verify_files.is_empty() {
            return Err(TaskOptionError::usage(
                "--verified requires at least one --verify-file PATH",
            ));
        }
        if max_actions < 2 {
            return Err(TaskOptionError::usage(
                "--verified requires --max-actions of at least 2 for a plan and task control",
            ));
        }
    } else if !arguments.verify_files.is_empty() {
        return Err(TaskOptionError::usage("--verify-file requires --verified"));
    }

    // A command-line selection is a deliberate manual override, even when the
    // saved user default enables automatic routing.
    let explicitly_selected = arguments.model.is_some() || arguments.provider.is_some();
    let mut configured_defaults = None;
    if use_config && !arguments.no_config && !explicitly_selected {
        match load_configured_selection(error) {
            Ok(Some(defaults)) => {
                arguments.model = Some(defaults.model.clone());
                if let Some(name) = defaults.provider.as_deref() {
                    let Some(selection) = parse_provider_selection(name) else {
                        return Err(TaskOptionError::usage(
                            "unsupported provider or invalid profile ID in saved defaults",
                        ));
                    };
                    arguments.provider = Some(selection);
                }
                configured_defaults = Some(defaults);
            }
            Ok(None) => {}
            Err(message) => return Err(TaskOptionError::usage(message.to_string())),
        }
    }
    if arguments.verified && arguments.model.is_none() {
        return Err(TaskOptionError::usage(
            "--verified requires --model or a saved Ollama model default",
        ));
    }
    if arguments.verified
        && arguments
            .provider
            .as_ref()
            .is_some_and(|provider| provider != &ProviderSelection::BuiltIn(ModelProvider::Ollama))
    {
        return Err(TaskOptionError::usage(
            "--verified requires the local Ollama provider",
        ));
    }
    if arguments.verified
        && configured_defaults
            .as_ref()
            .is_some_and(|defaults| defaults.routing_mode == RoutingMode::Automatic)
    {
        return Err(TaskOptionError::usage("--verified requires manual routing"));
    }
    if arguments.verified && arguments.observation_context_budget_bytes.is_some() {
        return Err(TaskOptionError::usage(
            "--observation-context-budget-bytes is not supported with --verified",
        ));
    }

    let repository_context = if let Some(path) = arguments.repository_context_json.as_deref() {
        match read_repository_context_json(path) {
            Ok(context) => Some(context),
            Err(message) => return Err(TaskOptionError::usage(message.to_string())),
        }
    } else {
        None
    };

    let mut automatic_resolution = None;
    let automatic_defaults = configured_defaults.as_ref().filter(|defaults| {
        !explicitly_selected
            && !arguments.verified
            && defaults.routing_mode == RoutingMode::Automatic
    });
    if let Some(defaults) = automatic_defaults {
        let Some(model_routing) = ModelRoutingService::for_current_user() else {
            return Err(TaskOptionError::usage(
                "automatic routing needs a per-user settings directory",
            ));
        };
        let resolution = match model_routing.resolve_for_task(
            defaults,
            arguments.repository_context_json.is_some() || arguments.model_usage_jsonl,
            true,
        ) {
            Ok(resolution) => resolution,
            Err(message) => return Err(TaskOptionError::usage(message.to_string())),
        };
        let Some(provider_name) = resolution.selection.provider.as_deref() else {
            return Err(TaskOptionError::usage(
                "automatic routing selected no provider",
            ));
        };
        let Some(selected_provider) = parse_provider_selection(provider_name) else {
            return Err(TaskOptionError::usage(
                "automatic routing selected an unknown provider",
            ));
        };
        writeln!(
            error,
            "rejentt: selected route {}/{} ({})",
            provider_name,
            resolution.selection.model,
            resolution.selection.reason.as_str()
        )
        .map_err(TaskOptionError::DiagnosticIo)?;
        arguments.model = Some(resolution.selection.model.clone());
        arguments.provider = Some(selected_provider);
        automatic_resolution = Some(resolution);
    }

    let use_saved_credentials = use_config && !arguments.no_config;
    Ok(ResolvedTaskOptions {
        arguments,
        max_actions,
        execution_policy,
        offline_process_configuration,
        offline_process_settings_path,
        repository_context,
        configured_defaults,
        automatic_resolution,
        use_saved_credentials,
    })
}

pub(super) fn prepare_model_source(
    options: &ResolvedTaskOptions,
    model_endpoint: SocketAddr,
) -> Result<Option<ModelDecisionSource>, TaskOptionError> {
    let mut model_source = prepare_model_source_for_selection(
        options.arguments.model.clone(),
        options.arguments.provider.clone(),
        options.max_actions,
        model_endpoint,
        options.use_saved_credentials,
    )
    .map_err(|message| TaskOptionError::usage(Cow::Borrowed(message)))?;

    if let Some(budget_bytes) = options.arguments.observation_context_budget_bytes {
        let Some(source) = model_source.as_mut() else {
            return Err(TaskOptionError::usage(
                "--observation-context-budget-bytes requires a model-backed task",
            ));
        };
        if let Err(message) = source.set_observation_context_budget(budget_bytes) {
            return Err(TaskOptionError::usage(Cow::Borrowed(message)));
        }
    }
    if let Some(context) = options.repository_context.as_ref() {
        let Some(source) = model_source.as_mut() else {
            return Err(TaskOptionError::usage(
                "--repository-context-json requires an OpenAI-compatible model provider",
            ));
        };
        if let Err(message) = source.set_repository_context(context.clone()) {
            return Err(TaskOptionError::usage(Cow::Borrowed(message)));
        }
    }
    if options.arguments.model_usage_jsonl {
        match model_source.as_ref() {
            None => {
                return Err(TaskOptionError::usage(
                    "--model-usage-jsonl requires a model-backed compatible provider",
                ));
            }
            Some(source) if !source.supports_token_usage() => {
                return Err(TaskOptionError::usage(
                    "--model-usage-jsonl is supported by OpenAI-compatible providers",
                ));
            }
            Some(_) => {}
        }
    }

    Ok(model_source)
}

#[cfg(any(windows, test))]
fn load_and_apply_windows_sandbox_defaults(
    execution_policy: &mut TaskExecutionPolicy,
    path: &Path,
) -> Result<(), String> {
    let Some(configured) =
        load_windows_sandbox_defaults(path).map_err(|cause| cause.to_string())?
    else {
        return Ok(());
    };
    apply_windows_sandbox_defaults(execution_policy, configured).map_err(str::to_owned)
}

#[cfg(any(windows, test))]
fn apply_windows_sandbox_defaults(
    execution_policy: &mut TaskExecutionPolicy,
    configured: WindowsSandboxDefaults,
) -> Result<(), &'static str> {
    if let Some(mode) = configured.sandbox {
        execution_policy.windows_sandbox = WindowsSandboxMode::parse(&mode)?;
    }
    if let Some(allow_mxc) = configured.allow_mxc {
        execution_policy.windows_mxc_allowed = allow_mxc;
    }
    Ok(())
}

#[cfg(test)]
mod execution_policy_tests {
    use super::*;
    use crate::tools::permission_policy::{ApprovalPolicy, NetworkPolicy, SandboxMode};
    use std::ffi::OsString;

    fn resolve(args: &[&str]) -> Result<ResolvedTaskOptions, TaskOptionError> {
        let args = super::super::options::parse_task_arguments(
            &args.iter().map(OsString::from).collect::<Vec<_>>(),
        )
        .expect("task arguments parse");
        resolve_task_options(args, false, &mut Vec::new(), |_| Ok(None))
    }

    #[test]
    fn explicit_host_process_ceilings_compose_with_existing_preset() {
        use crate::tools::permission_policy::{ProcessResourceLimits, ProcessResourcePolicy};
        let args = [
            "--goal",
            "review",
            "--max-actions",
            "1",
            "--sandbox-mode",
            "read-only",
            "--network-policy",
            "restricted",
            "--approval-policy",
            "never",
            "--process-limit",
            "timeout-ms=200",
            "--process-limit",
            "output-bytes=50",
            "--process-limit",
            "block-io-bytes=8192",
        ];
        let selected = resolve(&args).unwrap();
        assert_eq!(
            selected.execution_policy,
            TaskExecutionPolicy {
                sandbox: SandboxMode::ReadOnly,
                network: NetworkPolicy::Restricted,
                approval: ApprovalPolicy::Never,
                resources: ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
                    timeout_ms: Some(200),
                    output_bytes: Some(50),
                    block_io_bytes: Some(8192),
                    ..Default::default()
                }),
                ..TaskExecutionPolicy::default()
            }
        );
        assert!(resolve(&[
            "--goal",
            "review",
            "--max-actions",
            "1",
            "--process-limit",
            "cpu-ms=1",
            "--sandbox-profile",
            "offline"
        ])
        .is_err());
        for invalid in [
            ["cpu-ms=0", "timeout-ms=1"],
            ["cpu-ms=1", "cpu-ms=2"],
            ["block-io-bytes=0", "timeout-ms=1"],
            ["block-io-bytes=1", "block-io-bytes=2"],
            ["unknown=1", "timeout-ms=1"],
        ] {
            let argv = [
                "--goal",
                "review",
                "--max-actions",
                "1",
                "--process-limit",
                invalid[0],
                "--process-limit",
                invalid[1],
            ];
            assert!(super::super::options::parse_task_arguments(
                &argv.iter().map(OsString::from).collect::<Vec<_>>()
            )
            .is_err());
        }
    }

    #[test]
    fn danger_full_access_defaults_network_to_enabled_and_keeps_approval_separate() {
        let resolved = resolve(&[
            "--goal",
            "review",
            "--max-actions",
            "1",
            "--sandbox-mode",
            "danger-full-access",
        ])
        .expect("valid policy combination");

        assert_eq!(
            resolved.execution_policy.approval,
            ApprovalPolicy::OnRequest
        );
        assert_eq!(
            resolved.execution_policy.sandbox,
            SandboxMode::DangerFullAccess
        );
        assert_eq!(resolved.execution_policy.network, NetworkPolicy::Enabled);
        assert_eq!(
            resolved.execution_policy.approval,
            ApprovalPolicy::OnRequest
        );
    }

    #[test]
    fn restricted_network_cannot_be_claimed_for_unconfined_full_access() {
        assert!(resolve(&[
            "--goal",
            "review",
            "--max-actions",
            "1",
            "--sandbox-mode",
            "danger-full-access",
            "--network-policy",
            "restricted",
        ])
        .is_err());
    }

    #[test]
    fn sandbox_override_does_not_replace_saved_approval_selection() {
        let resolved = resolve(&[
            "--goal",
            "review",
            "--max-actions",
            "1",
            "--permission-mode",
            "risk-based",
            "--sandbox-mode",
            "read-only",
        ])
        .expect("valid independent overrides");

        assert_eq!(resolved.execution_policy.approval, ApprovalPolicy::ALL[2]);
        assert_eq!(resolved.execution_policy.sandbox, SandboxMode::ReadOnly);
        assert_eq!(resolved.execution_policy.network, NetworkPolicy::Restricted);
    }

    #[test]
    fn external_sandbox_preserves_the_other_policy_axes() {
        let resolved = resolve(&[
            "--goal",
            "review",
            "--max-actions",
            "1",
            "--sandbox-mode",
            "external-sandbox",
        ])
        .expect("external sandbox uses the common execution policy");

        assert_eq!(
            resolved.execution_policy.approval,
            ApprovalPolicy::OnRequest
        );
        assert_eq!(
            resolved.execution_policy.sandbox,
            SandboxMode::ExternalSandbox
        );
        assert_eq!(resolved.execution_policy.network, NetworkPolicy::Restricted);
    }

    #[test]
    fn windows_user_defaults_select_a_strict_backend_and_veto_mxc() {
        let mut policy = TaskExecutionPolicy::default();
        apply_windows_sandbox_defaults(
            &mut policy,
            WindowsSandboxDefaults {
                sandbox: Some("unelevated".to_owned()),
                allow_mxc: Some(false),
            },
        )
        .expect("supported Codex-compatible backend settings");

        assert_eq!(policy.windows_sandbox, WindowsSandboxMode::Unelevated);
        assert!(!policy.windows_mxc_allowed);

        apply_windows_sandbox_defaults(
            &mut policy,
            WindowsSandboxDefaults {
                sandbox: Some("mxc".to_owned()),
                allow_mxc: Some(false),
            },
        )
        .expect("parser validates supported backend names");
        assert!(
            policy.validate().is_err(),
            "explicit MXC must obey its veto"
        );
    }

    #[test]
    fn windows_user_config_loads_from_a_file_into_the_shared_policy() {
        let directory = crate::test_support::TempDir::new();
        let path = directory.write_file(
            "config.toml",
            b"[windows]\nsandbox = 'elevated'\nallow_mxc = false\n",
        );
        let mut policy = TaskExecutionPolicy::default();

        load_and_apply_windows_sandbox_defaults(&mut policy, &path)
            .expect("parse and apply per-user Windows defaults");

        assert_eq!(policy.windows_sandbox, WindowsSandboxMode::Elevated);
        assert!(!policy.windows_mxc_allowed);
    }
}
