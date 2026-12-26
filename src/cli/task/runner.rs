//! Coordinates task option resolution, session setup, turn execution, and outcome reporting.

use super::super::checkpoint_files::validate_checkpoint_output_path;
use super::super::config::ModelDefaults;
use super::super::fallback_runtime::{
    CliFallbackRuntime, CliFallbackRuntimeConfig, TaskDecisionSource,
};
use super::super::help::{contains_help_before_terminator, usage_error, write_task_help};
use super::super::model_selection::ProviderSelection;
#[cfg(not(all(target_os = "linux", feature = "managed-network-runtime")))]
use super::super::settings::load_exec_policy_rules_for_workspace;
use super::super::settings::user_settings_paths;
use super::super::task_routing_state::{
    enabled_fallback_policy, has_task_routing_state, remove_task_routing_state,
};
use super::options::{parse_task_arguments, TaskArguments};
use super::permissions::OfflinePermissionPrompter;
use super::report::{write_task_report, TaskReport};
use super::selection::{
    prepare_model_source, report_task_option_error, resolve_task_options, ResolvedTaskOptions,
};
use super::session::{prepare_new_task_session, prepare_task_session, PreparedTaskSession};
use super::turns::{run_task_turns, TaskOutput, TaskTurnOptions, TaskTurnRun, TaskTurnSources};
use super::{
    report_task_session_setup_error, stream_text_preflight_error, TaskCancellationSignal, TaskHost,
};
use crate::agent_loop::WorkspaceAction;
use crate::brain::{ModelDecisionSource, ModelProvider};
use crate::harness::execution::{ActionPermissionGate, ProcessInterruptRegistrar};
use crate::task_lifecycle::TaskState;
use crate::tools::permission_policy::SandboxMode;
use rejentt_execpolicy::Policy;
use std::ffi::OsString;
use std::io::{self, BufReader, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;

pub(super) fn run_task_impl<F>(
    arguments: &[OsString],
    input: &mut dyn Read,
    output: &mut dyn Write,
    error: &mut dyn Write,
    model_endpoint: SocketAddr,
    host: TaskHost<'_, '_>,
    load_configured_selection: F,
) -> io::Result<i32>
where
    F: FnMut(
        &mut dyn Write,
    ) -> Result<
        Option<ModelDefaults>,
        super::super::model_selection::ConfiguredModelSelectionError,
    >,
{
    let pinned_frontend = host.pinned_session.is_some() || host.retained_chat.is_some();
    // Pinned host wrappers supply their own known arguments and literal goals.
    // In particular, a goal of "--help" is model data there.
    if host.pinned_session.is_none()
        && host.retained_chat.is_none()
        && contains_help_before_terminator(arguments)
    {
        write_task_help(output)?;
        return Ok(0);
    }

    let arguments = match parse_task_arguments(arguments) {
        Ok(arguments) => arguments,
        Err(error_message) => return usage_error(error, Some("task"), &error_message),
    };
    let resolved =
        match resolve_task_options(arguments, host.use_config, error, load_configured_selection) {
            Ok(options) => options,
            Err(cause) => return report_task_option_error(cause, error),
        };
    let early_task_session = if resolved.arguments.task_history_after.is_some() {
        let task_arguments = &resolved.arguments;
        Some(
            match prepare_task_session(
                task_arguments.goal.clone(),
                task_arguments.workspace.as_deref(),
                task_arguments.resume.as_deref(),
                task_arguments.task_history_after.as_deref(),
            ) {
                Ok(prepared) => prepared,
                Err(cause) => {
                    return report_task_session_setup_error(
                        cause,
                        task_arguments.cursor_errors_json,
                        error,
                    )
                }
            },
        )
    } else {
        None
    };

    let full_access_selected = resolved.execution_policy.sandbox == SandboxMode::DangerFullAccess;
    if full_access_selected {
        if !cfg!(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )) {
            return usage_error(
                error,
                Some("task"),
                "danger-full-access host execution is unavailable on this platform; no task was started",
            );
        }
        if host.pinned_session.is_some() && (host.workspace_reads_only || host.auto_workspace_build)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "danger-full-access conflicts with the pinned read-only workspace contract",
            ));
        }
    }

    let stream_text_jsonl = resolved.arguments.stream_text_jsonl;
    let verified = resolved.arguments.verified;
    let mut model_source = match host.pinned_setup_source {
        Some(source) => Some(source),
        None => match prepare_model_source(&resolved, model_endpoint) {
            Ok(source) => source,
            Err(cause) => return report_task_option_error(cause, error),
        },
    };
    #[cfg(feature = "interactive-host")]
    if let Some(think) = host.reasoning {
        let source = model_source
            .as_mut()
            .and_then(ModelDecisionSource::ollama_source_mut);
        let source = source.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "reasoning requires the built-in local Ollama route",
            )
        })?;
        source.select_thinking(think)?;
    }
    let bounded_fallback_enabled = !verified
        && model_source.is_some()
        && resolved.automatic_resolution.is_some()
        && resolved
            .configured_defaults
            .as_ref()
            .and_then(|defaults| defaults.fallback_budget_micro_usd)
            .is_some();
    // Only standalone, explicitly selected local Ollama has a bounded
    // cancellable decision wait. Pinned hosts own their cancellation bindings.
    let local_interrupt_enabled = host.use_config
        && host.pinned_session.is_none()
        && host.retained_chat.is_none()
        && !host.workspace_reads_only
        && resolved.arguments.no_config
        // Redirected streams can block on script-controlled pipes.
        && std::io::IsTerminal::is_terminal(&io::stdin())
        && std::io::IsTerminal::is_terminal(&io::stdout())
        && std::io::IsTerminal::is_terminal(&io::stderr())
        // Scripted output can block on a pipe before a cancellation check.
        // Keep its original interrupt semantics rather than bypass cleanup.
        && !resolved.arguments.json
        && !resolved.arguments.activity_jsonl
        && !resolved.arguments.stream_events_jsonl
        && !resolved.arguments.stream_text_jsonl
        && !resolved.arguments.task_start_event
        && !resolved.arguments.task_outcome_events
        && !resolved.arguments.task_history_events
        && !resolved.arguments.model_usage_jsonl
        && !resolved.arguments.task_model_usage_events
        && matches!(
            resolved.arguments.provider,
            Some(ProviderSelection::BuiltIn(ModelProvider::Ollama))
        )
        && model_endpoint.ip().is_loopback()
        && model_source.is_some()
        && !verified
        && resolved.automatic_resolution.is_none();
    if let Some(message) = stream_text_preflight_error(
        stream_text_jsonl,
        verified,
        bounded_fallback_enabled,
        model_source
            .as_ref()
            .map(ModelDecisionSource::supports_text_deltas),
    ) {
        return usage_error(error, Some("task"), message);
    }
    let usage_route = resolved
        .arguments
        .final_usage_route()
        .or_else(|| {
            // Frontend usage is advisory, unlike an explicit CLI requirement.
            // Never enable it for an unsupported adapter or fallback route.
            if host.frontend_usage
                && !bounded_fallback_enabled
                && !verified
                && model_source
                    .as_ref()
                    .is_some_and(ModelDecisionSource::supports_final_token_usage)
            {
                resolved.arguments.eligible_final_usage_route()
            } else {
                None
            }
        })
        .map(|(provider, model)| (provider, model.to_owned()));
    if usage_route.is_some()
        && model_source
            .as_ref()
            .is_none_or(|source| !source.supports_final_token_usage())
    {
        return usage_error(
            error,
            Some("task"),
            "--task-model-usage-events requires a provider that reports final token usage",
        );
    }
    if let Some(source) = model_source.as_mut().filter(|_| usage_route.is_some()) {
        source.enable_final_token_usage();
    }
    let ResolvedTaskOptions {
        arguments:
            TaskArguments {
                goal,
                workspace,
                checkpoint_out,
                resume,
                activity_jsonl,
                stream_events_jsonl,
                stream_text_jsonl: _,
                json,
                task_start_event,
                task_outcome_events,
                task_history_events,
                task_history_after,
                cursor_errors_json,
                model_usage_jsonl,
                observation_context_budget_bytes,
                verified,
                verify_files,
                ..
            },
        max_actions,
        execution_policy,
        offline_process_configuration,
        offline_process_settings_path,
        repository_context,
        configured_defaults,
        mut automatic_resolution,
        ..
    } = resolved;

    #[cfg(not(target_os = "linux"))]
    let _ = &offline_process_settings_path;

    if let Some(path) = checkpoint_out.as_deref() {
        if let Err(cause) = validate_checkpoint_output_path(path) {
            return usage_error(
                error,
                Some("task"),
                &format!(
                    "invalid checkpoint output path '{}': {cause}",
                    path.display()
                ),
            );
        }
    }

    let mut owned_session;
    let mut pending_chat_context = None;
    let retained = host.retained_chat;
    let standalone = retained.is_none();
    let (session, task_id, turn_id, goal, history_start) = if let Some(retained) = retained {
        let super::RetainedChat {
            chat,
            route,
            plan_mode,
            report_process_settlement,
            allow_background,
            cancelled,
            report,
            on_admission,
        } = retained;
        if early_task_session.is_some()
            || host.pinned_session.is_some()
            || workspace.is_some()
            || resume.is_some()
        {
            return usage_error(error, Some("task"), "conflicting chat workspace");
        }
        let Some(goal) = goal else {
            return usage_error(error, Some("task"), "chat needs a goal");
        };
        let source = model_source
            .as_mut()
            .ok_or_else(|| io::Error::other("retained chat requires a model connection"))?;
        if let Err(cause) = chat.verify_connection(source) {
            chat.close_background_for_transition()?;
            return Err(cause);
        }
        chat.prepare_background_policy(execution_policy, allow_background && !plan_mode)?;
        let mut model_goal = if plan_mode {
            format!("Plan this request. Inspect only as needed and return an actionable plan; do not implement it.

User request:
{goal}")
        } else {
            goal.clone()
        };
        // Reference command_sessions_state: expose only actual current-session
        // IDs/status, not old raw output or original approval grants.
        let background = chat.background_processes()?;
        if !background.is_empty() {
            let mut state = String::from("Live session process state (host-owned IDs; use write_stdin to poll or request input):
");
            for process in background.into_iter().take(64) {
                use std::fmt::Write as _;
                let status = if process.exited {
                    "Exited; result awaiting collection"
                } else {
                    "Running"
                };
                writeln!(&mut state, "{}: {status}", process.process_id)
                    .map_err(io::Error::other)?;
            }
            model_goal = format!(
                "{state}
User request:
{model_goal}"
            );
        }
        let context = super::super::chat_context::prepare(chat.session(), route, &model_goal)?;
        pending_chat_context = Some(super::PendingChatContext {
            context,
            model_goal,
            report_process_settlement,
            path: chat.compaction_path(),
            cancelled,
            report,
        });
        let (task_id, turn_id) = chat.begin_submission(&goal)?;
        if let Some(source) = model_source.as_ref() {
            on_admission(chat, source);
        }
        (chat.session_mut(), task_id, turn_id, goal, None)
    } else {
        let prepared = match (early_task_session, host.pinned_session) {
            (Some(prepared), None) => Ok(prepared),
            (None, Some(session)) if workspace.is_none() && resume.is_none() => match goal {
                Some(goal) => prepare_new_task_session(session, goal),
                None => return usage_error(error, Some("task"), "local read needs a goal"),
            },
            (None, None) => prepare_task_session(
                goal,
                workspace.as_deref(),
                resume.as_deref(),
                task_history_after.as_deref(),
            ),
            _ => return usage_error(error, Some("task"), "conflicting task workspace"),
        };
        let PreparedTaskSession {
            session,
            task_id,
            turn_id,
            goal,
            history_start,
        } = match prepared {
            Ok(prepared) => prepared,
            Err(cause) => return report_task_session_setup_error(cause, cursor_errors_json, error),
        };
        owned_session = session;
        (&mut owned_session, task_id, turn_id, goal, history_start)
    };
    #[cfg(not(all(target_os = "linux", feature = "managed-network-runtime")))]
    let command_exec_policy = match user_settings_paths() {
        Some(paths) => {
            let workspace_path = session
                .task_workspace_root(task_id)
                .ok()
                .map(|workspace_root| workspace_root.path());
            match load_exec_policy_rules_for_workspace(&paths.model, workspace_path) {
                Ok(policy) => policy,
                Err(cause)
                    if !standalone
                        && crate::tools::owner_settings::authority::is_unqualified_network_controller(
                            &cause,
                        ) =>
                {
                    // Preserve the typed refusal for retained host cleanup,
                    // including a controller change after preflight.
                    return Err(cause);
                }
                Err(cause) => {
                    return usage_error(
                        error,
                        Some("task"),
                        &format!("cannot load execution policy rules: {cause}"),
                    )
                }
            }
        }
        None => Policy::empty(),
    };
    #[cfg(target_os = "linux")]
    if let (Some(configuration), Some(settings_path)) = (
        offline_process_configuration.as_ref(),
        offline_process_settings_path.as_deref(),
    ) {
        let workspace_root = session
            .task_workspace_root(task_id)
            .map_err(io::Error::other)?;
        if let Err(message) = configuration
            .policy
            .validate_profile_settings_outside_captured_workspace(workspace_root, settings_path)
        {
            return usage_error(error, Some("task"), message);
        }
    }
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    let command_exec_policy = match user_settings_paths() {
        Some(paths) => match session.set_task_owner_execution_policy_for_host(task_id, execution_policy, &paths.model) {
            Ok(policy) => policy,
            Err(cause) if !standalone && crate::tools::owner_settings::authority::is_unqualified_network_controller(&cause) => return Err(cause),
            Err(cause) if cause.kind() == io::ErrorKind::PermissionDenied => return Err(cause),
            Err(cause) => return usage_error(error, Some("task"), &format!("cannot load execution policy rules: {cause}")),
        },
        None => {
            session.set_task_execution_policy_for_host(task_id, execution_policy)?;
            Policy::empty()
        }
    };
    #[cfg(not(all(target_os = "linux", feature = "managed-network-runtime")))]
    session.set_task_execution_policy_for_host(task_id, execution_policy)?;
    let task_cancellation = session.task_cancellation_flag(task_id);
    if let (Some(bind), Some(flag)) = (host.bind_cancellation, task_cancellation.as_ref()) {
        bind(Arc::clone(flag))?;
    }
    let _task_cancellation_signal = if (full_access_selected && host.bind_cancellation.is_none())
        || offline_process_configuration.is_some()
        || bounded_fallback_enabled
        || local_interrupt_enabled
    {
        let Some(cancellation) = task_cancellation.as_ref().cloned() else {
            return Err(io::Error::other("task cancellation state was unavailable"));
        };
        // Only the existing bounded fallback path owns the forced-exit mode.
        // Local interruption must leave any supervised host cleanup in charge.
        let registration = if bounded_fallback_enabled {
            TaskCancellationSignal::register_with_conditional_shutdown(cancellation)
        } else {
            TaskCancellationSignal::register(cancellation)
        };
        match registration {
            Ok(registration) => Some(registration),
            Err(cause) => {
                return usage_error(
                    error,
                    Some("task"),
                    &format!(
                        "cannot register task cancellation handling ({cause}); no model request was made"
                    ),
                );
            }
        }
    } else {
        None
    };
    if resume.is_some() {
        if let Some(paths) = user_settings_paths() {
            let has_fallback_state =
                has_task_routing_state(&paths, task_id).map_err(io::Error::other)?;
            if has_fallback_state
                && (automatic_resolution.is_none()
                    || configured_defaults
                        .as_ref()
                        .and_then(|defaults| defaults.fallback_budget_micro_usd)
                        .is_none())
            {
                return usage_error(
                    error,
                    Some("task"),
                    "this task has bounded-routing state; resume with its saved automatic routing settings and no explicit provider/model override",
                );
            }
        }
    }
    let mut task_decision_source = None;
    let mut fallback_task_id = None;
    if !verified {
        if let Some(source) = model_source.take() {
            let automatic_selection = automatic_resolution
                .as_ref()
                .map(|resolution| resolution.selection.clone());
            let fallback_budget = configured_defaults
                .as_ref()
                .and_then(|defaults| defaults.fallback_budget_micro_usd);
            if let (Some(mut resolution), Some(budget)) =
                (automatic_resolution.take(), fallback_budget)
            {
                let Some(paths) = user_settings_paths() else {
                    return usage_error(
                        error,
                        Some("task"),
                        "bounded fallback needs a per-user settings directory",
                    );
                };
                let cross_provider = configured_defaults
                    .as_ref()
                    .is_some_and(|defaults| defaults.allow_cross_provider_data_transfer);
                let policy = match enabled_fallback_policy(budget, cross_provider) {
                    Ok(policy) => policy,
                    Err(cause) => {
                        let message = cause.to_string();
                        return usage_error(error, Some("task"), &message);
                    }
                };
                let Some(cancellation) = task_cancellation.as_ref().cloned() else {
                    return Err(io::Error::other("task cancellation state was unavailable"));
                };
                let runtime = match CliFallbackRuntime::new(CliFallbackRuntimeConfig {
                    paths: &paths,
                    task_id,
                    cancellation,
                    resumed: resume.is_some(),
                    initial_selection: resolution.selection.clone(),
                    initial_source: source,
                    action_budget: max_actions,
                    ollama_endpoint: model_endpoint,
                    repository_context: repository_context.clone(),
                    observation_context_budget_bytes,
                }) {
                    Ok(runtime) => runtime,
                    Err(cause) => {
                        let message = cause.to_string();
                        return usage_error(error, Some("task"), &message);
                    }
                };
                let fallback = match crate::fallback::FallbackDecisionSource::new(
                    policy,
                    resolution.request,
                    resolution.selection,
                    std::mem::take(&mut resolution.candidates),
                    runtime,
                ) {
                    Ok(source) => source,
                    Err(message) => return usage_error(error, Some("task"), &message.to_string()),
                };
                fallback_task_id = Some(task_id);
                task_decision_source = Some(TaskDecisionSource::Fallback(Box::new(fallback)));
            } else {
                task_decision_source = Some(TaskDecisionSource::Single {
                    source,
                    selection: automatic_selection,
                });
            }
        }
    }
    let reader = BufReader::new(input);
    // Both owner prompts are serialized on this task host thread.
    let permission_prompter =
        std::cell::RefCell::new(OfflinePermissionPrompter::new(!pinned_frontend));
    let mut frontend_permission_prompt = host.workspace_build_prompt;
    let has_frontend_permission_prompt = frontend_permission_prompt.is_some();
    let mut action_permission_prompt = |task_id, turn_id, action: &WorkspaceAction| {
        if let Some(prompt) = frontend_permission_prompt.as_deref_mut() {
            prompt(task_id, turn_id, action)
        } else {
            permission_prompter
                .try_borrow_mut()
                .map_err(|_| ())?
                .confirm(action, execution_policy)
                .map_err(|_| ())
        }
    };
    let mut offline_interrupt_registrar: &mut ProcessInterruptRegistrar<'_> = &mut |cancellation| {
        TaskCancellationSignal::register(cancellation)
            .map(|registration| Box::new(registration) as Box<dyn std::any::Any>)
    };
    let mut permission_gate = match offline_process_configuration.as_ref() {
        Some(configuration) => ActionPermissionGate::with_offline_execution_policy(
            execution_policy,
            &configuration.policy,
            Some(&mut action_permission_prompt),
        )
        .with_process_interrupt_registrar(&mut offline_interrupt_registrar),
        None => ActionPermissionGate::with_execution_policy(
            execution_policy,
            false,
            Some(&mut action_permission_prompt),
        )
        .with_process_interrupt_registrar(&mut offline_interrupt_registrar),
    };
    permission_gate = permission_gate.with_exec_policy(command_exec_policy);
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    let cli_network_owner = |context, pending, cancelled: &std::sync::atomic::AtomicBool| {
        use std::os::unix::fs::OpenOptionsExt;
        // Separate exclusive, idle canonical controlling-terminal description.
        // No change to user terminal settings. Failure closes/denies the route.
        let mut terminal = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/tty")?;
        permission_prompter
            .try_borrow_mut()
            .map_err(|_| io::Error::other("terminal approval already active"))?
            .confirm_qualified_network_with_terminal(&mut terminal, context, pending, cancelled)
            .map(|_| ())
    };
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    let mut frontend_network_owner = host.network_owner;
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    let has_network_owner = !pinned_frontend || frontend_network_owner.is_some();
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    let mut local_owner_handler = |context, pending, cancelled: &std::sync::atomic::AtomicBool| {
        if pinned_frontend {
            frontend_network_owner
                .as_deref_mut()
                .ok_or_else(|| io::Error::other("network owner channel unavailable"))?(
                context, pending, cancelled,
            )
        } else {
            cli_network_owner(context, pending, cancelled)
        }
    };
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    let network_owner =
        if session.task_qualified_managed_network_active(task_id) && has_network_owner {
            Some(super::permissions::NetworkApprovalOwnerPump::new(
                &mut local_owner_handler,
            ))
        } else {
            None
        };
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    let mut network_owner_wait = || match network_owner.as_ref() {
        Some(owner) => owner.poll(),
        None => std::ops::ControlFlow::Continue(()),
    };
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    if network_owner.is_some() {
        permission_gate = permission_gate.with_owner_wait(&mut network_owner_wait);
    }

    if host.workspace_reads_only {
        permission_gate = if host.auto_workspace_build {
            permission_gate.with_auto_workspace_build_shared_prompt()
        } else if has_frontend_permission_prompt {
            permission_gate.with_approved_workspace_build_shared_prompt()
        } else {
            permission_gate.with_workspace_reads_only()
        };
    }
    let mut writers = TaskOutput::new(output, error, json);
    writeln!(
        writers.human(),
        "Approval policy: {}",
        execution_policy.approval.setting_value()
    )?;
    writeln!(
        writers.human(),
        "Sandbox mode: {}",
        execution_policy.sandbox.as_str()
    )?;
    writeln!(
        writers.human(),
        "Network policy: {}",
        execution_policy.network.as_str()
    )?;
    if full_access_selected {
        writeln!(
            writers.human(),
            "danger-full-access: explicitly selected by the host; direct host processes run without Rejentt sandbox, workspace boundary, or egress restriction"
        )?;
    }
    // All standalone and retained CLI/TUI/App Server admissions use the
    // same workspace identity-bound durable lifetime claim. A new standalone
    // task must not bypass another host's unresolved native effects.
    let standalone_lifetime = if standalone {
        use super::super::chat_session::StandaloneWorkspaceLifetime;
        #[cfg(test)]
        let lifetime = match host.private_lifetime_directory {
            Some(directory) => {
                StandaloneWorkspaceLifetime::acquire_at(session, task_id, directory, directory)
            }
            None => StandaloneWorkspaceLifetime::acquire(session, task_id),
        };
        #[cfg(not(test))]
        let lifetime = StandaloneWorkspaceLifetime::acquire(session, task_id);
        Some(lifetime?)
    } else {
        None
    };
    let turn_run = run_task_turns(
        session,
        reader,
        &mut writers,
        &mut permission_gate,
        TaskTurnOptions {
            task_id,
            goal: &goal,
            pending_chat_context,
            max_actions,
            verified,
            verify_files: &verify_files,
            checkpoint_out: checkpoint_out.as_deref(),
            activity_jsonl,
            stream_events_jsonl: stream_events_jsonl || json,
            stream_text_jsonl,
            task_start_event,
            task_outcome_events,
            task_history_events,
            history_start,
            model_usage_jsonl,
            frontend_progress: host.frontend_usage,
            frontend_answers: host.frontend_answers,
            usage_route: usage_route
                .as_ref()
                .map(|(provider, model)| (*provider, model.as_str())),
        },
        TaskTurnSources {
            turn_id,
            model_source: &mut model_source,
            task_decision_source: &mut task_decision_source,
            task_cancellation: task_cancellation.as_deref(),
            initial_selection: automatic_resolution
                .as_ref()
                .map(|resolution| resolution.selection.clone()),
        },
        #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
        network_owner.as_ref(),
    );
    if let Some(lifetime) = standalone_lifetime {
        lifetime.settle(session)?;
    }
    let TaskTurnRun {
        turn_id,
        turn_results,
        verified_report,
        paused_checkpoint,
        actions_taken,
        usage_delivery_error,
    } = turn_run?;

    let task_state = write_task_report(
        writers.human(),
        session,
        task_id,
        turn_id,
        TaskReport {
            turn_results: &turn_results,
            paused_checkpoint: paused_checkpoint.as_deref(),
            verified_report: verified_report.as_ref(),
            actions_taken,
            max_actions,
        },
    )?;
    let succeeded = task_state == TaskState::Succeeded;
    if succeeded {
        if let (Some(deliver), Some(crate::task_lifecycle::TurnOutcome::Success { result })) = (
            host.on_answer,
            turn_results.last().and_then(|turn| turn.outcome()),
        ) {
            deliver(session.id(), task_id, turn_id, result);
        }
    }
    let cancelled = task_state == TaskState::Cancelled;

    if fallback_task_id.is_some() && task_state != TaskState::Running {
        if let Some(paths) = user_settings_paths() {
            remove_task_routing_state(&paths, task_id).map_err(io::Error::other)?;
        }
    }

    let exit_code = if succeeded || paused_checkpoint.is_some() {
        0
    } else if cancelled {
        130
    } else {
        1
    };
    if let Some(cause) = usage_delivery_error {
        // The task has already finished or saved its pause. Preserve its
        // outcome for the opt-in frontend; do not hide legacy CLI I/O errors.
        if host.frontend_usage {
            return Err(io::Error::new(
                cause.kind(),
                super::FrontendDeliveryFailure { exit_code, cause },
            ));
        }
        return Err(cause);
    }
    Ok(exit_code)
}
