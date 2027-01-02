//! The `task` command entry points and host wiring.

mod options;
mod permissions;
mod report;
mod repository_context;
mod runner;
mod selection;
mod session;
mod turns;

#[cfg(test)]
use repository_context::read_repository_context_json;
#[cfg(test)]
use repository_context::RepositoryContextReadError;
use session::TaskSessionSetupError;

use super::config::ModelDefaults;
use super::help::usage_error;
use super::model_selection::configured_model_defaults;
#[path = "verified_task.rs"]
mod verified_task;
use crate::brain::{ModelDecisionSource, OLLAMA_ADDRESS};
use crate::task_lifecycle::{TaskCancellationBinding, TaskSession, TaskState, TurnState};
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

// Leave room for the action command and path beside a maximum-size file body.
const MAX_TASK_ACTION_LINE_BYTES: usize = super::MAX_FILE_SIZE + 4096;

pub(super) fn run_task(
    arguments: &[OsString],
    input: &mut dyn Read,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> io::Result<i32> {
    run_task_with_options(arguments, input, output, error, OLLAMA_ADDRESS, true)
}

/// Runs a task without reading the user configuration file, so unit tests stay
/// independent of the machine they run on.
#[cfg(test)]
pub(super) fn run_task_with_endpoint(
    arguments: &[OsString],
    input: &mut dyn Read,
    output: &mut dyn Write,
    error: &mut dyn Write,
    model_endpoint: SocketAddr,
) -> io::Result<i32> {
    run_task_with_options(arguments, input, output, error, model_endpoint, false)
}

pub(super) fn run_task_with_options(
    arguments: &[OsString],
    input: &mut dyn Read,
    output: &mut dyn Write,
    error: &mut dyn Write,
    model_endpoint: SocketAddr,
    use_config: bool,
) -> io::Result<i32> {
    run_task_with_selection_loader(
        arguments,
        input,
        output,
        error,
        model_endpoint,
        use_config,
        configured_model_defaults,
    )
}

fn run_task_with_selection_loader<F>(
    arguments: &[OsString],
    input: &mut dyn Read,
    output: &mut dyn Write,
    error: &mut dyn Write,
    model_endpoint: SocketAddr,
    use_config: bool,
    load_configured_selection: F,
) -> io::Result<i32>
where
    F: FnMut(
        &mut dyn Write,
    ) -> Result<
        Option<ModelDefaults>,
        super::model_selection::ConfiguredModelSelectionError,
    >,
{
    #[cfg(test)]
    let private_state = (!use_config).then(crate::test_support::TempDir::new);
    runner::run_task_impl(
        arguments,
        input,
        output,
        error,
        model_endpoint,
        TaskHost {
            use_config,
            #[cfg(test)]
            private_lifetime_directory: private_state.as_ref().map(|state| state.path()),
            workspace_reads_only: false,
            #[cfg(feature = "interactive-host")]
            reasoning: None,
            auto_workspace_build: false,
            workspace_build_prompt: None,
            question_prompt: None,
            pinned_session: None,
            retained_chat: None,
            pinned_setup_source: None,
            bind_cancellation: None,
            on_answer: None,
            frontend_usage: false,
            frontend_answers: false,
        },
        load_configured_selection,
    )
}

type BindCancellation<'a> = dyn Fn(TaskCancellationBinding) -> io::Result<()> + 'a;
type DeliverAnswer<'a> = dyn Fn(uuid::Uuid, uuid::Uuid, uuid::Uuid, &str) + 'a;

// Preserve the actual task result when only frontend presentation failed.
// Legacy CLI invocations still surface their ordinary I/O error.
#[derive(Debug)]
pub(super) struct FrontendDeliveryFailure {
    pub(super) exit_code: i32,
    pub(super) cause: io::Error,
}

impl std::fmt::Display for FrontendDeliveryFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "frontend event delivery failed after task exit {}: {}",
            self.exit_code, self.cause
        )
    }
}

impl std::error::Error for FrontendDeliveryFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

type OnChatAdmission<'a> = dyn Fn(&super::ChatSession, &ModelDecisionSource) + 'a;
pub(super) struct RetainedChat<'a> {
    pub(super) chat: &'a mut super::ChatSession,
    pub(super) route: &'a crate::frontend::session_model::SessionModelRoute,
    pub(super) plan_mode: bool,
    pub(super) report_process_settlement: bool,
    pub(super) owner_tool_output: bool,
    pub(super) allow_background: bool,
    pub(super) cancelled: &'a dyn Fn() -> bool,
    pub(super) report: &'a std::cell::RefCell<Option<super::ChatContextReport>>,
    pub(super) on_admission: &'a OnChatAdmission<'a>,
}

struct PendingChatContext<'a> {
    context: super::chat_context::ChatContext,
    model_goal: String,
    report_process_settlement: bool,
    owner_tool_output: bool,
    path: std::path::PathBuf,
    cancelled: &'a dyn Fn() -> bool,
    report: &'a std::cell::RefCell<Option<super::ChatContextReport>>,
}

pub(super) const ANSWER_LIMIT: usize = 4096;

pub(super) fn answer_chars(result: &str) -> impl Iterator<Item = char> + '_ {
    result.chars().filter(|ch| {
        !ch.is_control() && !matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            || *ch == '\n'
    })
}

struct TaskHost<'a, 'approval, 'question> {
    use_config: bool,
    #[cfg(test)]
    private_lifetime_directory: Option<&'a std::path::Path>,
    workspace_reads_only: bool,
    auto_workspace_build: bool,
    #[cfg(feature = "interactive-host")]
    reasoning: Option<bool>,
    workspace_build_prompt:
        Option<&'approval mut crate::harness::execution::PermissionPrompt<'approval>>,
    question_prompt:
        Option<&'question mut crate::harness::execution::AgentQuestionPrompt<'question>>,
    pinned_session: Option<TaskSession>,
    retained_chat: Option<RetainedChat<'a>>,
    pinned_setup_source: Option<ModelDecisionSource>,
    bind_cancellation: Option<&'a BindCancellation<'a>>,
    on_answer: Option<&'a DeliverAnswer<'a>>,
    frontend_usage: bool,
    frontend_answers: bool,
}

pub(super) fn run_pinned_setup_probe(
    arguments: &[OsString],
    input: &mut dyn Read,
    output: &mut dyn Write,
    error: &mut dyn Write,
    source: ModelDecisionSource,
) -> io::Result<i32> {
    runner::run_task_impl(
        arguments,
        input,
        output,
        error,
        OLLAMA_ADDRESS,
        TaskHost {
            use_config: false,
            #[cfg(test)]
            private_lifetime_directory: None,
            workspace_reads_only: true,
            #[cfg(feature = "interactive-host")]
            reasoning: None,
            auto_workspace_build: false,
            workspace_build_prompt: None,
            question_prompt: None,
            pinned_session: None,
            retained_chat: None,
            pinned_setup_source: Some(source),
            bind_cancellation: None,
            on_answer: None,
            frontend_usage: false,
            frontend_answers: false,
        },
        |_| Ok(None),
    )
}

pub(super) fn run_pinned_local_task(
    arguments: &[OsString],
    input: &mut dyn Read,
    output: &mut dyn Write,
    session: TaskSession,
    bind_cancellation: &BindCancellation<'_>,
    workspace_reads_only: bool,
) -> io::Result<i32> {
    runner::run_task_impl(
        arguments,
        input,
        output,
        &mut io::sink(),
        OLLAMA_ADDRESS,
        TaskHost {
            use_config: false,
            #[cfg(test)]
            private_lifetime_directory: None,
            workspace_reads_only,
            #[cfg(feature = "interactive-host")]
            reasoning: None,
            auto_workspace_build: false,
            workspace_build_prompt: None,
            question_prompt: None,
            pinned_session: Some(session),
            retained_chat: None,
            pinned_setup_source: None,
            bind_cancellation: Some(bind_cancellation),
            on_answer: None,
            frontend_usage: false,
            frontend_answers: false,
        },
        |_| Ok(None),
    )
}

pub(super) struct PinnedFrontendOptions<'a> {
    pub(super) frontend_usage: bool,
    pub(super) frontend_answers: bool,
    pub(super) profile_source: Option<ModelDecisionSource>,
    #[cfg(feature = "interactive-host")]
    pub(super) reasoning: Option<bool>,
    pub(super) workspace_reads_only: bool,
    pub(super) workspace_build_prompt:
        Option<&'a mut crate::harness::execution::PermissionPrompt<'a>>,
}

pub(super) fn run_pinned_frontend_task_with_build_prompt<'a>(
    arguments: &[OsString],
    output: &mut dyn Write,
    session: TaskSession,
    bind_cancellation: &'a BindCancellation<'a>,
    on_answer: &'a DeliverAnswer<'a>,
    options: PinnedFrontendOptions<'a>,
) -> io::Result<i32> {
    runner::run_task_impl(
        arguments,
        &mut io::empty(),
        output,
        &mut io::sink(),
        OLLAMA_ADDRESS,
        TaskHost {
            use_config: true,
            #[cfg(test)]
            private_lifetime_directory: None,
            workspace_reads_only: options.workspace_reads_only,
            auto_workspace_build: false,
            #[cfg(feature = "interactive-host")]
            reasoning: options.reasoning,
            workspace_build_prompt: options.workspace_build_prompt,
            question_prompt: None,
            pinned_session: Some(session),
            retained_chat: None,
            pinned_setup_source: options.profile_source,
            bind_cancellation: Some(bind_cancellation),
            on_answer: Some(on_answer),
            frontend_usage: options.frontend_usage,
            frontend_answers: options.frontend_answers,
        },
        |_| Ok(None),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_pinned_frontend_task_in_chat<'a, 'approval, 'question>(
    arguments: &[OsString],
    output: &mut dyn Write,
    retained: RetainedChat<'a>,
    bind_cancellation: &'a BindCancellation<'a>,
    on_answer: &'a DeliverAnswer<'a>,
    workspace_reads_only: bool,
    workspace_build_prompt: Option<
        &'approval mut crate::harness::execution::PermissionPrompt<'approval>,
    >,
    question_prompt: Option<
        &'question mut crate::harness::execution::AgentQuestionPrompt<'question>,
    >,
    profile_source: Option<ModelDecisionSource>,
    reasoning: Option<bool>,
    frontend_answers: bool,
) -> io::Result<i32> {
    #[cfg(not(feature = "interactive-host"))]
    let _ = reasoning;
    runner::run_task_impl(
        arguments,
        &mut io::empty(),
        output,
        &mut io::sink(),
        OLLAMA_ADDRESS,
        TaskHost {
            use_config: true,
            #[cfg(test)]
            private_lifetime_directory: None,
            workspace_reads_only,
            pinned_session: None,
            workspace_build_prompt,
            question_prompt,
            #[cfg(feature = "interactive-host")]
            reasoning,
            auto_workspace_build: false,
            retained_chat: Some(retained),
            pinned_setup_source: profile_source,
            bind_cancellation: Some(bind_cancellation),
            on_answer: Some(on_answer),
            frontend_usage: true,
            frontend_answers,
        },
        |_| Ok(None),
    )
}

fn report_task_session_setup_error(
    cause: TaskSessionSetupError,
    cursor_errors_json: bool,
    error: &mut dyn Write,
) -> io::Result<i32> {
    match cause {
        TaskSessionSetupError::Usage(message) => usage_error(error, Some("task"), &message),
        TaskSessionSetupError::HistoryCursor(code) if cursor_errors_json => {
            super::task_history::write_cursor_error_json(error, code)
        }
        TaskSessionSetupError::HistoryCursor(_) => usage_error(
            error,
            Some("task"),
            "history cursor is invalid or expired for this saved checkpoint; retry without --task-history-after to rebuild",
        ),
        TaskSessionSetupError::Io(cause) => Err(cause),
    }
}

fn stream_text_preflight_error(
    requested: bool,
    verified: bool,
    automatic_fallback: bool,
    supports_text_deltas: Option<bool>,
) -> Option<&'static str> {
    if !requested {
        return None;
    }
    if verified {
        return Some("--stream-text-jsonl is not supported with --verified");
    }
    if automatic_fallback {
        return Some("--stream-text-jsonl is not supported with automatic fallback");
    }
    match supports_text_deltas {
        Some(true) => None,
        Some(false) => Some("selected provider does not support --stream-text-jsonl"),
        None => Some("--stream-text-jsonl requires a model-backed task with a supported provider"),
    }
}

struct TaskCancellationSignal {
    registrations: Vec<signal_hook::SigId>,
    stop_listener: Option<Arc<AtomicBool>>,
    listener: Option<JoinHandle<()>>,
}

impl TaskCancellationSignal {
    fn register_request(request: TaskCancellationBinding) -> io::Result<Self> {
        Self::register_request_for(signal_hook::consts::SIGINT, request, false)
    }

    fn register_request_with_conditional_shutdown(
        request: TaskCancellationBinding,
    ) -> io::Result<Self> {
        Self::register_request_for(signal_hook::consts::SIGINT, request, true)
    }

    fn register_request_for(
        signal: i32,
        request: TaskCancellationBinding,
        conditional_shutdown: bool,
    ) -> io::Result<Self> {
        let pending = Arc::clone(&request.signal_pending);
        let cancellation = Arc::clone(&request.flag);
        let signal_seen = Arc::new(AtomicBool::new(false));
        let mut registrations = Vec::new();
        let shutdown_seen = conditional_shutdown.then(|| Arc::new(AtomicBool::new(false)));
        if let Some(shutdown_seen) = &shutdown_seen {
            registrations.push(signal_hook::flag::register_conditional_shutdown(
                signal,
                130,
                Arc::clone(shutdown_seen),
            )?);
        }

        // The dispatcher consumes `signal_seen`, so the conditional shutdown needs a
        // separate flag that stays armed after the first signal. Register the shutdown
        // action first so it observes the flag before the same signal arms it.
        let mut flags = vec![Arc::clone(&signal_seen)];
        if let Some(shutdown_seen) = shutdown_seen {
            flags.push(shutdown_seen);
        }
        for flag in flags {
            match signal_hook::flag::register(signal, flag) {
                Ok(registration) => registrations.push(registration),
                Err(cause) => {
                    for registration in registrations {
                        signal_hook::low_level::unregister(registration);
                    }
                    return Err(cause);
                }
            }
        }

        let stop_listener = Arc::new(AtomicBool::new(false));
        let listener_signal_seen = Arc::clone(&signal_seen);
        let listener_pending = Arc::clone(&pending);
        let listener_cancellation = Arc::clone(&cancellation);
        let listener_stop = Arc::clone(&stop_listener);
        let listener = match thread::Builder::new()
            .name("task-cancellation-dispatch".into())
            .spawn(move || {
                while !listener_stop.load(Ordering::SeqCst) {
                    if listener_signal_seen.swap(false, Ordering::SeqCst) {
                        listener_pending.store(true, Ordering::SeqCst);
                        if !listener_cancellation.load(Ordering::SeqCst) {
                            request.request();
                        }
                    } else {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            }) {
            Ok(listener) => listener,
            Err(cause) => {
                for registration in registrations {
                    signal_hook::low_level::unregister(registration);
                }
                return Err(cause);
            }
        };
        Ok(Self {
            registrations,
            stop_listener: Some(stop_listener),
            listener: Some(listener),
        })
    }
}

impl Drop for TaskCancellationSignal {
    fn drop(&mut self) {
        if let Some(stop_listener) = self.stop_listener.take() {
            stop_listener.store(true, Ordering::SeqCst);
        }
        if let Some(listener) = self.listener.take() {
            let _ = listener.join();
        }
        for registration in self.registrations.drain(..) {
            signal_hook::low_level::unregister(registration);
        }
    }
}

pub(super) fn snapshot_task_and_turn_state(
    session: &TaskSession,
    task_id: uuid::Uuid,
    turn_id: uuid::Uuid,
) -> io::Result<(TaskState, TurnState)> {
    let snapshot = session.snapshot();
    let task = snapshot
        .tasks()
        .iter()
        .find(|task| task.id() == task_id)
        .ok_or_else(|| io::Error::other("task was not found in its snapshot"))?;
    let turn = task
        .turns()
        .iter()
        .find(|turn| turn.id() == turn_id)
        .ok_or_else(|| io::Error::other("turn was not found in its task snapshot"))?;

    Ok((task.state(), turn.state()))
}

#[cfg(test)]
#[path = "task_tests.rs"]
mod tests;

#[cfg(test)]
mod task_routing_state_error_tests {
    use super::super::fallback_runtime::CliFallbackRuntimeError;
    use super::super::help::usage_error;
    use super::super::settings::UserSettingsPaths;
    use super::super::task_routing_state::{
        has_task_routing_state, remove_task_routing_state, TaskRoutingStateError,
    };
    use crate::test_support::TempDir;
    use std::error::Error;
    use std::fs;
    use std::io;
    use uuid::Uuid;

    fn paths(directory: &TempDir) -> UserSettingsPaths {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }

        UserSettingsPaths {
            model: directory.path().join("config.toml"),
            credentials: directory.path().join("credentials.json"),
            permission_mode: directory.path().join("permission-mode"),
            provider_profiles: directory.path().join("provider-profiles.json"),
            model_evidence: directory.path().join("model-evidence.json"),
            model_evidence_key: directory.path().join("model-evidence.key"),
            offline_process: directory.path().join("offline-process.json"),
        }
    }

    #[test]
    fn state_presence_and_removal_keep_typed_sources_through_io_errors() {
        let directory = TempDir::new();
        let paths = paths(&directory);
        let task_id = Uuid::new_v4();
        let corrupt_path = paths
            .model
            .with_file_name(format!("task-routing-{task_id}.json"));
        fs::write(&corrupt_path, b"{").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&corrupt_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let presence_error = has_task_routing_state(&paths, task_id)
            .map_err(io::Error::other)
            .unwrap_err();
        let state_error = presence_error
            .get_ref()
            .and_then(|source| source.downcast_ref::<TaskRoutingStateError>())
            .expect("io error preserves the typed presence cause");
        assert!(matches!(
            state_error,
            TaskRoutingStateError::InvalidFormat(_)
        ));
        assert_eq!(
            state_error.to_string(),
            "task routing state is invalid or unsupported"
        );
        assert!(state_error.source().is_some());

        let removal_id = Uuid::new_v4();
        let removal_path = paths
            .model
            .with_file_name(format!("task-routing-{removal_id}.json"));
        fs::create_dir(&removal_path).unwrap();
        let removal_error = remove_task_routing_state(&paths, removal_id)
            .map_err(io::Error::other)
            .unwrap_err();
        let state_error = removal_error
            .get_ref()
            .and_then(|source| source.downcast_ref::<TaskRoutingStateError>())
            .expect("io error preserves the typed removal cause");
        assert!(matches!(
            state_error,
            TaskRoutingStateError::Io {
                action: super::super::task_routing_state::TaskRoutingStateIoAction::Remove,
                ..
            }
        ));
        assert!(state_error.source().is_some());
    }

    #[test]
    fn fallback_runtime_error_keeps_the_existing_cli_diagnostic() {
        let parse_error = serde_json::from_slice::<serde_json::Value>(b"{").unwrap_err();
        let runtime_error = CliFallbackRuntimeError::TaskRoutingState(
            TaskRoutingStateError::InvalidFormat(parse_error),
        );
        let message = runtime_error.to_string();
        let mut output = Vec::new();
        assert_eq!(usage_error(&mut output, Some("task"), &message).unwrap(), 2);
        let output = String::from_utf8(output).unwrap();
        assert!(
            output.ends_with("rejentt task: error: task routing state is invalid or unsupported\n")
        );
        assert!(!output.contains("EOF while parsing"));
    }
}
