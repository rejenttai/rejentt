use crate::tools::{create_text_file, list_directory, read_text_file, CliError};
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};

mod chat_context;
pub use self::chat_context::ChatContextReport;
mod chat_session;
pub use self::chat_session::{
    ChatBackgroundProcess, ChatBackgroundSettlement, ChatConnectionRefused,
    ChatProcessCleanupPending, ChatSession, ChatSessionList, ChatSessionSummary,
};
mod checkpoint_files;
mod config;
pub(crate) use self::config::{ModelDefaults, RoutingMode};
mod context;
#[cfg(all(test, target_os = "linux"))]
mod context_transport_tests;
mod credential_vault;
mod fallback_runtime;
mod help;
mod model_catalog;
mod model_evidence;
pub(crate) mod model_routing;
mod model_selection;
mod models;
mod outcome;
mod provider_profiles;
mod providers;
mod settings;
mod setup;
#[cfg(feature = "interactive-host")]
pub use setup::first_connection::{FirstConnection, FirstConnectionChoice, FirstConnectionSave};
#[cfg(feature = "interactive-host")]
pub use setup::PendingCatalogProfile;
mod setup_probe;
mod task;
mod task_args;
mod task_history;
mod thread_title;
pub use self::thread_title::{GeneratedThreadTitle, ThreadTitleJob};
mod session_host;
#[cfg(feature = "interactive-host")]
mod tui_reasoning;
#[cfg(feature = "app-server")]
pub use self::session_host::run_chat_session_owner_presentation_events;
pub use self::session_host::{
    prepare_tui_full_access_authorization, run_chat_session_access_message_events,
    run_chat_session_background_message_events, run_chat_session_message_events,
    run_tui_local_model_read_only, run_tui_local_read, run_tui_local_read_cancellable,
    run_tui_session_message_events, run_tui_session_message_turn,
    run_tui_session_streaming_message_events, run_tui_session_turn,
    run_tui_work_mode_message_events, session_approval_default, tui_full_access_supported,
    ChatMessageTurn, FinalMessage, LocalReadCancellation, LocalReadWorkspace, MessageTurn,
    SessionTurn, TuiActionApproval, TuiAgentQuestionPrompt, TuiApprovalMode, TuiBuildApproval,
    TuiChatMessageTurn, TuiFinalMessage, TuiFullAccessAuthorization, TuiFullAccessSession,
    TuiGranularApprovals, TuiMessageTurn, TuiNetworkScope, TuiSandboxScope, TuiSessionTurn,
    TuiTurnAccess, TuiWorkMode, TuiWorkModeState, TuiWorkspacePermission,
};
#[cfg(feature = "interactive-host")]
pub use self::session_host::{
    run_retained_tui_streaming_message_events,
    run_retained_tui_streaming_message_events_with_question, run_session_input_events,
};
#[cfg(feature = "interactive-host")]
pub use self::session_host::{
    run_tui_access_message_events, run_tui_access_message_events_with_full_access,
    run_tui_access_streaming_message_events, run_tui_work_mode_message_events_with_reasoning,
};
#[cfg(feature = "interactive-host")]
pub use self::tui_reasoning::{
    tui_reasoning_options, TuiReasoning, TuiReasoningState, TuiReasoningTurn,
};
mod task_routing_state;
use self::help::{
    contains_help_before_terminator, starts_with_option, unrecognized_arguments, usage_error,
    write_list_help, write_root_help, write_show_help, write_write_help,
};
#[cfg(test)]
use self::model_selection::prepare_model_source;
use self::task::run_task;
#[cfg(test)]
use self::task::{run_task_with_endpoint, snapshot_task_and_turn_state};

const MAX_FILE_SIZE: usize = 1024 * 1024;

/// Inspects one explicitly selected checkpoint in the current workspace.
///
/// This local host adapter reads a bounded regular file and returns only saved
/// identity and state. It neither loads an executable session nor resumes it.
#[cfg(feature = "interactive-host")]
pub fn inspect_local_saved_task(
    path: &std::path::Path,
) -> io::Result<crate::frontend::FrontendSavedTask> {
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "saved checkpoint inspection is available only on Linux and macOS",
        ))
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use crate::frontend::{
            FrontendProtocol, FRONTEND_PROTOCOL_VERSION, TASK_SNAPSHOT_CAPABILITY,
        };
        let protocol = FrontendProtocol::negotiate(
            FRONTEND_PROTOCOL_VERSION,
            &[TASK_SNAPSHOT_CAPABILITY],
            &[],
        )
        .map_err(io::Error::other)?;
        let bytes = checkpoint_files::read_regular_task_checkpoint(path).map_err(|error| {
            io::Error::new(
                error.kind(),
                "could not read a bounded regular checkpoint file",
            )
        })?;
        protocol
            .inspect_saved_task(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

/// Prints the renderer-independent, read-only saved-task summary.
#[cfg(feature = "interactive-host")]
pub fn write_saved_task_inspection(
    path: &std::path::Path,
    output: &mut dyn Write,
) -> io::Result<()> {
    let saved = inspect_local_saved_task(path)?;
    writeln!(output, "Session ID: {}", saved.session_id)?;
    writeln!(output, "Task ID: {}", saved.task_id)?;
    writeln!(
        output,
        "Recorded state: {} (saved; not resumed)",
        saved.state
    )?;
    output.flush()
}

/// Reads ordinary user connection readiness for a local model picker.
/// Returns descriptive model candidates only; never returns credentials,
/// recovers a credential transaction, probes a provider, or selects a route.
#[cfg(feature = "interactive-host")]
pub fn configured_model_groups_for_current_user(
) -> io::Result<Vec<crate::frontend::configured_models::ConfiguredModelGroup<'static>>> {
    match model_routing::ModelRoutingService::for_current_user() {
        Some(service) => service.configured_model_groups(),
        None => Ok(Vec::new()),
    }
}

/// Native session picker with catalog-linked, configured profile routes.
pub fn configured_session_model_groups_for_current_user(
) -> io::Result<Vec<crate::frontend::configured_models::SessionModelGroup<'static>>> {
    match model_routing::ModelRoutingService::for_current_user() {
        Some(service) => service.session_model_groups(),
        None => Ok(Vec::new()),
    }
}

/// Bind the trusted local App Server startup model selection. Built-in routes
/// use existing provider/model validation; custom routes require the exact
/// configured profile and its host-issued binding, never a wire-supplied endpoint.
#[cfg(feature = "app-server")]
pub fn bind_app_server_model_route(
    provider: String,
    model: String,
) -> io::Result<crate::frontend::session_model::SessionModelRoute> {
    use crate::frontend::session_model::SessionModelRoute;
    let connection_binding = if crate::brain::ModelProvider::parse(&provider).is_some() {
        let route = SessionModelRoute {
            provider,
            model,
            connection_binding: None,
        };
        // For built-ins this performs existing route validation without
        // constructing a provider source or contacting it.
        session_host::prepare_session_route_source(&route, false)?;
        return Ok(route);
    } else {
        let groups = configured_session_model_groups_for_current_user()?;
        let binding = groups
            .into_iter()
            .find(|group| {
                group.provider_id == provider && group.models.iter().any(|entry| entry.id == model)
            })
            .and_then(|group| group.connection_binding)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected a configured session profile and model",
                )
            })?;
        Some(binding)
    };
    Ok(SessionModelRoute {
        provider,
        model,
        connection_binding,
    })
}

/// Read the same non-secret model preference as a fresh CLI task without
/// resolving automatic routing or contacting a provider.
pub fn session_model_default() -> io::Result<crate::frontend::session_model::SessionModelDefault> {
    use crate::frontend::session_model::{SessionModelDefault, SessionModelRoute};

    match model_selection::configured_model_defaults(&mut io::sink()).map_err(io::Error::other)? {
        None => Ok(SessionModelDefault::Unconfigured),
        Some(defaults) if defaults.routing_mode == config::RoutingMode::Automatic => {
            Ok(SessionModelDefault::Automatic)
        }
        Some(defaults) => {
            let provider = defaults.provider.unwrap_or_else(|| "ollama".to_owned());
            // A saved preference is ID-only. Bind a custom default once at
            // session startup, using the same trusted snapshot as /model.
            let connection_binding = if crate::brain::ModelProvider::parse(&provider).is_some() {
                None
            } else {
                let Ok(groups) = configured_session_model_groups_for_current_user() else {
                    return Ok(SessionModelDefault::Unconfigured);
                };
                let Some(binding) = groups
                    .into_iter()
                    .find(|group| {
                        group.provider_id == provider
                            && group.models.iter().any(|row| row.id == defaults.model)
                    })
                    .and_then(|group| group.connection_binding)
                else {
                    return Ok(SessionModelDefault::Unconfigured);
                };
                Some(binding)
            };
            Ok(SessionModelDefault::Manual(SessionModelRoute {
                provider,
                model: defaults.model,
                connection_binding,
            }))
        }
    }
}

/// Runs Rejentt using the process arguments and standard streams.
pub fn run() -> i32 {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();
    match run_with(
        &args,
        &mut stdin.lock(),
        &mut stdout.lock(),
        &mut stderr.lock(),
    ) {
        Ok(code) => code,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "rejentt: error: {error}");
            1
        }
    }
}

fn run_with(
    args: &[OsString],
    input: &mut dyn Read,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> io::Result<i32> {
    let Some(command) = args.first() else {
        return usage_error(error, None, "a command is required");
    };
    let Some(command_name) = command.to_str() else {
        return usage_error(error, None, "invalid command");
    };

    if command_name == "-h" || command_name == "--help" {
        write_root_help(output)?;
        return Ok(0);
    }

    let arguments = &args[1..];
    if command_name == "--version" {
        if !arguments.is_empty() {
            return usage_error(error, None, &unrecognized_arguments(arguments, 0));
        }
        writeln!(output, "rejentt {}", env!("CARGO_PKG_VERSION"))?;
        return Ok(0);
    }

    match command_name {
        "show" => run_show(arguments, output, error),
        "list" => run_list(arguments, output, error),
        "write" => run_write(arguments, input, output, error),
        "task" => run_task(arguments, input, output, error),
        "task-history" => task_history::run(arguments, output, error),
        "models" => models::run(arguments, output, error),
        "providers" => providers::run(arguments, output, error),
        "context" => context::run(arguments, output, error),
        "setup" => setup::run(arguments, input, output, error),
        _ if command_name.starts_with('-') => usage_error(
            error,
            None,
            &format!("unrecognized arguments: {command_name}"),
        ),
        _ => usage_error(
            error,
            None,
            &format!(
                "invalid choice: '{command_name}' (choose from 'show', 'list', 'write', 'task', 'task-history', 'models', 'providers', 'context', 'setup')"
            ),
        ),
    }
}

fn run_show(
    arguments: &[OsString],
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> io::Result<i32> {
    if contains_help_before_terminator(arguments) {
        write_show_help(output)?;
        return Ok(0);
    }
    let mut positional = arguments;
    let options_ended = positional.first().is_some_and(|argument| argument == "--");
    if options_ended {
        positional = &positional[1..];
    }
    let Some(path) = positional.first() else {
        return usage_error(
            error,
            Some("show"),
            "the following arguments are required: path",
        );
    };
    if (!options_ended && starts_with_option(path)) || positional.len() > 1 {
        let unrecognized = if !options_ended && starts_with_option(path) {
            unrecognized_arguments(positional, 0)
        } else {
            unrecognized_arguments(positional, 1)
        };
        return usage_error(error, Some("show"), &unrecognized);
    }
    match read_text_file(path.as_os_str()) {
        Ok(contents) => {
            output.write_all(contents.as_bytes())?;
            Ok(0)
        }
        Err(cause) => usage_error(error, Some("show"), cause.message()),
    }
}

fn run_list(
    arguments: &[OsString],
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> io::Result<i32> {
    if contains_help_before_terminator(arguments) {
        write_list_help(output)?;
        return Ok(0);
    }
    let mut positional = arguments;
    if positional.first().is_some_and(|argument| argument == "--") {
        positional = &positional[1..];
    } else if positional
        .first()
        .is_some_and(|argument| starts_with_option(argument))
    {
        return usage_error(error, Some("list"), &unrecognized_arguments(positional, 0));
    }
    if positional.len() > 1 {
        return usage_error(error, Some("list"), &unrecognized_arguments(positional, 1));
    }
    let path = positional
        .first()
        .map_or_else(|| OsStr::new("."), OsString::as_os_str);
    match list_directory(path) {
        Ok(entries) => {
            for line in entries {
                writeln!(output, "{line}")?;
            }
            Ok(0)
        }
        Err(cause) => usage_error(error, Some("list"), cause.message()),
    }
}

fn run_write(
    arguments: &[OsString],
    input: &mut dyn Read,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> io::Result<i32> {
    let mut position = 0;
    let mut from_stdin = false;
    let mut options_ended = false;
    while let Some(argument) = arguments.get(position) {
        if !options_ended {
            if argument == "-h" || argument == "--help" {
                write_write_help(output)?;
                return Ok(0);
            }
            if argument == "--stdin" {
                from_stdin = true;
                position += 1;
                continue;
            }
            if argument == "--" {
                options_ended = true;
                position += 1;
                continue;
            }
            if starts_with_option(argument) {
                return usage_error(
                    error,
                    Some("write"),
                    &unrecognized_arguments(arguments, position),
                );
            }
        }
        break;
    }

    let Some(path) = arguments.get(position) else {
        return usage_error(
            error,
            Some("write"),
            "the following arguments are required: path",
        );
    };
    position += 1;
    let trailing = &arguments[position..];

    let text = if from_stdin {
        if !trailing.is_empty() {
            return usage_error(
                error,
                Some("write"),
                "extra text is not allowed with --stdin",
            );
        }
        let mut bytes = Vec::with_capacity(MAX_FILE_SIZE + 1);
        input
            .take(MAX_FILE_SIZE as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FILE_SIZE {
            return usage_error(error, Some("write"), "stdin exceeds 1 MiB");
        }
        match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => return usage_error(error, Some("write"), "stdin is not valid UTF-8"),
        }
    } else {
        if trailing.is_empty() {
            return usage_error(error, Some("write"), "text is required");
        }
        let mut words = Vec::with_capacity(trailing.len());
        for word in trailing {
            let Some(word) = word.to_str() else {
                return usage_error(error, Some("write"), "text is not valid UTF-8");
            };
            words.push(word);
        }
        words.join(" ")
    };

    match create_text_file(path.as_os_str(), &text) {
        Ok(()) => Ok(0),
        Err(cause) => usage_error(error, Some("write"), write_error_message(&cause)),
    }
}

fn write_error_message(cause: &CliError) -> &str {
    match cause {
        CliError::PlatformUnavailable => {
            "workspace file creation is unavailable on this platform or filesystem"
        }
        error => error.message(),
    }
}

#[cfg(test)]
mod tests {
    use super::{run_with, write_error_message};
    use crate::tools::CliError;
    use std::ffi::OsString;
    use std::io::{Cursor, Read};

    struct CountingReader {
        input: Cursor<Vec<u8>>,
        bytes_read: usize,
    }

    impl Read for CountingReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let bytes_read = self.input.read(buffer)?;
            self.bytes_read += bytes_read;
            Ok(bytes_read)
        }
    }

    #[test]
    fn write_help_is_printed_to_stdout() {
        let args = [OsString::from("write"), OsString::from("--help")];
        let mut input = Cursor::new(Vec::<u8>::new());
        let mut output = Vec::new();
        let mut error = Vec::new();
        assert_eq!(
            run_with(&args, &mut input, &mut output, &mut error).unwrap(),
            0
        );
        assert!(String::from_utf8(output)
            .unwrap()
            .contains("usage: rejentt write"));
        assert!(error.is_empty());
    }

    #[test]
    fn write_platform_error_only_disables_file_creation() {
        assert_eq!(
            write_error_message(&CliError::PlatformUnavailable),
            "workspace file creation is unavailable on this platform or filesystem"
        );
    }

    #[test]
    fn oversized_task_line_stops_reading_without_buffering_the_rest() {
        const MAX_TASK_ACTION_LINE_BYTES: usize = 1024 * 1024 + 4096;

        let mut bytes = b"list . ".to_vec();
        bytes.extend(std::iter::repeat_n(b' ', MAX_TASK_ACTION_LINE_BYTES * 4));
        bytes.push(b'\n');
        let input_len = bytes.len();
        let mut input = CountingReader {
            input: Cursor::new(bytes),
            bytes_read: 0,
        };
        let args = [
            OsString::from("task"),
            OsString::from("--goal"),
            OsString::from("Inspect files"),
            OsString::from("--max-actions"),
            OsString::from("2"),
        ];
        let mut output = Vec::new();
        let mut error = Vec::new();

        let code = run_with(&args, &mut input, &mut output, &mut error).unwrap();

        assert_eq!(code, 1);
        assert!(input.bytes_read < input_len);
        assert!(String::from_utf8(output)
            .unwrap()
            .contains("action line exceeds limit of 1052672 bytes"));
    }
}

#[cfg(test)]
mod model_tests;
