use super::super::errors::ModelError;
use super::super::limits::{MAX_READ_RANGE_LINES, MAX_SEARCH_QUERY_BYTES};
use super::super::tool_set::AdvertisedToolNames;
use super::{checked_arguments, path_argument, positive_integer, string_argument};
use crate::contracts::goal_turn::{
    AgentQuestionRequest, WorkspaceAction, MAX_AGENT_QUESTION_BYTES, MAX_AGENT_QUESTION_OPTIONS,
    MAX_AGENT_QUESTION_OPTION_BYTES,
};
use crate::tools::MAX_PATCH_BYTES;
use serde_json::Value;

fn is_question_display_control(character: char) -> bool {
    matches!(
        character,
        '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

pub(crate) fn action_from_call(
    name: &str,
    arguments: &Value,
    advertised_tools: &AdvertisedToolNames,
) -> Result<WorkspaceAction, ModelError> {
    if !advertised_tools.contains(name) {
        return Err(ModelError::InvalidToolCall("tool was not advertised"));
    }

    match name {
        "git_status" => {
            checked_arguments(arguments, &[], &[])?;
            Ok(WorkspaceAction::GitStatus)
        }
        "offline_cargo_test" => {
            let arguments = checked_arguments(arguments, &["test_filter"], &[])?;
            let test_filter = arguments
                .get("test_filter")
                .map(|_| string_argument(arguments, "test_filter"))
                .transpose()?;
            crate::tools::process::validate_test_filter(test_filter)
                .map_err(ModelError::InvalidArguments)?;
            Ok(WorkspaceAction::OfflineCargoTest {
                test_filter: test_filter.map(str::to_owned),
            })
        }
        "offline_read_only_exec"
        | "isolated_loopback_read_only_exec"
        | "managed_connect_read_only_exec" => {
            let (required, optional): (&[&str], &[&str]) =
                if name == "managed_connect_read_only_exec" {
                    (
                        &[
                            "executable",
                            "argv",
                            "working_directory",
                            "hostname",
                            "port",
                        ],
                        &[],
                    )
                } else {
                    (&["executable", "argv", "working_directory"], &[])
                };
            let arguments = checked_arguments(arguments, required, optional)?;
            let executable = match string_argument(arguments, "executable")? {
                "cargo" => crate::tools::process::SandboxExecutable::Cargo,
                "rustc" => crate::tools::process::SandboxExecutable::Rustc,
                _ => {
                    return Err(ModelError::InvalidArguments(
                        "executable must be cargo or rustc",
                    ));
                }
            };
            let argv = arguments
                .get("argv")
                .and_then(Value::as_array)
                .filter(|argv| {
                    !argv.is_empty()
                        && argv.len()
                            <= rejentt_sandbox::runner_contract::MAX_READ_ONLY_EXEC_ARGUMENTS
                })
                .ok_or(ModelError::InvalidArguments(
                    "argv must contain 1 to 32 strings",
                ))?;
            let mut argument_bytes = 0_usize;
            let mut checked_argv = Vec::with_capacity(argv.len());
            for argument in argv {
                let argument = argument
                    .as_str()
                    .filter(|argument| {
                        !argument.is_empty()
                            && argument.len()
                                <= rejentt_sandbox::runner_contract::MAX_READ_ONLY_EXEC_ARGUMENT_BYTES
                            && !argument.chars().any(char::is_control)
                    })
                    .ok_or(ModelError::InvalidArguments(
                        "argv items must be nonempty bounded strings without control characters",
                    ))?;
                argument_bytes = argument_bytes
                    .checked_add(argument.len())
                    .filter(|bytes| {
                        *bytes
                            <= rejentt_sandbox::runner_contract::MAX_READ_ONLY_EXEC_ARGUMENT_TOTAL_BYTES
                    })
                    .ok_or(ModelError::InvalidArguments(
                        "argv exceeds the total byte limit",
                    ))?;
                checked_argv.push(argument.to_owned());
            }
            let working_directory = string_argument(arguments, "working_directory")?;
            let request = if name == "managed_connect_read_only_exec" {
                let port = arguments
                    .get("port")
                    .and_then(Value::as_u64)
                    .and_then(|port| u16::try_from(port).ok())
                    .filter(|port| *port > 0)
                    .ok_or(ModelError::InvalidArguments(
                        "port must be an integer between 1 and 65535",
                    ))?;
                crate::tools::process::OfflineReadOnlyExecRequest::new_managed_connect(
                    executable,
                    checked_argv,
                    working_directory,
                    string_argument(arguments, "hostname")?,
                    port,
                )
            } else if name == "isolated_loopback_read_only_exec" {
                crate::tools::process::OfflineReadOnlyExecRequest::new_isolated_loopback(
                    executable,
                    checked_argv,
                    working_directory,
                )
            } else {
                crate::tools::process::OfflineReadOnlyExecRequest::new(
                    executable,
                    checked_argv,
                    working_directory,
                )
            }
            .map_err(|_| {
                ModelError::InvalidArguments(
                    "working_directory or direct argv is outside the fixed read-only profile",
                )
            })?;
            Ok(WorkspaceAction::OfflineReadOnlyExec { request })
        }
        "exec_command" => {
            let object = arguments
                .as_object()
                .ok_or(ModelError::InvalidArguments("arguments must be an object"))?;
            let command_form = object.contains_key("cmd");
            let argv_form = object.contains_key("executable") || object.contains_key("argv");
            if command_form == argv_form {
                return Err(ModelError::InvalidArguments(
                    "provide exactly one of cmd or executable with argv",
                ));
            }
            let arguments = if command_form {
                checked_arguments(
                    arguments,
                    &[
                        "cmd",
                        "shell",
                        "login",
                        "workdir",
                        "timeout_ms",
                        "yield_time_ms",
                        "max_output_tokens",
                        "tty",
                    ],
                    &["cmd"],
                )?
            } else {
                checked_arguments(
                    arguments,
                    &[
                        "executable",
                        "argv",
                        "workdir",
                        "timeout_ms",
                        "yield_time_ms",
                        "max_output_tokens",
                        "tty",
                    ],
                    &["executable", "argv"],
                )?
            };
            let workdir = arguments
                .get("workdir")
                .map(|_| string_argument(arguments, "workdir").map(str::to_owned))
                .transpose()?;
            let tty = arguments
                .get("tty")
                .map(|value| {
                    value
                        .as_bool()
                        .ok_or(ModelError::InvalidArguments("tty must be a boolean"))
                })
                .transpose()?
                .unwrap_or(false);
            let timeout_ms = arguments
                .get("timeout_ms")
                .map(|value| {
                    value
                        .as_u64()
                        .filter(|timeout_ms| {
                            std::time::Instant::now()
                                .checked_add(std::time::Duration::from_millis(*timeout_ms))
                                .is_some()
                        })
                        .ok_or(ModelError::InvalidArguments(
                            "timeout_ms must be a supported non-negative integer",
                        ))
                })
                .transpose()?;
            let yield_time_ms = arguments
                .get("yield_time_ms")
                .map(|value| {
                    value
                        .as_u64()
                        .filter(|yield_time_ms| {
                            std::time::Instant::now()
                                .checked_add(std::time::Duration::from_millis(*yield_time_ms))
                                .is_some()
                        })
                        .ok_or(ModelError::InvalidArguments(
                            "yield_time_ms must be a supported non-negative integer",
                        ))
                })
                .transpose()?
                .unwrap_or(10_000);
            let max_output_tokens = arguments
                .get("max_output_tokens")
                .map(|value| {
                    value
                        .as_u64()
                        .and_then(|value| usize::try_from(value).ok())
                        .ok_or(ModelError::InvalidArguments(
                            "max_output_tokens must be a non-negative integer",
                        ))
                })
                .transpose()?;
            let request = if command_form {
                let shell = arguments
                    .get("shell")
                    .map(|_| string_argument(arguments, "shell").map(str::to_owned))
                    .transpose()?;
                let login = arguments
                    .get("login")
                    .map(|value| {
                        value
                            .as_bool()
                            .ok_or(ModelError::InvalidArguments("login must be a boolean"))
                    })
                    .transpose()?;
                crate::tools::process::HostProcessRequest::new_shell(
                    string_argument(arguments, "cmd")?.to_owned(),
                    workdir,
                    shell,
                    login,
                )
            } else {
                let executable = string_argument(arguments, "executable")?.to_owned();
                let argv = arguments.get("argv").and_then(Value::as_array).ok_or(
                    ModelError::InvalidArguments("argv must be an array of strings"),
                )?;
                let argv = argv
                    .iter()
                    .map(|argument| {
                        argument
                            .as_str()
                            .map(str::to_owned)
                            .ok_or(ModelError::InvalidArguments("argv items must be strings"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                crate::tools::process::HostProcessRequest::new_direct_argv(
                    executable, argv, workdir,
                )
            }
            .map_err(ModelError::InvalidArguments)?
            .with_timeout_ms(timeout_ms)
            .with_yield_time_ms(yield_time_ms)
            .with_max_output_tokens(max_output_tokens)
            .with_tty(tty);
            Ok(WorkspaceAction::ExecCommand { request })
        }
        "write_stdin" => {
            let arguments = checked_arguments(
                arguments,
                &["session_id", "chars", "yield_time_ms", "max_output_tokens"],
                &["session_id", "chars"],
            )?;
            let session_id = arguments
                .get("session_id")
                .and_then(Value::as_i64)
                .and_then(|id| i32::try_from(id).ok())
                .filter(|id| *id > 0)
                .ok_or(ModelError::InvalidArguments(
                    "session_id must be a positive 32-bit integer",
                ))?;
            let chars = string_argument(arguments, "chars")?;
            crate::contracts::process_execution::validate_stdin_chunk(chars.as_bytes())
                .map_err(ModelError::InvalidArguments)?;
            let yield_time_ms = arguments
                .get("yield_time_ms")
                .map(|value| {
                    value
                        .as_u64()
                        .filter(|yield_time_ms| {
                            std::time::Instant::now()
                                .checked_add(std::time::Duration::from_millis(*yield_time_ms))
                                .is_some()
                        })
                        .ok_or(ModelError::InvalidArguments(
                            "yield_time_ms must be a supported non-negative integer",
                        ))
                })
                .transpose()?
                .unwrap_or(250);
            let max_output_tokens = arguments
                .get("max_output_tokens")
                .map(|value| {
                    value
                        .as_u64()
                        .and_then(|value| usize::try_from(value).ok())
                        .ok_or(ModelError::InvalidArguments(
                            "max_output_tokens must be a non-negative integer",
                        ))
                })
                .transpose()?;
            Ok(WorkspaceAction::WriteStdin {
                session_id,
                chars: chars.to_owned(),
                yield_time_ms,
                max_output_tokens,
            })
        }
        "read_file" => {
            let arguments = checked_arguments(arguments, &["path"], &["path"])?;
            Ok(WorkspaceAction::ReadFile {
                path: path_argument(arguments, "path")?,
            })
        }
        "read_range" => {
            let arguments = checked_arguments(
                arguments,
                &["path", "start_line", "max_lines"],
                &["path", "start_line", "max_lines"],
            )?;
            let start_line = positive_integer(arguments, "start_line")?;
            let max_lines = positive_integer(arguments, "max_lines")?;
            if max_lines > MAX_READ_RANGE_LINES {
                return Err(ModelError::InvalidArguments(
                    "max_lines must not exceed 200",
                ));
            }
            Ok(WorkspaceAction::ReadRange {
                path: path_argument(arguments, "path")?,
                start_line,
                max_lines,
            })
        }
        "list_directory" => {
            let arguments = checked_arguments(arguments, &["path"], &["path"])?;
            Ok(WorkspaceAction::ListDirectory {
                path: path_argument(arguments, "path")?,
            })
        }
        "create_directory" => {
            let arguments = checked_arguments(arguments, &["path"], &["path"])?;
            Ok(WorkspaceAction::CreateDirectory {
                path: path_argument(arguments, "path")?,
            })
        }
        "search_text" | "search_tree_text" => {
            let arguments =
                checked_arguments(arguments, &["directory", "query"], &["directory", "query"])?;
            let directory = path_argument(arguments, "directory")?;
            let query = string_argument(arguments, "query")?;
            if query.is_empty() || query.len() > MAX_SEARCH_QUERY_BYTES {
                return Err(ModelError::InvalidArguments(
                    "query must be nonempty and at most 4 KiB",
                ));
            }
            if name == "search_text" {
                Ok(WorkspaceAction::SearchText {
                    directory,
                    query: query.to_owned(),
                })
            } else {
                Ok(WorkspaceAction::SearchTreeText {
                    directory,
                    query: query.to_owned(),
                })
            }
        }
        "create_file" => {
            let arguments =
                checked_arguments(arguments, &["path", "contents"], &["path", "contents"])?;
            Ok(WorkspaceAction::CreateFile {
                path: path_argument(arguments, "path")?,
                contents: string_argument(arguments, "contents")?.to_owned(),
            })
        }
        "replace_text" => {
            let arguments = checked_arguments(
                arguments,
                &["path", "match_text", "replacement_text"],
                &["path", "match_text", "replacement_text"],
            )?;
            let match_text = string_argument(arguments, "match_text")?;
            if match_text.is_empty() {
                return Err(ModelError::InvalidArguments("match_text must not be empty"));
            }
            Ok(WorkspaceAction::ReplaceText {
                path: path_argument(arguments, "path")?,
                match_text: match_text.to_owned(),
                replacement_text: string_argument(arguments, "replacement_text")?.to_owned(),
            })
        }
        "apply_patch" => {
            let arguments = checked_arguments(arguments, &["path", "patch"], &["path", "patch"])?;
            let patch = string_argument(arguments, "patch")?;
            if patch.is_empty() || patch.len() > MAX_PATCH_BYTES {
                return Err(ModelError::InvalidArguments(
                    "patch must be nonempty and at most 32 KiB",
                ));
            }
            Ok(WorkspaceAction::ApplyPatch {
                path: path_argument(arguments, "path")?,
                patch: patch.to_owned(),
            })
        }
        "ask_user" => {
            let arguments = checked_arguments(arguments, &["question", "options"], &["question"])?;
            let question = string_argument(arguments, "question")?;
            if question.trim().is_empty()
                || question.len() > MAX_AGENT_QUESTION_BYTES
                || question.chars().any(|character| {
                    (character.is_control() && character != '\n')
                        || is_question_display_control(character)
                })
            {
                return Err(ModelError::InvalidArguments(
                    "question must be nonempty, bounded text without terminal or bidi formatting controls",
                ));
            }
            let options = arguments
                .get("options")
                .map(|value| {
                    let values = value.as_array().ok_or(ModelError::InvalidArguments(
                        "options must be an array of strings",
                    ))?;
                    if values.len() > MAX_AGENT_QUESTION_OPTIONS {
                        return Err(ModelError::InvalidArguments(
                            "options must contain at most 8 items",
                        ));
                    }
                    values
                        .iter()
                        .map(|value| {
                            let option = value.as_str().ok_or(ModelError::InvalidArguments(
                                "options must contain strings",
                            ))?;
                            if option.trim().is_empty()
                                || option.len() > MAX_AGENT_QUESTION_OPTION_BYTES
                                || option.chars().any(|character| {
                                    character.is_control()
                                        || is_question_display_control(character)
                                })
                            {
                                return Err(ModelError::InvalidArguments(
                                    "each option must be nonempty bounded text without terminal or bidi formatting controls",
                                ));
                            }
                            Ok(option.to_owned())
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default();
            Ok(WorkspaceAction::AskUser {
                request: AgentQuestionRequest {
                    question: question.to_owned(),
                    options,
                },
            })
        }
        "complete_task" => {
            let arguments = checked_arguments(arguments, &["result"], &["result"])?;
            let result = string_argument(arguments, "result")?;
            if result.trim().is_empty() {
                return Err(ModelError::InvalidArguments("result must not be empty"));
            }
            Ok(WorkspaceAction::Complete {
                result: result.to_owned(),
            })
        }
        _ => Err(ModelError::UnsupportedTool {
            name: name.to_owned(),
            arguments: arguments.clone(),
        }),
    }
}
