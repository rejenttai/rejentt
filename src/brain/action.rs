//! Translation of provider tool calls into workspace actions.

use crate::contracts::goal_turn::{DecisionFailureCode, WorkspaceAction};
use crate::contracts::tool_call_id::ToolCallId;
use serde_json::{Map, Value};
use std::path::PathBuf;

use super::errors::*;
use super::providers::*;
use super::tool_set::AdvertisedToolNames;

mod call;

pub(crate) fn action_from_provider_call(
    provider: ModelProvider,
    name: &str,
    arguments: &Value,
    advertised_tools: &AdvertisedToolNames,
) -> Result<WorkspaceAction, ModelError> {
    action_from_call(name, arguments, advertised_tools).map_err(|error| match error {
        ModelError::InvalidToolCall(message) => {
            ModelError::ProviderInvalidToolCall(provider, message)
        }
        ModelError::UnsupportedTool { name, arguments } => ModelError::ProviderUnsupportedTool {
            provider,
            name,
            arguments,
        },
        ModelError::InvalidArguments(message) => {
            ModelError::ProviderInvalidArguments(provider, message)
        }
        other => other,
    })
}

pub(crate) use self::call::action_from_call;

/// Parses an optional provider call ID without accepting malformed present values.
pub(crate) fn parse_tool_call_id(
    value: Option<&Value>,
    provider: Option<ModelProvider>,
) -> Result<Option<ToolCallId>, ModelError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let Some(value) = value.as_str() else {
        return Err(invalid_tool_call_id(provider));
    };
    validate_tool_call_id(value, provider).map(Some)
}

pub(crate) fn validate_tool_call_id(
    value: &str,
    provider: Option<ModelProvider>,
) -> Result<ToolCallId, ModelError> {
    ToolCallId::parse(value).map_err(|_| invalid_tool_call_id(provider))
}

fn invalid_tool_call_id(provider: Option<ModelProvider>) -> ModelError {
    provider.map_or(
        ModelError::InvalidToolCall("invalid provider tool call ID"),
        |provider| ModelError::ProviderInvalidToolCall(provider, "invalid provider tool call ID"),
    )
}

/// Map a provider decision error back to the bounded action vocabulary.
///
/// Unsupported tool calls keep their host-requested name and JSON arguments so
/// the Harness can apply its own registry and capability checks. All other
/// failures remain ordinary failed actions.
pub(crate) fn action_from_error(error: ModelError) -> WorkspaceAction {
    match error {
        ModelError::UnsupportedTool { name, arguments }
        | ModelError::ProviderUnsupportedTool {
            name, arguments, ..
        } => WorkspaceAction::Extension { name, arguments },
        error => {
            let status = match &error {
                ModelError::HttpStatus(status) | ModelError::ProviderHttpStatus(_, status) => {
                    Some(*status)
                }
                _ => None,
            };
            let code = error
                .decision_failure_code()
                .unwrap_or(DecisionFailureCode::Unknown);
            let label = match status {
                Some(status) => format!("decision_failure:{}:{status}", code.as_code()),
                None => format!("decision_failure:{}", code.as_code()),
            };
            WorkspaceAction::Unsupported { action: label }
        }
    }
}

pub(crate) fn checked_arguments<'a>(
    arguments: &'a Value,
    allowed: &[&str],
    required: &[&str],
) -> Result<&'a Map<String, Value>, ModelError> {
    let object = arguments
        .as_object()
        .ok_or(ModelError::InvalidArguments("arguments must be an object"))?;
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(ModelError::InvalidArguments(
            "contains an unsupported argument",
        ));
    }
    if required.iter().any(|key| !object.contains_key(*key)) {
        return Err(ModelError::InvalidArguments(
            "is missing a required argument",
        ));
    }
    Ok(object)
}

pub(crate) fn string_argument<'a>(
    arguments: &'a Map<String, Value>,
    name: &'static str,
) -> Result<&'a str, ModelError> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .ok_or(ModelError::InvalidArguments(
            "string arguments must be strings",
        ))
}

pub(crate) fn path_argument(
    arguments: &Map<String, Value>,
    name: &'static str,
) -> Result<PathBuf, ModelError> {
    let path = string_argument(arguments, name)?;
    if path.is_empty() {
        return Err(ModelError::InvalidArguments("paths must not be empty"));
    }
    Ok(PathBuf::from(path))
}

pub(crate) fn positive_integer(
    arguments: &Map<String, Value>,
    name: &'static str,
) -> Result<usize, ModelError> {
    let value = arguments
        .get(name)
        .and_then(Value::as_u64)
        .filter(|value| *value > 0)
        .ok_or(ModelError::InvalidArguments(
            "line numbers and counts must be positive integers",
        ))?;
    usize::try_from(value).map_err(|_| {
        ModelError::InvalidArguments("line number or count is outside the supported range")
    })
}

#[cfg(test)]
mod decision_error_mapping_tests {
    use super::{
        action_from_error, DecisionFailureCode, ModelError, ModelProvider, WorkspaceAction,
    };
    use serde_json::json;

    #[test]
    fn decision_failures_use_stable_machine_readable_codes() {
        let cases = [
            (
                ModelError::DecisionBudgetExhausted,
                "decision_budget_exhausted",
            ),
            (
                ModelError::InvalidModelName("invalid model"),
                "invalid_model_name",
            ),
            (ModelError::RequestEncoding, "request_encoding_failed"),
            (ModelError::RequestTooLarge, "request_too_large"),
            (ModelError::InvalidEndpoint, "invalid_endpoint"),
            (ModelError::ObservationsTooLarge, "context_too_large"),
            (ModelError::RepositoryContextTooLarge, "context_too_large"),
            (ModelError::ServiceUnavailable, "provider_unavailable"),
            (
                ModelError::Transport("connection refused".to_owned()),
                "provider_unavailable",
            ),
            (ModelError::ResponseTooLarge, "response_too_large"),
            (ModelError::HttpStatus(429), "provider_rate_limited"),
            (ModelError::HttpStatus(408), "provider_unavailable"),
            (ModelError::HttpStatus(425), "provider_unavailable"),
            (ModelError::HttpStatus(503), "provider_unavailable"),
            (ModelError::HttpStatus(401), "provider_rejected"),
            (ModelError::InvalidJson, "invalid_provider_response"),
            (
                ModelError::InvalidToolCall("invalid"),
                "invalid_model_output",
            ),
            (
                ModelError::InvalidArguments("invalid"),
                "invalid_action_arguments",
            ),
            (
                ModelError::ProviderTransport(ModelProvider::Anthropic),
                "provider_unavailable",
            ),
            (
                ModelError::ProviderHttpStatus(ModelProvider::Anthropic, 429),
                "provider_rate_limited",
            ),
            (
                ModelError::ProviderHttpStatus(ModelProvider::Anthropic, 408),
                "provider_unavailable",
            ),
            (
                ModelError::ProviderHttpStatus(ModelProvider::Anthropic, 425),
                "provider_unavailable",
            ),
            (
                ModelError::ProviderHttpStatus(ModelProvider::Anthropic, 503),
                "provider_unavailable",
            ),
            (
                ModelError::ProviderHttpStatus(ModelProvider::Anthropic, 401),
                "provider_rejected",
            ),
            (
                ModelError::ProviderResponseTooLarge(ModelProvider::Anthropic),
                "response_too_large",
            ),
            (
                ModelError::ProviderInvalidJson(ModelProvider::Anthropic),
                "invalid_provider_response",
            ),
            (
                ModelError::ProviderInvalidToolCall(ModelProvider::Anthropic, "invalid"),
                "invalid_model_output",
            ),
            (
                ModelError::ProviderInvalidArguments(ModelProvider::Anthropic, "invalid"),
                "invalid_action_arguments",
            ),
        ];

        for (error, code) in cases {
            let expected_code = DecisionFailureCode::from_code(code).expect("known code");
            let status = match &error {
                ModelError::HttpStatus(status) | ModelError::ProviderHttpStatus(_, status) => {
                    Some(*status)
                }
                _ => None,
            };
            let action = match status {
                Some(status) => format!("decision_failure:{code}:{status}"),
                None => format!("decision_failure:{code}"),
            };
            assert_eq!(
                action_from_error(error),
                WorkspaceAction::Unsupported {
                    action: action.clone()
                },
                "decision failure should keep its stable class"
            );
            assert_eq!(expected_code.as_code(), code);
            assert_eq!(
                DecisionFailureCode::from_action_label(&action),
                Some(expected_code)
            );
        }
    }

    #[test]
    fn unknown_tools_preserve_extension_dispatch_arguments() {
        let arguments = json!({"key": "value"});
        let action = action_from_error(ModelError::UnsupportedTool {
            name: "custom_tool".to_owned(),
            arguments: arguments.clone(),
        });
        assert_eq!(
            action,
            WorkspaceAction::Extension {
                name: "custom_tool".to_owned(),
                arguments,
            }
        );

        let provider_arguments = json!({"provider_key": "value"});
        let provider_action = action_from_error(ModelError::ProviderUnsupportedTool {
            provider: ModelProvider::Anthropic,
            name: "custom_provider_tool".to_owned(),
            arguments: provider_arguments.clone(),
        });
        assert_eq!(
            provider_action,
            WorkspaceAction::Extension {
                name: "custom_provider_tool".to_owned(),
                arguments: provider_arguments,
            }
        );
    }

    #[test]
    fn transport_error_details_are_redacted_from_display_and_action() {
        let sentinel = "sk_test_do_not_expose_91f4";
        assert_eq!(
            action_from_error(ModelError::Transport(sentinel.to_owned())),
            WorkspaceAction::Unsupported {
                action: "decision_failure:provider_unavailable".to_owned(),
            }
        );
        let errors = [
            ModelError::DecisionBudgetExhausted,
            ModelError::InvalidModelName("invalid model"),
            ModelError::RequestEncoding,
            ModelError::RequestTooLarge,
            ModelError::InvalidEndpoint,
            ModelError::ObservationsTooLarge,
            ModelError::ServiceUnavailable,
            ModelError::Transport(sentinel.to_owned()),
            ModelError::ResponseTooLarge,
            ModelError::HttpStatus(401),
            ModelError::InvalidJson,
            ModelError::InvalidToolCall("invalid tool call"),
            ModelError::UnsupportedTool {
                name: sentinel.to_owned(),
                arguments: json!({"token": sentinel}),
            },
            ModelError::InvalidArguments("invalid arguments"),
            ModelError::ProviderTransport(ModelProvider::Anthropic),
            ModelError::ProviderHttpStatus(ModelProvider::Anthropic, 401),
            ModelError::ProviderResponseTooLarge(ModelProvider::Anthropic),
            ModelError::ProviderInvalidJson(ModelProvider::Anthropic),
            ModelError::ProviderInvalidToolCall(ModelProvider::Anthropic, "invalid tool call"),
            ModelError::ProviderUnsupportedTool {
                provider: ModelProvider::Anthropic,
                name: sentinel.to_owned(),
                arguments: json!({"token": sentinel}),
            },
            ModelError::ProviderInvalidArguments(ModelProvider::Anthropic, "invalid arguments"),
        ];
        for error in errors {
            assert!(
                !error.to_string().contains(sentinel),
                "{} must not expose the sentinel",
                error
                    .decision_failure_code()
                    .map_or("unsupported tool", |code| code.as_code())
            );
        }
        assert_eq!(
            ModelError::UnsupportedTool {
                name: sentinel.to_owned(),
                arguments: json!({}),
            }
            .decision_failure_code(),
            None
        );
    }
}

#[cfg(test)]
mod offline_read_only_exec_action_tests {
    use super::{action_from_call, ModelError, WorkspaceAction};
    use crate::brain::tool_set::AdvertisedToolNames;
    use serde_json::json;

    fn parse(arguments: serde_json::Value) -> Result<WorkspaceAction, ModelError> {
        action_from_call(
            "offline_read_only_exec",
            &arguments,
            &AdvertisedToolNames::all_builtins(),
        )
    }

    #[test]
    fn model_cannot_select_or_smuggle_a_disposable_workspace_mode() {
        let arguments = json!({
            "executable": "cargo",
            "argv": ["check"],
            "working_directory": ".",
        });
        assert!(matches!(
            action_from_call(
                "offline_bounded_workspace_exec",
                &arguments,
                &AdvertisedToolNames::all_builtins()
            ),
            Err(ModelError::InvalidToolCall("tool was not advertised"))
        ));
        let mut smuggled = arguments;
        smuggled["workspace_mode"] = json!("bounded_copy");
        assert!(parse(smuggled).is_err());
    }

    #[test]
    fn accepts_only_pinned_executable_direct_argv_and_workspace_cwd() {
        let action = parse(json!({
            "executable":"cargo",
            "argv":["metadata", "--format-version=1"],
            "working_directory":"crates/example"
        }))
        .unwrap();

        let WorkspaceAction::OfflineReadOnlyExec { request } = action else {
            panic!("expected a typed direct-argv action");
        };
        assert_eq!(
            request.executable(),
            crate::tools::process::SandboxExecutable::Cargo
        );
        assert_eq!(request.arguments(), &["metadata", "--format-version=1"]);
        assert_eq!(request.working_directory(), "crates/example");
    }

    #[test]
    fn argv_text_is_preserved_as_data_without_shell_parsing() {
        let literal = "--message=$(touch marker); echo still-an-argument";
        let action = parse(json!({
            "executable":"rustc",
            "argv":[literal],
            "working_directory":"."
        }))
        .unwrap();

        let WorkspaceAction::OfflineReadOnlyExec { request } = action else {
            panic!("expected a typed direct-argv action");
        };
        assert_eq!(request.arguments(), &[literal]);
    }

    #[test]
    fn malformed_process_payloads_fail_before_an_action_is_constructed() {
        let invalid = [
            json!({"executable":"/usr/bin/cargo", "argv":["metadata"], "working_directory":"."}),
            json!({"executable":"sh", "argv":["-c", "id"], "working_directory":"."}),
            json!({"executable":"cargo", "argv":[], "working_directory":"."}),
            json!({"executable":"cargo", "argv":[1], "working_directory":"."}),
            json!({"executable":"cargo", "argv":["metadata"], "working_directory":"../outside"}),
            json!({"executable":"cargo", "argv":["metadata"], "working_directory":"." , "env":{"PATH":"/tmp"}}),
            json!({"executable":"cargo", "argv":["metadata"], "working_directory":".", "shell":"sh -c metadata"}),
        ];

        for arguments in invalid {
            assert!(
                matches!(parse(arguments), Err(ModelError::InvalidArguments(_))),
                "malformed payload must be rejected before execution"
            );
        }
    }

    #[test]
    fn argv_bounds_are_checked_before_cloning_into_the_typed_request() {
        let too_many_arguments =
            vec!["x"; rejentt_sandbox::runner_contract::MAX_READ_ONLY_EXEC_ARGUMENTS + 1];
        assert!(matches!(
            parse(
                json!({"executable":"cargo", "argv":too_many_arguments, "working_directory":"."})
            ),
            Err(ModelError::InvalidArguments(_))
        ));

        let too_long =
            "x".repeat(rejentt_sandbox::runner_contract::MAX_READ_ONLY_EXEC_ARGUMENT_BYTES + 1);
        assert!(matches!(
            parse(json!({"executable":"cargo", "argv":[too_long], "working_directory":"."})),
            Err(ModelError::InvalidArguments(_))
        ));

        let over_total = vec!["x".repeat(1_024); 5];
        assert!(matches!(
            parse(json!({"executable":"cargo", "argv":over_total, "working_directory":"."})),
            Err(ModelError::InvalidArguments(_))
        ));
    }
}

#[cfg(test)]
mod agent_question_action_tests {
    use super::{action_from_call, ModelError, WorkspaceAction};
    use crate::brain::tool_set::AdvertisedToolNames;
    use crate::contracts::goal_turn::AgentQuestionRequest;
    use serde_json::json;

    fn parse(arguments: serde_json::Value) -> Result<WorkspaceAction, ModelError> {
        action_from_call("ask_user", &arguments, &AdvertisedToolNames::all_builtins())
    }

    #[test]
    fn agent_question_preserves_unicode_prompt_and_bounded_suggestions() {
        let action = parse(json!({
            "question":"Which workspace name should I use?",
            "options":["開発", "Research"]
        }))
        .expect("valid owner question should parse");

        assert_eq!(
            action,
            WorkspaceAction::AskUser {
                request: AgentQuestionRequest {
                    question: "Which workspace name should I use?".into(),
                    options: vec!["開発".into(), "Research".into()],
                },
            }
        );
    }

    #[test]
    fn agent_question_unicode_limits_match_schema_character_bounds_and_parser_byte_bounds() {
        let question_at_limit = "😀".repeat(1024);
        let option_at_limit = "😀".repeat(64);
        assert!(parse(json!({
            "question": question_at_limit,
            "options": [option_at_limit]
        }))
        .is_ok());

        let question_over_limit = "😀".repeat(1025);
        let option_over_limit = "😀".repeat(65);
        assert!(matches!(
            parse(json!({"question": question_over_limit})),
            Err(ModelError::InvalidArguments(_))
        ));
        assert!(matches!(
            parse(json!({"question":"Choose", "options":[option_over_limit]})),
            Err(ModelError::InvalidArguments(_))
        ));
    }

    #[test]
    fn malformed_or_oversized_agent_questions_are_rejected_before_dispatch() {
        let over_question = "q".repeat(crate::contracts::goal_turn::MAX_AGENT_QUESTION_BYTES + 1);
        let over_option =
            "o".repeat(crate::contracts::goal_turn::MAX_AGENT_QUESTION_OPTION_BYTES + 1);
        let too_many = (0..=crate::contracts::goal_turn::MAX_AGENT_QUESTION_OPTIONS)
            .map(|index| format!("option-{index}"))
            .collect::<Vec<_>>();
        for arguments in [
            json!({"question":"  "}),
            json!({"question":over_question}),
            json!({"question":"Choose", "options":[""]}),
            json!({"question":"Choose", "options":[over_option]}),
            json!({"question":"Choose", "options":too_many}),
            json!({"question":"Choose", "options":"first"}),
            json!({"question":"Choose", "extra":"ignored fields are not accepted"}),
            json!({"question":"bad\u{0007}prompt"}),
            json!({"question":"bad\u{202e}prompt"}),
            json!({"question":"tab\tprompt"}),
            json!({"question":"Choose", "options":["Approve\u{202e} later"]}),
        ] {
            assert!(
                matches!(
                    parse(arguments.clone()),
                    Err(ModelError::InvalidArguments(_))
                ),
                "malformed question should be rejected: {arguments}"
            );
        }
    }
}

#[cfg(test)]
mod full_access_exec_command_contract_tests {
    use super::{action_from_call, ModelError, WorkspaceAction};
    use crate::brain::tool_set::AdvertisedToolNames;
    use serde_json::json;

    #[test]
    fn removed_full_access_tool_is_rejected_as_unadvertised() {
        assert!(matches!(
            action_from_call(
                "full_access_host_process",
                &json!({"executable":"/usr/bin/true", "argv":[], "working_directory":"/tmp"}),
                &AdvertisedToolNames::all_builtins(),
            ),
            Err(ModelError::InvalidToolCall("tool was not advertised"))
        ));
    }

    #[test]
    fn exec_command_accepts_only_codex_command_fields() {
        let action = action_from_call(
            "exec_command",
            &json!({"cmd":"printf x", "shell":"/bin/sh", "login":false}),
            &AdvertisedToolNames::all_builtins(),
        )
        .expect("parse Codex command fields");
        let expected = crate::tools::process::HostProcessRequest::new_shell(
            "printf x".into(),
            None,
            Some("/bin/sh".into()),
            Some(false),
        )
        .expect("valid shell request");
        assert_eq!(action, WorkspaceAction::ExecCommand { request: expected });
        assert!(action_from_call(
            "exec_command",
            &json!({"cmd":"printf x", "argv":["id"]}),
            &AdvertisedToolNames::all_builtins(),
        )
        .is_err());
    }

    #[test]
    fn exec_command_direct_argv_preserves_shell_metacharacters_as_literal_arguments() {
        let action = action_from_call(
            "exec_command",
            &json!({"executable":"printf", "argv":["%s", "literal; text", ""], "workdir":"."}),
            &AdvertisedToolNames::all_builtins(),
        )
        .expect("parse direct argv form");
        let expected = crate::tools::process::HostProcessRequest::new_direct_argv(
            "printf".into(),
            vec!["%s".into(), "literal; text".into(), String::new()],
            Some(".".into()),
        )
        .expect("valid direct argv");
        assert_eq!(action, WorkspaceAction::ExecCommand { request: expected });
    }

    #[test]
    fn exec_command_accepts_native_scale_direct_argv() {
        let mut argv = (0..33)
            .map(|index| json!(format!("arg-{index}")))
            .collect::<Vec<_>>();
        argv[0] = json!("x".repeat(2_048));
        let action = action_from_call(
            "exec_command",
            &json!({"executable":"printf", "argv":argv}),
            &AdvertisedToolNames::all_builtins(),
        );
        assert!(
            action.is_ok(),
            "Codex-compatible direct argv was rejected: {action:?}"
        );
    }

    #[test]
    fn exec_command_accepts_long_direct_executable_and_workdir_values() {
        let action = action_from_call(
            "exec_command",
            &json!({
                "executable": "x".repeat(4_097),
                "argv": [],
                "workdir": "w".repeat(4_097),
            }),
            &AdvertisedToolNames::all_builtins(),
        );
        assert!(
            action.is_ok(),
            "exec_command must leave path-length validation to the host OS: {action:?}"
        );
    }

    #[test]
    fn exec_command_rejects_missing_or_mixed_invocation_forms() {
        for arguments in [
            json!({}),
            json!({"cmd":"true", "executable":"true", "argv":[]}),
            json!({"cmd":"true", "argv":[]}),
            json!({"executable":"true"}),
            json!({"executable":"true", "argv":[], "shell":"cmd"}),
        ] {
            assert!(
                action_from_call(
                    "exec_command",
                    &arguments,
                    &AdvertisedToolNames::all_builtins(),
                )
                .is_err(),
                "{arguments}"
            );
        }
    }

    #[test]
    fn exec_command_accepts_codex_timeout_ms() {
        let action = action_from_call(
            "exec_command",
            &json!({"cmd":"sleep 1", "timeout_ms":250}),
            &AdvertisedToolNames::all_builtins(),
        )
        .expect("timeout_ms is part of the exec_command contract");
        let WorkspaceAction::ExecCommand { request } = action else {
            panic!("expected exec_command action");
        };
        assert_eq!(request.timeout_ms(), Some(250));
    }

    #[test]
    fn exec_and_stdin_defaults_match_codex_yield_and_output_budget_contracts() {
        let exec = action_from_call(
            "exec_command",
            &json!({"cmd":"printf x"}),
            &AdvertisedToolNames::all_builtins(),
        )
        .expect("parse default exec request");
        let WorkspaceAction::ExecCommand { request } = exec else {
            panic!("expected exec_command action");
        };
        assert_eq!(request.yield_time_ms(), 10_000);
        assert_eq!(request.max_output_tokens(), None);

        let custom = action_from_call(
            "exec_command",
            &json!({"cmd":"printf x", "yield_time_ms":500, "max_output_tokens":0}),
            &AdvertisedToolNames::all_builtins(),
        )
        .expect("parse explicit output budget");
        let WorkspaceAction::ExecCommand { request } = custom else {
            panic!("expected exec_command action");
        };
        assert_eq!(request.yield_time_ms(), 500);
        assert_eq!(request.max_output_tokens(), Some(0));

        let stdin = action_from_call(
            "write_stdin",
            &json!({"session_id":1, "chars":""}),
            &AdvertisedToolNames::all_builtins(),
        )
        .expect("parse default stdin poll");
        let WorkspaceAction::WriteStdin {
            yield_time_ms,
            max_output_tokens,
            ..
        } = stdin
        else {
            panic!("expected write_stdin action");
        };
        assert_eq!(yield_time_ms, 250);
        assert_eq!(max_output_tokens, None);
    }

    #[test]
    fn write_stdin_limits_utf8_bytes_not_character_count() {
        let accepted = "é".repeat(4_000);
        assert!(action_from_call(
            "write_stdin",
            &json!({"session_id": 1, "chars": accepted}),
            &AdvertisedToolNames::all_builtins(),
        )
        .is_ok());
        assert!(matches!(
            action_from_call(
                "write_stdin",
                &json!({"session_id": 1, "chars": format!("{accepted}x")}),
                &AdvertisedToolNames::all_builtins(),
            ),
            Err(ModelError::InvalidArguments(
                "chars must not exceed 8000 bytes"
            ))
        ));
    }

    #[test]
    fn exec_command_rejects_non_integer_timeout_ms() {
        for timeout_ms in [json!(-1), json!(1.5), json!("250"), json!(null)] {
            assert!(action_from_call(
                "exec_command",
                &json!({"cmd":"sleep 1", "timeout_ms":timeout_ms}),
                &AdvertisedToolNames::all_builtins(),
            )
            .is_err());
        }
    }

    #[test]
    fn exec_command_carries_an_explicit_terminal_request() {
        let action = action_from_call(
            "exec_command",
            &json!({"executable":"echo", "argv":["example"], "tty":true}),
            &AdvertisedToolNames::all_builtins(),
        )
        .unwrap();
        let WorkspaceAction::ExecCommand { request } = action else {
            panic!("expected exec_command action");
        };
        assert!(request.approval_summary().contains("terminal output: PTY"));
        assert!(action_from_call(
            "exec_command",
            &json!({"cmd":"echo example", "tty":"false"}),
            &AdvertisedToolNames::all_builtins(),
        )
        .is_err());
    }

    #[test]
    fn exec_command_timeout_range_matches_the_platform_instant_capacity() {
        let timeout_ms = u64::MAX;
        let platform_supports_timeout = std::time::Instant::now()
            .checked_add(std::time::Duration::from_millis(timeout_ms))
            .is_some();
        assert_eq!(
            action_from_call(
                "exec_command",
                &json!({"cmd":"sleep 1", "timeout_ms":timeout_ms}),
                &AdvertisedToolNames::all_builtins(),
            )
            .is_ok(),
            platform_supports_timeout
        );
    }
}
