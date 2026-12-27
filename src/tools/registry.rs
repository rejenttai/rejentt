use super::MAX_PATCH_BYTES;
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WorkspaceOperation {
    GitStatus,
    OfflineCargoTest,
    OfflineReadOnlyExec,
    IsolatedLoopbackReadOnlyExec,
    ManagedConnectReadOnlyExec,
    ExecCommand,
    WriteStdin,
    ReadFile,
    ReadRange,
    ListDirectory,
    CreateDirectory,
    SearchText,
    SearchTreeText,
    CreateFile,
    ReplaceText,
    ApplyPatch,
}

impl WorkspaceOperation {
    const fn name(self) -> &'static str {
        match self {
            Self::GitStatus => "git_status",
            Self::OfflineCargoTest => "offline_cargo_test",
            Self::OfflineReadOnlyExec => "offline_read_only_exec",
            Self::IsolatedLoopbackReadOnlyExec => "isolated_loopback_read_only_exec",
            Self::ManagedConnectReadOnlyExec => "managed_connect_read_only_exec",
            Self::ExecCommand => "exec_command",
            Self::WriteStdin => "write_stdin",
            Self::ReadFile => "read_file",
            Self::ReadRange => "read_range",
            Self::ListDirectory => "list_directory",
            Self::CreateDirectory => "create_directory",
            Self::SearchText => "search_text",
            Self::SearchTreeText => "search_tree_text",
            Self::CreateFile => "create_file",
            Self::ReplaceText => "replace_text",
            Self::ApplyPatch => "apply_patch",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EffectClass {
    ReadOnlyWorkspaceAccess,
    WorkspaceMutation,
    FixedSandboxedOfflineCargoTest,
    SandboxedOfflineReadOnlyExec,
    SandboxedIsolatedLoopbackReadOnlyExec,
    SandboxedManagedConnectReadOnlyExec,
    ExecCommand,
}

impl EffectClass {
    pub(crate) const fn as_description(self) -> &'static str {
        match self {
            Self::ReadOnlyWorkspaceAccess => "read-only workspace access",
            Self::WorkspaceMutation => "workspace mutation",
            Self::FixedSandboxedOfflineCargoTest => "fixed sandboxed offline Cargo test",
            Self::SandboxedOfflineReadOnlyExec => {
                "bounded sandboxed offline read-only direct-argv execution"
            }
            Self::SandboxedIsolatedLoopbackReadOnlyExec => {
                "bounded sandboxed direct-argv execution with isolated IPv4 and IPv6 loopback only and no external network"
            }
            Self::SandboxedManagedConnectReadOnlyExec => {
                "bounded sandboxed direct-argv execution with one exact hostname and TCP port through a host-managed CONNECT route; direct egress and other destinations are denied"
            }
            Self::ExecCommand => {
                "shell command or literal direct argv routed through the task's selected sandbox, network, approval, resource, and cancellation policies"
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AuthorizationPrerequisite {
    TaskScoped,
    Confined,
}

impl AuthorizationPrerequisite {
    pub(crate) const fn as_description(self) -> &'static str {
        match self {
            Self::TaskScoped => "usable only within the existing task authorization",
            Self::Confined => {
                "usable only within the existing task authorization and additionally requires the existing host authorization and verified Linux confinement"
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ArgumentSchema {
    String,
    StringArray,
    NonEmptyString,
    BoundedString {
        max_length: usize,
    },
    StringEnum {
        values: &'static [&'static str],
    },
    BoundedStringArray {
        min_items: usize,
        max_items: usize,
        min_item_length: usize,
        max_item_length: usize,
    },
    PositiveInteger,
    NonNegativeInteger,
    BoundedPositiveInteger {
        maximum: usize,
    },
    Boolean,
}

impl ArgumentSchema {
    fn as_json(self) -> Value {
        match self {
            Self::String => json!({"type":"string"}),
            Self::StringArray => json!({"type":"array","items":{"type":"string"}}),
            Self::NonEmptyString => json!({"type":"string","minLength":1}),
            Self::BoundedString { max_length } => {
                json!({"type":"string","minLength":1,"maxLength":max_length})
            }
            Self::StringEnum { values } => {
                json!({"type":"string","enum":values})
            }
            Self::BoundedStringArray {
                min_items,
                max_items,
                min_item_length,
                max_item_length,
            } => {
                let mut item = json!({"type":"string","maxLength":max_item_length});
                if min_item_length > 0 {
                    item["minLength"] = json!(min_item_length);
                }
                json!({
                    "type":"array",
                    "minItems":min_items,
                    "maxItems":max_items,
                    "items":item
                })
            }
            Self::PositiveInteger => json!({"type":"integer","minimum":1}),
            Self::NonNegativeInteger => json!({"type":"integer","minimum":0}),
            Self::BoundedPositiveInteger { maximum } => {
                json!({"type":"integer","minimum":1,"maximum":maximum})
            }
            Self::Boolean => json!({"type":"boolean"}),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ArgumentDefinition {
    name: &'static str,
    schema: ArgumentSchema,
    required: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OperationDefinition {
    operation: WorkspaceOperation,
    description: &'static str,
    effect_class: EffectClass,
    authorization_prerequisite: AuthorizationPrerequisite,
    arguments: &'static [ArgumentDefinition],
}

impl OperationDefinition {
    pub(crate) const fn name(self) -> &'static str {
        self.operation.name()
    }

    pub(crate) const fn description(self) -> &'static str {
        self.description
    }

    pub(crate) const fn effect_class(&self) -> EffectClass {
        self.effect_class
    }

    /// Adds descriptive effect and authorization metadata for provider-facing tool declarations.
    ///
    /// Execution continues to use the existing TaskSession and Tools authorization checks.
    pub(crate) fn provider_description(self) -> String {
        format!(
            "{} Effect: {}. Authorization prerequisite: {}. Existing runtime authorization checks remain authoritative and fail closed; this metadata does not grant access.",
            self.description(),
            self.effect_class.as_description(),
            self.authorization_prerequisite.as_description()
        )
    }

    pub(crate) fn parameters(self) -> Value {
        let properties = self
            .arguments
            .iter()
            .map(|argument| (argument.name.to_owned(), argument.schema.as_json()))
            .collect::<Map<_, _>>();
        let mut required = self
            .arguments
            .iter()
            .filter(|argument| argument.required)
            .map(|argument| argument.name)
            .collect::<Vec<_>>();
        required.sort_unstable();

        json!({
            "type":"object",
            "properties":properties,
            "required":required,
            "additionalProperties":false
        })
    }
}

const fn string(name: &'static str) -> ArgumentDefinition {
    ArgumentDefinition {
        name,
        schema: ArgumentSchema::String,
        required: true,
    }
}

const fn non_empty_string(name: &'static str) -> ArgumentDefinition {
    ArgumentDefinition {
        name,
        schema: ArgumentSchema::NonEmptyString,
        required: true,
    }
}

const fn optional_string(name: &'static str) -> ArgumentDefinition {
    ArgumentDefinition {
        name,
        schema: ArgumentSchema::String,
        required: false,
    }
}

const fn optional_non_empty_string(name: &'static str) -> ArgumentDefinition {
    ArgumentDefinition {
        name,
        schema: ArgumentSchema::NonEmptyString,
        required: false,
    }
}

const fn optional_string_array(name: &'static str) -> ArgumentDefinition {
    ArgumentDefinition {
        name,
        schema: ArgumentSchema::StringArray,
        required: false,
    }
}

const fn bounded_string(name: &'static str, max_length: usize) -> ArgumentDefinition {
    ArgumentDefinition {
        name,
        schema: ArgumentSchema::BoundedString { max_length },
        required: true,
    }
}

const fn string_enum(name: &'static str, values: &'static [&'static str]) -> ArgumentDefinition {
    ArgumentDefinition {
        name,
        schema: ArgumentSchema::StringEnum { values },
        required: true,
    }
}

const fn bounded_string_array(
    name: &'static str,
    min_items: usize,
    max_items: usize,
    max_item_length: usize,
) -> ArgumentDefinition {
    ArgumentDefinition {
        name,
        schema: ArgumentSchema::BoundedStringArray {
            min_items,
            max_items,
            min_item_length: 1,
            max_item_length,
        },
        required: true,
    }
}

const fn optional_bounded_string(name: &'static str, max_length: usize) -> ArgumentDefinition {
    ArgumentDefinition {
        name,
        schema: ArgumentSchema::BoundedString { max_length },
        required: false,
    }
}

const fn positive_integer(name: &'static str) -> ArgumentDefinition {
    ArgumentDefinition {
        name,
        schema: ArgumentSchema::PositiveInteger,
        required: true,
    }
}

const fn optional_nonnegative_integer(name: &'static str) -> ArgumentDefinition {
    ArgumentDefinition {
        name,
        schema: ArgumentSchema::NonNegativeInteger,
        required: false,
    }
}

const fn bounded_positive_integer(name: &'static str, maximum: usize) -> ArgumentDefinition {
    ArgumentDefinition {
        name,
        schema: ArgumentSchema::BoundedPositiveInteger { maximum },
        required: true,
    }
}

const fn optional_boolean(name: &'static str) -> ArgumentDefinition {
    ArgumentDefinition {
        name,
        schema: ArgumentSchema::Boolean,
        required: false,
    }
}

const WORKSPACE_OPERATIONS: [OperationDefinition; 16] = [
    OperationDefinition {
        operation: WorkspaceOperation::GitStatus,
        description: "Inspect the current repository branch and staged, unstaged, unmerged, and untracked paths using the fixed read-only Git status operation.",
        effect_class: EffectClass::ReadOnlyWorkspaceAccess,
        authorization_prerequisite: AuthorizationPrerequisite::TaskScoped,
        arguments: &[],
    },
    OperationDefinition {
        operation: WorkspaceOperation::ReadFile,
        description: "Read one safe UTF-8 workspace file.",
        effect_class: EffectClass::ReadOnlyWorkspaceAccess,
        authorization_prerequisite: AuthorizationPrerequisite::TaskScoped,
        arguments: &[string("path")],
    },
    OperationDefinition {
        operation: WorkspaceOperation::ReadRange,
        description: "Read a bounded one-based line range from one safe UTF-8 file.",
        effect_class: EffectClass::ReadOnlyWorkspaceAccess,
        authorization_prerequisite: AuthorizationPrerequisite::TaskScoped,
        arguments: &[
            string("path"),
            positive_integer("start_line"),
            bounded_positive_integer("max_lines", 200),
        ],
    },
    OperationDefinition {
        operation: WorkspaceOperation::ListDirectory,
        description: "List immediate entries in a safe workspace directory.",
        effect_class: EffectClass::ReadOnlyWorkspaceAccess,
        authorization_prerequisite: AuthorizationPrerequisite::TaskScoped,
        arguments: &[string("path")],
    },
    OperationDefinition {
        operation: WorkspaceOperation::CreateDirectory,
        description: "Create one directory inside the workspace.",
        effect_class: EffectClass::WorkspaceMutation,
        authorization_prerequisite: AuthorizationPrerequisite::TaskScoped,
        arguments: &[string("path")],
    },
    OperationDefinition {
        operation: WorkspaceOperation::SearchText,
        description: "Find a literal query in immediate regular UTF-8 workspace files, honoring applicable root and nested .gitignore glob rules and negation.",
        effect_class: EffectClass::ReadOnlyWorkspaceAccess,
        authorization_prerequisite: AuthorizationPrerequisite::TaskScoped,
        arguments: &[string("directory"), bounded_string("query", 4096)],
    },
    OperationDefinition {
        operation: WorkspaceOperation::SearchTreeText,
        description: "Find a literal query recursively in regular UTF-8 workspace files, honoring applicable root and nested .gitignore glob rules and negation, and skipping .git metadata directories.",
        effect_class: EffectClass::ReadOnlyWorkspaceAccess,
        authorization_prerequisite: AuthorizationPrerequisite::TaskScoped,
        arguments: &[string("directory"), bounded_string("query", 4096)],
    },
    OperationDefinition {
        operation: WorkspaceOperation::CreateFile,
        description:
            "Create one new UTF-8 file inside the workspace without replacing an existing path.",
        effect_class: EffectClass::WorkspaceMutation,
        authorization_prerequisite: AuthorizationPrerequisite::TaskScoped,
        arguments: &[string("path"), string("contents")],
    },
    OperationDefinition {
        operation: WorkspaceOperation::ReplaceText,
        description: "Replace one unique exact match in a safe UTF-8 workspace file.",
        effect_class: EffectClass::WorkspaceMutation,
        authorization_prerequisite: AuthorizationPrerequisite::TaskScoped,
        arguments: &[
            string("path"),
            non_empty_string("match_text"),
            string("replacement_text"),
        ],
    },
    OperationDefinition {
        operation: WorkspaceOperation::ApplyPatch,
        description: "Apply one bounded single-file unified diff to an existing safe UTF-8 workspace file with exact hunk context.",
        effect_class: EffectClass::WorkspaceMutation,
        authorization_prerequisite: AuthorizationPrerequisite::TaskScoped,
        arguments: &[
            string("path"),
            bounded_string("patch", MAX_PATCH_BYTES),
        ],
    },
    OperationDefinition {
        operation: WorkspaceOperation::OfflineCargoTest,
        description: "Run the fixed offline locked Cargo test profile with an optional literal test-name filter.",
        effect_class: EffectClass::FixedSandboxedOfflineCargoTest,
        authorization_prerequisite: AuthorizationPrerequisite::Confined,
        arguments: &[optional_bounded_string(
            "test_filter",
            crate::tools::process::MAX_TEST_FILTER_BYTES,
        )],
    },
    OperationDefinition {
        operation: WorkspaceOperation::OfflineReadOnlyExec,
        description: "Run bounded direct argv through the host-pinned Cargo or Rustc executable in the offline read-only workspace profile.",
        effect_class: EffectClass::SandboxedOfflineReadOnlyExec,
        authorization_prerequisite: AuthorizationPrerequisite::Confined,
        arguments: &[
            string_enum("executable", &["cargo", "rustc"]),
            bounded_string_array(
                "argv",
                1,
                rejentt_sandbox::runner_contract::MAX_READ_ONLY_EXEC_ARGUMENTS,
                rejentt_sandbox::runner_contract::MAX_READ_ONLY_EXEC_ARGUMENT_BYTES,
            ),
            bounded_string("working_directory", 4_096),
        ],
    },
    OperationDefinition {
        operation: WorkspaceOperation::IsolatedLoopbackReadOnlyExec,
        description: "Run bounded direct argv through the host-pinned Cargo or Rustc executable in a read-only workspace with namespace-local IPv4 and IPv6 loopback only. External network access is unavailable.",
        effect_class: EffectClass::SandboxedIsolatedLoopbackReadOnlyExec,
        authorization_prerequisite: AuthorizationPrerequisite::Confined,
        arguments: &[
            string_enum("executable", &["cargo", "rustc"]),
            bounded_string_array(
                "argv",
                1,
                rejentt_sandbox::runner_contract::MAX_READ_ONLY_EXEC_ARGUMENTS,
                rejentt_sandbox::runner_contract::MAX_READ_ONLY_EXEC_ARGUMENT_BYTES,
            ),
            bounded_string("working_directory", 4_096),
        ],
    },
    OperationDefinition {
        operation: WorkspaceOperation::ManagedConnectReadOnlyExec,
        description: "Run bounded direct argv through the host-pinned Cargo or Rustc executable with one exact DNS hostname and TCP port routed through a host-managed HTTP CONNECT bridge; direct egress, other hosts and other ports are denied.",
        effect_class: EffectClass::SandboxedManagedConnectReadOnlyExec,
        authorization_prerequisite: AuthorizationPrerequisite::Confined,
        arguments: &[
            string_enum("executable", &["cargo", "rustc"]),
            bounded_string_array(
                "argv",
                1,
                rejentt_sandbox::runner_contract::MAX_READ_ONLY_EXEC_ARGUMENTS,
                rejentt_sandbox::runner_contract::MAX_READ_ONLY_EXEC_ARGUMENT_BYTES,
            ),
            bounded_string("working_directory", 4_096),
            bounded_string("hostname", 253),
            bounded_positive_integer("port", u16::MAX as usize),
        ],
    },
    OperationDefinition {
        operation: WorkspaceOperation::ExecCommand,
        description: "Run exactly one of a shell command (cmd) or a direct executable with literal argv. Do not combine the forms; shell and login apply only to cmd. An optional timeout_ms sets its wall timeout; omitted timeout means no additional Rejentt wall-clock limit. yield_time_ms controls how long this call waits before returning a resumable process session; use write_stdin with its session_id to send input or collect more output. max_output_tokens bounds the combined model-facing output, defaulting to 10000. Set tty to request a terminal. Runtime applies the task's host-selected sandbox and network policy. Without that rule, read-only and workspace-write return a typed SandboxUnavailable result if no native backend is available. external-sandbox delegates confinement to the caller's already-established outer sandbox and is never a fallback. danger-full-access runs without Rejentt confinement only when explicitly selected by the trusted host; approval policy remains separate.",
        effect_class: EffectClass::ExecCommand,
        authorization_prerequisite: AuthorizationPrerequisite::TaskScoped,
        arguments: &[
            optional_string("cmd"),
            optional_non_empty_string("executable"),
            optional_string_array("argv"),
            optional_string("shell"),
            optional_boolean("login"),
            optional_string("workdir"),
            optional_nonnegative_integer("timeout_ms"),
            optional_nonnegative_integer("yield_time_ms"),
            optional_nonnegative_integer("max_output_tokens"),
            optional_boolean("tty"),
        ],
    },
    OperationDefinition {
        operation: WorkspaceOperation::WriteStdin,
        description: "Write input to, or collect more output from, a task-authorized resumable exec_command session. A session is bound to the task, turn, selected process mode, permission generation and resource policy that launched it. Check stdin_write_queued in the result after sending input; false means the input was not accepted and can be retried after polling the session. Use an empty chars string to poll without writing.",
        effect_class: EffectClass::ExecCommand,
        authorization_prerequisite: AuthorizationPrerequisite::TaskScoped,
        arguments: &[
            bounded_positive_integer("session_id", i32::MAX as usize),
            string("chars"),
            optional_nonnegative_integer("yield_time_ms"),
            optional_nonnegative_integer("max_output_tokens"),
        ],
    },
];

pub(crate) fn workspace_operations() -> &'static [OperationDefinition] {
    &WORKSPACE_OPERATIONS
}

pub(crate) fn effect_class_for(name: &str) -> Option<EffectClass> {
    workspace_operations()
        .iter()
        .find(|operation| operation.name() == name)
        .map(OperationDefinition::effect_class)
}

#[cfg(test)]
mod tests {
    use super::{effect_class_for, workspace_operations, AuthorizationPrerequisite, EffectClass};

    #[test]
    fn registered_operations_have_exactly_one_effect_and_authorization_prerequisite() {
        let actual = workspace_operations()
            .iter()
            .map(|operation| {
                (
                    operation.name(),
                    operation.effect_class,
                    operation.authorization_prerequisite,
                )
            })
            .collect::<Vec<_>>();

        assert_eq!(
            actual,
            vec![
                (
                    "git_status",
                    EffectClass::ReadOnlyWorkspaceAccess,
                    AuthorizationPrerequisite::TaskScoped,
                ),
                (
                    "read_file",
                    EffectClass::ReadOnlyWorkspaceAccess,
                    AuthorizationPrerequisite::TaskScoped,
                ),
                (
                    "read_range",
                    EffectClass::ReadOnlyWorkspaceAccess,
                    AuthorizationPrerequisite::TaskScoped,
                ),
                (
                    "list_directory",
                    EffectClass::ReadOnlyWorkspaceAccess,
                    AuthorizationPrerequisite::TaskScoped,
                ),
                (
                    "create_directory",
                    EffectClass::WorkspaceMutation,
                    AuthorizationPrerequisite::TaskScoped,
                ),
                (
                    "search_text",
                    EffectClass::ReadOnlyWorkspaceAccess,
                    AuthorizationPrerequisite::TaskScoped,
                ),
                (
                    "search_tree_text",
                    EffectClass::ReadOnlyWorkspaceAccess,
                    AuthorizationPrerequisite::TaskScoped,
                ),
                (
                    "create_file",
                    EffectClass::WorkspaceMutation,
                    AuthorizationPrerequisite::TaskScoped,
                ),
                (
                    "replace_text",
                    EffectClass::WorkspaceMutation,
                    AuthorizationPrerequisite::TaskScoped,
                ),
                (
                    "apply_patch",
                    EffectClass::WorkspaceMutation,
                    AuthorizationPrerequisite::TaskScoped,
                ),
                (
                    "offline_cargo_test",
                    EffectClass::FixedSandboxedOfflineCargoTest,
                    AuthorizationPrerequisite::Confined,
                ),
                (
                    "offline_read_only_exec",
                    EffectClass::SandboxedOfflineReadOnlyExec,
                    AuthorizationPrerequisite::Confined,
                ),
                (
                    "isolated_loopback_read_only_exec",
                    EffectClass::SandboxedIsolatedLoopbackReadOnlyExec,
                    AuthorizationPrerequisite::Confined,
                ),
                (
                    "managed_connect_read_only_exec",
                    EffectClass::SandboxedManagedConnectReadOnlyExec,
                    AuthorizationPrerequisite::Confined,
                ),
                (
                    "exec_command",
                    EffectClass::ExecCommand,
                    AuthorizationPrerequisite::TaskScoped,
                ),
                (
                    "write_stdin",
                    EffectClass::ExecCommand,
                    AuthorizationPrerequisite::TaskScoped,
                ),
            ]
        );
    }

    #[test]
    fn offline_read_only_exec_schema_exposes_only_closed_direct_argv_inputs() {
        let operation = workspace_operations()
            .iter()
            .find(|operation| operation.name() == "offline_read_only_exec")
            .expect("direct-argv operation is registered");

        assert_eq!(
            operation.parameters(),
            serde_json::json!({
                "type":"object",
                "properties":{
                    "executable":{"type":"string", "enum":["cargo", "rustc"]},
                    "argv":{
                        "type":"array",
                        "minItems":1,
                        "maxItems":rejentt_sandbox::runner_contract::MAX_READ_ONLY_EXEC_ARGUMENTS,
                        "items":{
                            "type":"string",
                            "minLength":1,
                            "maxLength":rejentt_sandbox::runner_contract::MAX_READ_ONLY_EXEC_ARGUMENT_BYTES
                        }
                    },
                    "working_directory":{"type":"string", "minLength":1, "maxLength":4096}
                },
                "required":["argv", "executable", "working_directory"],
                "additionalProperties":false
            })
        );
        assert_eq!(
            effect_class_for("offline_read_only_exec"),
            Some(EffectClass::SandboxedOfflineReadOnlyExec)
        );
    }

    #[test]
    fn exec_command_schema_does_not_add_fixed_direct_argv_caps() {
        let operation = workspace_operations()
            .iter()
            .find(|operation| operation.name() == "exec_command")
            .expect("exec_command is registered");
        let argv = operation.parameters()["properties"]["argv"].clone();
        assert_eq!(argv["type"], "array");
        assert!(argv.get("maxItems").is_none());
        assert!(argv["items"].get("maxLength").is_none());
        assert!(operation.parameters()["properties"]["executable"]
            .get("maxLength")
            .is_none());
    }

    #[test]
    fn managed_connect_schema_requires_one_exact_hostname_and_tcp_port() {
        let operation = workspace_operations()
            .iter()
            .find(|operation| operation.name() == "managed_connect_read_only_exec")
            .expect("managed CONNECT operation is registered");
        let schema = operation.parameters();
        assert_eq!(
            schema["properties"]["hostname"],
            serde_json::json!({"type":"string", "minLength":1, "maxLength":253})
        );
        assert_eq!(
            schema["properties"]["port"],
            serde_json::json!({"type":"integer", "minimum":1, "maximum":65535})
        );
        assert_eq!(
            schema["required"],
            serde_json::json!([
                "argv",
                "executable",
                "hostname",
                "port",
                "working_directory"
            ])
        );
        assert_eq!(
            schema["additionalProperties"],
            serde_json::Value::Bool(false)
        );
        assert_eq!(
            effect_class_for("managed_connect_read_only_exec"),
            Some(EffectClass::SandboxedManagedConnectReadOnlyExec)
        );
    }

    #[test]
    fn provider_descriptions_identify_metadata_as_descriptive_only() {
        for operation in workspace_operations() {
            let description = operation.provider_description();

            assert!(description.contains(operation.effect_class.as_description()));
            assert!(description.contains(operation.authorization_prerequisite.as_description()));
            assert!(description
                .contains("runtime authorization checks remain authoritative and fail closed"));
            assert!(description.contains("this metadata does not grant access"));
        }
    }

    #[test]
    fn full_access_process_has_no_duplicate_provider_tool() {
        assert!(workspace_operations()
            .iter()
            .all(|operation| operation.name() != "full_access_host_process"));
        assert_eq!(effect_class_for("full_access_host_process"), None);
    }

    #[test]
    fn shell_command_schema_names_its_host_execution_authority() {
        let operation = workspace_operations()
            .iter()
            .find(|operation| operation.name() == "exec_command")
            .expect("shell command is registered");

        assert_eq!(
            operation.parameters(),
            serde_json::json!({
                "type":"object",
                "properties":{
                    "cmd":{"type":"string"},
                    "executable":{"type":"string","minLength":1},
                    "argv":{"type":"array","items":{"type":"string"}},
                    "shell":{"type":"string"},
                    "login":{"type":"boolean"},
                    "workdir":{"type":"string"},
                    "timeout_ms":{"type":"integer","minimum":0},
                    "yield_time_ms":{"type":"integer","minimum":0},
                    "max_output_tokens":{"type":"integer","minimum":0},
                    "tty":{"type":"boolean"}
                },
                "required":[],
                "additionalProperties":false
            })
        );
        assert_eq!(operation.effect_class(), EffectClass::ExecCommand);
        assert_eq!(
            operation.authorization_prerequisite,
            AuthorizationPrerequisite::TaskScoped
        );
    }

    #[test]
    fn write_stdin_schema_is_task_scoped_and_reuses_exec_authority() {
        let operation = workspace_operations()
            .iter()
            .find(|operation| operation.name() == "write_stdin")
            .expect("write_stdin is registered");
        assert_eq!(operation.effect_class(), EffectClass::ExecCommand);
        assert_eq!(
            operation.authorization_prerequisite,
            AuthorizationPrerequisite::TaskScoped
        );
        assert_eq!(
            operation.parameters()["properties"],
            serde_json::json!({
                "session_id":{"type":"integer","minimum":1,"maximum":i32::MAX},
                "chars":{"type":"string"},
                "yield_time_ms":{"type":"integer","minimum":0},
                "max_output_tokens":{"type":"integer","minimum":0}
            })
        );
    }
}
