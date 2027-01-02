//! Renderer-independent session host over the existing runtime and task runner.
//! Legacy TUI-named entry points are compatibility shims, not UI policy.

pub use ChatMessageTurn as TuiChatMessageTurn;
pub use FinalMessage as TuiFinalMessage;
pub use MessageTurn as TuiMessageTurn;
pub use SessionTurn as TuiSessionTurn;

use crate::task_lifecycle::{TaskCancellationBinding, TaskSession};
use crate::tools::permission_policy::{NetworkPolicy, SandboxMode};
use crate::tools::{capture_workspace_root_at, WorkspaceRoot};
use crate::{prepare_text_input, InputError, InputPart};
use std::io::{self, Write};
use std::path::{Component, Path};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// A workspace captured before terminal takeover. Reads cannot silently bind
/// to a replacement directory or to a changed symlink target.
#[derive(Clone)]
pub struct LocalReadWorkspace(Arc<WorkspaceRoot>);

impl LocalReadWorkspace {
    pub fn capture(path: &Path) -> io::Result<Self> {
        Self::capture_session(path)
    }

    /// Capture a chat workspace identity before terminal takeover. A Windows
    /// session may run native commands, but this does not enable unsupported
    /// descriptor-relative file tools or bypass their per-action checks.
    pub fn capture_session(path: &Path) -> io::Result<Self> {
        if !cfg!(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "native chat requires a supported host",
            ));
        }
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an absolute workspace",
            ));
        }
        capture_workspace_root_at(path)
            .map(|root| Self(Arc::new(root)))
            .map_err(|_| io::Error::other("could not capture selected workspace"))
    }

    /// Create a retained chat using this exact captured workspace capability.
    #[cfg(any(feature = "interactive-host", feature = "app-server"))]
    pub fn new_chat(&self) -> io::Result<super::ChatSession> {
        self.verify_captured_path()?;
        super::ChatSession::from_captured_workspace(Arc::clone(&self.0))
    }

    /// List validated, saved chats for the workspace captured by this host.
    /// A listing is metadata only and never resumes a session or its grants.
    #[cfg(any(feature = "interactive-host", feature = "app-server"))]
    pub fn list_chats(&self) -> io::Result<super::ChatSessionList> {
        self.verify_captured_path()?;
        super::ChatSession::list_captured_workspace(&self.0)
    }

    /// List only the newest validated chats for the captured workspace.
    #[cfg(any(feature = "interactive-host", feature = "app-server"))]
    pub fn list_recent_chats(&self, limit: usize) -> io::Result<super::ChatSessionList> {
        self.verify_captured_path()?;
        super::ChatSession::list_recent_captured_workspace(&self.0, limit)
    }

    /// Resume one saved chat after the existing Core validates it against the
    /// captured workspace. No saved process, approval, or permission is restored.
    #[cfg(any(feature = "interactive-host", feature = "app-server"))]
    pub fn resume_chat(&self, id: uuid::Uuid) -> io::Result<super::ChatSession> {
        self.verify_captured_path()?;
        super::ChatSession::resume_captured_workspace(id, Arc::clone(&self.0))
    }

    #[cfg(any(feature = "interactive-host", feature = "app-server"))]
    fn verify_captured_path(&self) -> io::Result<()> {
        let current = capture_workspace_root_at(self.0.path())
            .map_err(|cause| io::Error::other(cause.message().to_owned()))?;
        if current.identity()? != self.0.identity()? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the selected workspace path no longer names its captured directory",
            ));
        }
        Ok(())
    }

    pub fn validate_path(path: &str) -> io::Result<()> {
        if path.is_empty()
            || path.len() > 4096
            || path.chars().any(char::is_control)
            || !Path::new(path)
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a bounded relative file path",
            ));
        }
        Ok(())
    }
}

/// A cancellation request scoped to exactly one local read invocation.
///
/// A request does not mean the task finished, and cannot interrupt an OS read
/// already blocked in the filesystem. Observe the host's terminal event.
#[derive(Clone, Default)]
pub struct LocalReadCancellation(Arc<Mutex<CancellationRequest>>);

#[derive(Default)]
struct CancellationRequest {
    requested: bool,
    task_binding: Option<TaskCancellationBinding>,
}

impl LocalReadCancellation {
    pub fn request(&self) {
        let task_request = {
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.requested = true;
            state.task_binding.clone()
        };
        if let Some(task_binding) = task_request {
            task_binding.request();
        }
    }

    pub fn requested(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .requested
    }

    /// Whether the host bound a prepared task to this invocation. Check after
    /// the host returns to distinguish rejected admission from lost UI events.
    pub fn task_was_bound(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .task_binding
            .is_some()
    }

    fn bind(&self, task_binding: TaskCancellationBinding) -> io::Result<()> {
        let request_now = {
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.task_binding.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "local read control has already been bound",
                ));
            }
            state.task_binding = Some(task_binding.clone());
            state.requested
        };
        if request_now {
            task_binding.request();
        }
        Ok(())
    }
}

/// Run one caller-directed workspace read through the regular task host.
///
/// The frontend supplies only a UTF-8 relative path and a captured workspace.
/// Output is the existing metadata-only JSONL history and terminal outcome,
/// never the file text or the human CLI report. A nonzero return is not a
/// success, and setup errors may return without a terminal event. No provider,
/// saved configuration, checkpoint, or extra action is selected by this API.
pub fn run_tui_local_read(
    workspace: &LocalReadWorkspace,
    relative_path: &str,
    events: &mut dyn Write,
) -> io::Result<i32> {
    run_tui_local_read_cancellable(
        workspace,
        relative_path,
        events,
        &LocalReadCancellation::default(),
    )
}

/// Run the bounded read with a fresh control; never reuse a control for a later
/// invocation. The existing task host decides whether cancellation was observed.
pub fn run_tui_local_read_cancellable(
    workspace: &LocalReadWorkspace,
    relative_path: &str,
    events: &mut dyn Write,
    cancellation: &LocalReadCancellation,
) -> io::Result<i32> {
    LocalReadWorkspace::validate_path(relative_path)?;
    // Encode the single path as data in the existing CLI action grammar.
    // Never interpret a frontend-supplied line as an action or a shell command.
    let path = serde_json::to_string(relative_path).map_err(io::Error::other)?;
    let input = format!("read {path}\ncomplete\n");
    let args = [
        "--goal".into(),
        "Read a workspace file".into(),
        "--max-actions".into(),
        "2".into(),
        "--no-config".into(),
        "--permission-mode".into(),
        "ask".into(),
        "--json".into(),
        "--task-outcome-events".into(),
        "--task-history-events".into(),
    ];
    let session = TaskSession::with_workspace_root(Arc::clone(&workspace.0));
    super::task::run_pinned_local_task(
        &args,
        &mut input.as_bytes(),
        events,
        session,
        &|flag| cancellation.bind(flag),
        false,
    )
}

/// Run one explicitly selected local Ollama task through the pinned host.
/// This supports registered workspace reads only. It cannot request a new
/// grant, select another endpoint, load saved settings or read terminal input.
/// Automatic project guidance is disabled; file content requires an explicit read.
/// This adapter does not authenticate the process serving the local endpoint.
/// Callers must independently trust that endpoint and use a disposable workspace:
/// a permitted read can send its contents to the service. The event sink receives metadata,
/// not raw provider replies or workspace contents.
pub fn run_tui_local_model_read_only(
    workspace: &LocalReadWorkspace,
    model: &str,
    goal: &str,
    events: &mut dyn Write,
    cancellation: &LocalReadCancellation,
) -> io::Result<i32> {
    validate_tui_local_model_name(model)?;
    validate_model_goal(goal).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a bounded local model goal",
        )
    })?;
    let args = [
        "--no-config",
        "--permission-mode",
        "ask",
        "--provider",
        "ollama",
        "--model",
        model,
        "--goal",
        goal,
        "--max-actions",
        "2",
        "--json",
        "--task-start-event",
        "--task-history-events",
        "--task-outcome-events",
    ]
    .map(std::ffi::OsString::from);
    let session = TaskSession::with_workspace_root(Arc::clone(&workspace.0));
    super::task::run_pinned_local_task(
        &args,
        &mut io::empty(),
        events,
        session,
        &|flag| cancellation.bind(flag),
        true,
    )
}

/// An actual task outcome and optional final reply, separate from JSONL history.
pub struct SessionTurn {
    pub exit_code: i32,
    pub final_answer: Option<String>,
}

/// The single final assistant reply of this host invocation, correlated to
/// the actual TaskSession and turn. This is not a provider decision preview.
/// The tuple (session_id, task_id, turn_id) identifies this final reply only;
/// multiple assistant items within a turn require a separate item identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalMessage {
    pub session_id: uuid::Uuid,
    pub task_id: uuid::Uuid,
    pub turn_id: uuid::Uuid,
    pub text: String,
    /// True if the sanitized owner response exceeded the applicable delivery budget.
    pub truncated: bool,
}

pub struct MessageTurn {
    pub exit_code: i32,
    pub final_message: Option<FinalMessage>,
    /// An incomplete presentation stream does not invalidate this host result.
    /// Never replay task effects to recover an undelivered notification.
    pub event_delivery_error: Option<io::Error>,
}

/// Run one normal composer submission with an explicit session route and
/// the existing task host. The caller must have explicitly submitted `goal`.
/// Existing user authentication is available only to the task host; this API
/// does not write model defaults or enable permission prompts or shell tools.
pub fn run_tui_session_turn(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    events: &mut dyn Write,
    cancellation: &LocalReadCancellation,
) -> io::Result<SessionTurn> {
    let turn = run_session_message_turn(
        workspace,
        route,
        &[InputPart::Text(goal)],
        events,
        cancellation,
        SessionDelivery::LegacyOutcome,
    )?;
    Ok(SessionTurn {
        exit_code: turn.exit_code,
        final_answer: turn.final_message.map(|message| message.text),
    })
}

/// Same authorized host path as the legacy session turn, but preserves the
/// final answer identity for a renderer to reconcile with the actual turn.
/// The JSONL sink stays metadata-only, with final usage when supported.
/// No raw provider deltas are forwarded. Unsupported usage remains unknown.
/// This explicitly opted-in stream includes phase events: consumers must use
/// the matching frontend contract, not forward it to older version-1 readers.
/// The legacy session API retains its original event vocabulary.
pub fn run_tui_session_message_turn(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    events: &mut dyn Write,
    cancellation: &LocalReadCancellation,
) -> io::Result<MessageTurn> {
    run_session_message_turn(
        workspace,
        route,
        &[InputPart::Text(goal)],
        events,
        cancellation,
        SessionDelivery::MessageMetadata,
    )
}

/// Typed delivery of the same bounded metadata envelopes as the JSONL host.
/// The callback executes synchronously on the task worker. Consumers should
/// use bounded backpressure and return an error when disconnected.
/// Final assistant content is returned separately.
pub fn run_tui_session_message_events(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    cancellation: &LocalReadCancellation,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<MessageTurn> {
    let mut sink = FrontendFrameSink::new(deliver);
    run_tui_session_message_turn(workspace, route, goal, &mut sink, cancellation)
}

/// Explicitly opt into transient assistant text in addition to bounded metadata.
/// Do not persist or log transient text: it can differ from the final reply.
/// The callback executes synchronously on the task worker. Consumers should
/// use bounded backpressure and return an error when disconnected.
/// Final assistant content is still returned separately.
pub fn run_tui_session_streaming_message_events(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    cancellation: &LocalReadCancellation,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<TuiMessageTurn> {
    let mut sink = FrontendFrameSink::new(deliver);
    run_session_message_turn(
        workspace,
        route,
        &[InputPart::Text(goal)],
        &mut sink,
        cancellation,
        SessionDelivery::TransientTui,
    )
}

/// Work mode selected by the user, independent of Permissions. The selection
/// is copied once when a turn is admitted and cannot change mid-dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TuiWorkMode {
    Build,
    Plan,
}

impl TuiWorkMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Build => "Build",
            Self::Plan => "Plan",
        }
    }
}

/// Combined permission labels retained for the existing OpenTUI menu. Runtime
/// authorization still stores sandbox and approval as independent selections.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TuiWorkspacePermission {
    ReadOnly,
    Ask,
    Auto,
    FullAccess,
}

impl TuiWorkspacePermission {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReadOnly => "Read-only",
            Self::Ask => "Ask",
            Self::Auto => "Auto",
            Self::FullAccess => "Full Access",
        }
    }
}

/// Codex-compatible approval policy choice. It never grants sandbox capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TuiApprovalMode {
    Untrusted,
    OnRequest,
    Granular,
    GranularCategories(TuiGranularApprovals),
    Never,
}

/// Independent Codex granular-approval switches exposed to native frontends.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TuiGranularApprovals {
    pub sandbox_approval: bool,
    pub rules: bool,
    pub skill_approval: bool,
    pub request_permissions: bool,
    pub mcp_elicitations: bool,
}

impl TuiApprovalMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Untrusted => "Untrusted",
            Self::OnRequest => "On request",
            Self::Granular | Self::GranularCategories(_) => "Granular",
            Self::Never => "Never",
        }
    }

    /// Canonical value accepted by the shared Runtime's `--approval-policy` option.
    pub fn setting_value(self) -> String {
        use crate::tools::permission_policy::{ApprovalPolicy, GranularApprovalPolicy};

        let policy = match self {
            Self::Untrusted => ApprovalPolicy::UnlessTrusted,
            Self::OnRequest => ApprovalPolicy::OnRequest,
            Self::Granular => ApprovalPolicy::ALL[2],
            Self::GranularCategories(settings) => {
                ApprovalPolicy::Granular(GranularApprovalPolicy {
                    sandbox_approval: settings.sandbox_approval,
                    rules: settings.rules,
                    skill_approval: settings.skill_approval,
                    request_permissions: settings.request_permissions,
                    mcp_elicitations: settings.mcp_elicitations,
                })
            }
            Self::Never => ApprovalPolicy::Never,
        };
        policy.setting_value()
    }

    /// Parse the same canonical per-user approval setting for a trusted host
    /// frontend that explicitly selects a policy for its Runtime process.
    pub fn parse_setting(value: &str) -> Result<Self, &'static str> {
        use crate::tools::permission_policy::{ApprovalPolicy, GranularApprovalPolicy};

        Ok(match ApprovalPolicy::parse(value)? {
            ApprovalPolicy::UnlessTrusted => Self::Untrusted,
            ApprovalPolicy::OnRequest => Self::OnRequest,
            ApprovalPolicy::Granular(GranularApprovalPolicy {
                sandbox_approval,
                rules,
                skill_approval,
                request_permissions,
                mcp_elicitations,
            }) => Self::GranularCategories(TuiGranularApprovals {
                sandbox_approval,
                rules,
                skill_approval,
                request_permissions,
                mcp_elicitations,
            }),
            ApprovalPolicy::Never => Self::Never,
        })
    }

    const fn needs_approval_channel(self) -> bool {
        match self {
            Self::Never => false,
            Self::GranularCategories(settings) => {
                settings.sandbox_approval
                    || settings.rules
                    || settings.skill_approval
                    || settings.request_permissions
                    || settings.mcp_elicitations
            }
            Self::Untrusted | Self::OnRequest | Self::Granular => true,
        }
    }
}

/// Read the same per-user approval choice used by a fresh CLI task. A
/// frontend can relay individual decisions, but cannot change this policy.
pub fn session_approval_default() -> io::Result<TuiApprovalMode> {
    use crate::tools::permission_policy::{ApprovalPolicy, GranularApprovalPolicy};

    let policy = match super::settings::user_settings_paths() {
        Some(paths) => super::settings::load_permission_mode(&paths.permission_mode)
            .map_err(io::Error::other)?,
        None => ApprovalPolicy::OnRequest,
    };
    Ok(match policy {
        ApprovalPolicy::UnlessTrusted => TuiApprovalMode::Untrusted,
        ApprovalPolicy::OnRequest => TuiApprovalMode::OnRequest,
        ApprovalPolicy::Granular(GranularApprovalPolicy {
            sandbox_approval,
            rules,
            skill_approval,
            request_permissions,
            mcp_elicitations,
        }) => TuiApprovalMode::GranularCategories(TuiGranularApprovals {
            sandbox_approval,
            rules,
            skill_approval,
            request_permissions,
            mcp_elicitations,
        }),
        ApprovalPolicy::Never => TuiApprovalMode::Never,
    })
}

/// A filesystem sandbox selection independent of the edit-approval policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TuiSandboxScope {
    ReadOnly,
    Workspace,
    ExternalSandbox,
    DangerFullAccess,
}

impl TuiSandboxScope {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReadOnly => "Read-only",
            Self::Workspace => "Workspace",
            Self::ExternalSandbox => "External Sandbox",
            Self::DangerFullAccess => "Danger Full Access",
        }
    }
}

/// A session-level network selection that remains separate from the filesystem sandbox.
/// `Default` keeps the existing mode-specific default; an explicit choice is carried through
/// the same task policy as the selected sandbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TuiNetworkScope {
    Default,
    Restricted,
    Enabled,
}

impl TuiNetworkScope {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Default => "Default",
            Self::Restricted => "Restricted",
            Self::Enabled => "Enabled",
        }
    }
}

/// Immutable work mode and effective permissions for a single submitted turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TuiTurnAccess {
    mode: TuiWorkMode,
    build_scope: TuiSandboxScope,
    build_network: TuiNetworkScope,
    build_approval: TuiApprovalMode,
}

impl TuiTurnAccess {
    pub const fn effective_sandbox(self) -> TuiSandboxScope {
        match self.mode {
            TuiWorkMode::Plan => TuiSandboxScope::ReadOnly,
            TuiWorkMode::Build => self.build_scope,
        }
    }

    pub const fn effective_approval(self) -> TuiApprovalMode {
        self.build_approval
    }

    pub const fn effective_network(self) -> TuiNetworkScope {
        match self.build_network {
            TuiNetworkScope::Default => match self.effective_sandbox() {
                TuiSandboxScope::DangerFullAccess => TuiNetworkScope::Enabled,
                TuiSandboxScope::ReadOnly
                | TuiSandboxScope::Workspace
                | TuiSandboxScope::ExternalSandbox => TuiNetworkScope::Restricted,
            },
            selected => selected,
        }
    }

    /// Compatibility label for the existing renderer's combined permission
    /// display; the returned value does not replace the separate policies.
    pub const fn effective_permission(self) -> TuiWorkspacePermission {
        match self.effective_sandbox() {
            TuiSandboxScope::ReadOnly => TuiWorkspacePermission::ReadOnly,
            TuiSandboxScope::DangerFullAccess => TuiWorkspacePermission::FullAccess,
            TuiSandboxScope::Workspace | TuiSandboxScope::ExternalSandbox => {
                match self.effective_approval() {
                    TuiApprovalMode::Untrusted => TuiWorkspacePermission::Ask,
                    TuiApprovalMode::OnRequest
                    | TuiApprovalMode::Granular
                    | TuiApprovalMode::GranularCategories(_)
                    | TuiApprovalMode::Never => TuiWorkspacePermission::Auto,
                }
            }
        }
    }
}

/// Runtime-owned session selection. It does not change saved preferences or
/// affect other CLI/frontend invocations.
pub struct TuiWorkModeState(TuiTurnAccess);

impl TuiWorkModeState {
    pub fn new() -> Self {
        Self(TuiTurnAccess {
            mode: TuiWorkMode::Plan,
            build_scope: TuiSandboxScope::Workspace,
            build_network: TuiNetworkScope::Default,
            build_approval: TuiApprovalMode::OnRequest,
        })
    }

    pub fn selected(&self) -> TuiWorkMode {
        self.0.mode
    }

    pub fn build_sandbox(&self) -> TuiSandboxScope {
        self.0.build_scope
    }

    pub fn build_network(&self) -> TuiNetworkScope {
        self.0.build_network
    }

    pub fn build_approval(&self) -> TuiApprovalMode {
        self.0.build_approval
    }

    /// Combined label used by the existing renderer menu. Selecting it only
    /// updates the corresponding fields in the same Runtime-owned state.
    pub fn build_permission(&self) -> TuiWorkspacePermission {
        match self.0.build_scope {
            TuiSandboxScope::ReadOnly => TuiWorkspacePermission::ReadOnly,
            TuiSandboxScope::DangerFullAccess => TuiWorkspacePermission::FullAccess,
            TuiSandboxScope::Workspace | TuiSandboxScope::ExternalSandbox => {
                match self.0.build_approval {
                    TuiApprovalMode::Untrusted => TuiWorkspacePermission::Ask,
                    TuiApprovalMode::OnRequest
                    | TuiApprovalMode::Granular
                    | TuiApprovalMode::GranularCategories(_)
                    | TuiApprovalMode::Never => TuiWorkspacePermission::Auto,
                }
            }
        }
    }

    /// Apply one of the renderer's existing combined choices to the separate
    /// sandbox and approval policy axes.
    pub fn select_build_permission(
        &mut self,
        permission: TuiWorkspacePermission,
        supports_build_approvals: bool,
    ) -> io::Result<TuiWorkspacePermission> {
        match permission {
            TuiWorkspacePermission::ReadOnly => {
                self.select_build_sandbox(TuiSandboxScope::ReadOnly)?;
            }
            TuiWorkspacePermission::Ask => {
                self.select_build_sandbox(TuiSandboxScope::Workspace)?;
                self.select_build_approval(TuiApprovalMode::Untrusted, supports_build_approvals)?;
            }
            TuiWorkspacePermission::Auto => {
                self.select_build_sandbox(TuiSandboxScope::Workspace)?;
                self.select_build_approval(TuiApprovalMode::OnRequest, supports_build_approvals)?;
            }
            TuiWorkspacePermission::FullAccess => {
                self.select_build_sandbox(TuiSandboxScope::DangerFullAccess)?;
            }
        }
        Ok(permission)
    }

    pub fn select_build_sandbox(&mut self, scope: TuiSandboxScope) -> io::Result<TuiSandboxScope> {
        if scope == TuiSandboxScope::DangerFullAccess
            && self.0.build_network == TuiNetworkScope::Restricted
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Full Access cannot enforce restricted networking; choose Default or Enabled first",
            ));
        }
        self.0.build_scope = scope;
        Ok(self.0.effective_sandbox())
    }

    pub fn select_build_network(
        &mut self,
        network: TuiNetworkScope,
    ) -> io::Result<TuiNetworkScope> {
        if network == TuiNetworkScope::Restricted
            && self.0.build_scope == TuiSandboxScope::DangerFullAccess
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Full Access cannot enforce restricted networking",
            ));
        }
        self.0.build_network = network;
        Ok(self.0.effective_network())
    }

    /// Set how a Workspace-scoped Build requests permission for a file edit.
    /// Plan and Read-only sandbox selections never turn into write authority.
    pub fn select_build_approval(
        &mut self,
        approval: TuiApprovalMode,
        supports_build_approvals: bool,
    ) -> io::Result<TuiApprovalMode> {
        if approval.needs_approval_channel() && !supports_build_approvals {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the selected approval policy requires approval-channel support",
            ));
        }
        self.0.build_approval = approval;
        Ok(approval)
    }

    pub fn snapshot(&self) -> TuiTurnAccess {
        self.0
    }

    pub fn select(
        &mut self,
        mode: TuiWorkMode,
        supports_build_approvals: bool,
    ) -> io::Result<TuiWorkMode> {
        if mode == TuiWorkMode::Build
            && self.0.build_approval.needs_approval_channel()
            && !supports_build_approvals
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Build with this approval policy requires approval-channel support",
            ));
        }
        if mode == TuiWorkMode::Build
            && self.0.build_scope == TuiSandboxScope::DangerFullAccess
            && self.0.build_network == TuiNetworkScope::Restricted
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Full Access cannot enforce restricted networking",
            ));
        }
        self.0.mode = mode;
        Ok(self.0.mode)
    }
}

impl Default for TuiWorkModeState {
    fn default() -> Self {
        Self::new()
    }
}

/// Decision for one exact task action requiring approval under the immutable
/// runtime policy. This includes process execution requests; a frontend must
/// present the full bounded command and its working directory before returning
/// approval. Errors and unavailable prompts deny the action. The Runtime owns
/// policy evaluation and the one-shot grant.
pub type TuiActionApproval<'a> = crate::harness::execution::PermissionPrompt<'a>;

/// Compatibility alias for the action approval callback. Despite its legacy
/// name, the callback can receive process execution requests as well as edits.
pub type TuiBuildApproval<'a> = TuiActionApproval<'a>;

/// A separate presentation callback for provider-requested owner input.
/// It does not approve or authorize any workspace action.
pub type TuiAgentQuestionPrompt<'a> = crate::harness::execution::AgentQuestionPrompt<'a>;

pub fn run_tui_work_mode_message_events(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    mode: TuiWorkMode,
    cancellation: &LocalReadCancellation,
    approval: Option<&mut TuiActionApproval<'_>>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<TuiMessageTurn> {
    run_tui_access_message_events_internal(
        workspace,
        route,
        goal,
        TuiTurnAccess {
            mode,
            build_scope: TuiSandboxScope::Workspace,
            build_network: TuiNetworkScope::Default,
            build_approval: TuiApprovalMode::OnRequest,
        },
        None,
        cancellation,
        approval,
        None,
        deliver,
        SessionDelivery::MessageMetadata,
    )
}

#[cfg(feature = "interactive-host")]
#[allow(clippy::too_many_arguments)]
pub fn run_tui_work_mode_message_events_with_reasoning(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    mode: TuiWorkMode,
    reasoning: super::TuiReasoningTurn,
    cancellation: &LocalReadCancellation,
    approval: Option<&mut TuiActionApproval<'_>>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<TuiMessageTurn> {
    run_tui_access_message_events(
        workspace,
        route,
        goal,
        TuiTurnAccess {
            mode,
            build_scope: TuiSandboxScope::Workspace,
            build_network: TuiNetworkScope::Default,
            build_approval: TuiApprovalMode::OnRequest,
        },
        reasoning,
        cancellation,
        approval,
        deliver,
    )
}

/// One-use host authorization for an exact native turn. The untrusted model
/// never receives this value; a trusted frontend selection must mint it.
pub struct TuiFullAccessAuthorization {
    workspace: Arc<WorkspaceRoot>,
    route: crate::frontend::session_model::SessionModelRoute,
    goal: String,
    access: TuiTurnAccess,
    expires_at: std::time::Instant,
    session: Option<Weak<FullAccessSessionScope>>,
}

struct FullAccessSessionScope {
    workspace: Arc<WorkspaceRoot>,
    route: crate::frontend::session_model::SessionModelRoute,
}

/// An in-memory grant owned by one trusted native chat frontend. It is not
/// cloneable or persisted; dropping or revoking it invalidates unused proofs.
#[derive(Default)]
pub struct TuiFullAccessSession {
    scope: Option<Arc<FullAccessSessionScope>>,
}

impl TuiFullAccessSession {
    pub fn authorize_selection(
        &mut self,
        workspace: &LocalReadWorkspace,
        route: &crate::frontend::session_model::SessionModelRoute,
        access: TuiTurnAccess,
    ) -> io::Result<()> {
        // This is the explicit, disclosed danger-full-access sandbox choice, not
        // merely restoring a saved approval preference. Plan stays read-only.
        if !tui_full_access_supported(route)
            || access.build_scope != TuiSandboxScope::DangerFullAccess
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "danger-full-access cannot be granted on this route or scope",
            ));
        }
        self.scope = Some(Arc::new(FullAccessSessionScope {
            workspace: Arc::clone(&workspace.0),
            route: route.clone(),
        }));
        Ok(())
    }

    pub fn revoke(&mut self) {
        self.scope = None;
    }

    /// Issue a fresh one-use proof, still pinned to the exact turn and
    /// validated by the runtime before work starts.
    pub fn prepare_turn(
        &self,
        workspace: &LocalReadWorkspace,
        route: &crate::frontend::session_model::SessionModelRoute,
        goal: &str,
        access: TuiTurnAccess,
    ) -> io::Result<TuiFullAccessAuthorization> {
        let scope = self
            .scope
            .as_ref()
            .filter(|scope| Arc::ptr_eq(&scope.workspace, &workspace.0) && &scope.route == route)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "danger-full-access was not selected for this session and route",
                )
            })?;
        let mut proof =
            prepare_tui_full_access_authorization(workspace, route, goal, access, "yes")?;
        proof.session = Some(Arc::downgrade(scope));
        Ok(proof)
    }
}

pub fn tui_full_access_supported(
    route: &crate::frontend::session_model::SessionModelRoute,
) -> bool {
    cfg!(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows"
    )) && crate::brain::validate_model_name(&route.model).is_ok()
}

/// Prepare the turn authorization only after the user selects the disclosed
/// host-process mode on a trusted UI surface. Do not pass model text or saved settings.
pub fn prepare_tui_full_access_authorization(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    acknowledgement: &str,
) -> io::Result<TuiFullAccessAuthorization> {
    validate_full_access_consent(route, access, acknowledgement)?;
    prepare_text_input(&[InputPart::Text(goal)])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    Ok(TuiFullAccessAuthorization {
        workspace: Arc::clone(&workspace.0),
        route: route.clone(),
        goal: goal.to_owned(),
        access,
        expires_at: std::time::Instant::now() + std::time::Duration::from_secs(30),
        session: None,
    })
}

fn validate_full_access_consent(
    route: &crate::frontend::session_model::SessionModelRoute,
    access: TuiTurnAccess,
    acknowledgement: &str,
) -> io::Result<()> {
    if !tui_full_access_supported(route) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "danger-full-access host execution is unavailable on this platform or model route",
        ));
    }
    if access.effective_sandbox() != TuiSandboxScope::DangerFullAccess || acknowledgement != "yes" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "danger-full-access was not selected for this turn",
        ));
    }
    Ok(())
}

fn check_full_access_authorization(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    cancellation: &LocalReadCancellation,
    authorization: Option<TuiFullAccessAuthorization>,
) -> io::Result<()> {
    if access.effective_sandbox() != TuiSandboxScope::DangerFullAccess {
        return if authorization.is_none() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "danger-full-access authorization does not match this turn",
            ))
        };
    }
    if cancellation.requested() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "danger-full-access turn was canceled",
        ));
    }
    if !tui_full_access_supported(route) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "danger-full-access host execution is unavailable on this platform or model route",
        ));
    }
    if !authorization.is_some_and(|proof| {
        Arc::ptr_eq(&workspace.0, &proof.workspace)
            && &proof.route == route
            && proof.goal == goal
            && proof.access == access
            && proof
                .session
                .as_ref()
                .is_none_or(|scope| scope.upgrade().is_some())
            && std::time::Instant::now() < proof.expires_at
    }) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "danger-full-access requires a fresh host authorization for this exact turn",
        ));
    }
    Ok(())
}

/// The frontend can provide an approval channel, but it never chooses whether
/// dispatch asks: only the runtime's immutable effective permission does.
#[cfg(feature = "interactive-host")]
#[allow(clippy::too_many_arguments)]
pub fn run_tui_access_message_events(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    reasoning: super::TuiReasoningTurn,
    cancellation: &LocalReadCancellation,
    approval: Option<&mut TuiActionApproval<'_>>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<TuiMessageTurn> {
    run_tui_access_message_events_with_full_access(
        workspace,
        route,
        goal,
        access,
        reasoning,
        cancellation,
        approval,
        None,
        deliver,
    )
}

#[cfg(feature = "interactive-host")]
#[allow(clippy::too_many_arguments)]
pub fn run_tui_access_message_events_with_full_access(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    reasoning: super::TuiReasoningTurn,
    cancellation: &LocalReadCancellation,
    approval: Option<&mut TuiActionApproval<'_>>,
    authorization: Option<TuiFullAccessAuthorization>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<TuiMessageTurn> {
    run_tui_access_message_events_internal(
        workspace,
        route,
        goal,
        access,
        reasoning.value_for(route)?,
        cancellation,
        approval,
        authorization,
        deliver,
        SessionDelivery::MessageMetadata,
    )
}

/// Opt the native renderer into provisional text without changing the
/// effective permission or the requirements for danger-full-access authorization.
#[cfg(feature = "interactive-host")]
#[allow(clippy::too_many_arguments)]
pub fn run_tui_access_streaming_message_events(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    reasoning: super::TuiReasoningTurn,
    cancellation: &LocalReadCancellation,
    approval: Option<&mut TuiActionApproval<'_>>,
    authorization: Option<TuiFullAccessAuthorization>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<TuiMessageTurn> {
    run_tui_access_message_events_internal(
        workspace,
        route,
        goal,
        access,
        reasoning.value_for(route)?,
        cancellation,
        approval,
        authorization,
        deliver,
        SessionDelivery::TransientTui,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_tui_access_message_events_internal(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    reasoning: Option<bool>,
    cancellation: &LocalReadCancellation,
    approval: Option<&mut TuiActionApproval<'_>>,
    authorization: Option<TuiFullAccessAuthorization>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
    delivery: SessionDelivery,
) -> io::Result<TuiMessageTurn> {
    check_full_access_authorization(workspace, route, goal, access, cancellation, authorization)?;
    let mut sink = FrontendFrameSink::new(deliver);
    let input = [InputPart::Text(goal)];
    let approval = match (access.effective_approval(), approval) {
        (TuiApprovalMode::Never, _) => None,
        (TuiApprovalMode::OnRequest, approval) => approval,
        (mode, Some(approval)) if mode.needs_approval_channel() => Some(approval),
        (mode, None) if mode.needs_approval_channel() => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the selected approval policy requires approval-channel support",
            ));
        }
        _ => None,
    };
    run_session_message_turn_with_mode(
        workspace,
        route,
        &input,
        &mut sink,
        cancellation,
        delivery,
        Some(access.mode),
        reasoning,
        access.effective_approval(),
        access.effective_sandbox(),
        access.effective_network(),
        approval,
    )
}

/// The authoritative turn result and a separate checkpoint write outcome.
pub struct ChatMessageTurn {
    pub turn: MessageTurn,
    pub save_error: Option<io::Error>,
    pub context: super::ChatContextReport,
    pub title_job: Option<super::ThreadTitleJob>,
    pub title_error: Option<io::Error>,
}

/// Execute a submission through the existing task host while borrowing the
/// chat's TaskSession. No new TaskSession is created here. The read-only
/// permission boundary and existing per-invocation cancellation are retained.
///
/// Previous completed user messages and canonical final replies are projected
/// into the model goal under a conservative catalog-derived history budget.
/// When the estimated budget is exceeded, a tool-free semantic summary is
/// prepared using the authorized connection. This is not provider-native replay.
pub fn run_chat_session_message_events(
    chat: &mut super::ChatSession,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    cancellation: &LocalReadCancellation,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<ChatMessageTurn> {
    run_chat_session_message_events_internal(
        chat,
        route,
        goal,
        cancellation,
        deliver,
        TuiTurnAccess {
            mode: TuiWorkMode::Plan,
            build_scope: TuiSandboxScope::ReadOnly,
            build_network: TuiNetworkScope::Restricted,
            build_approval: TuiApprovalMode::OnRequest,
        },
        true,
        None,
        None,
        false,
        false,
        None,
        false,
        false,
        true,
    )
}

/// Execute a retained chat turn with the same host-selected access and
/// one-shot approval path used by the native TUI. The frontend relays a
/// decision for each exact action; it cannot change the selected policy after
/// the turn starts. Danger Full Access still requires the separate native
/// host authorization flow and is rejected by this entry point.
pub fn run_chat_session_access_message_events<'approval>(
    chat: &mut super::ChatSession,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    cancellation: &LocalReadCancellation,
    approval: Option<&'approval mut TuiActionApproval<'approval>>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<ChatMessageTurn> {
    run_chat_session_access_internal(
        chat,
        route,
        goal,
        access,
        cancellation,
        approval,
        deliver,
        false,
    )
}

/// Negotiated trusted App Server host with explicit background cleanup controls.
/// A capability does not change the host-selected sandbox or approval policy.
pub fn run_chat_session_background_message_events<'approval>(
    chat: &mut super::ChatSession,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    cancellation: &LocalReadCancellation,
    approval: Option<&'approval mut TuiActionApproval<'approval>>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<ChatMessageTurn> {
    run_chat_session_access_internal(
        chat,
        route,
        goal,
        access,
        cancellation,
        approval,
        deliver,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_chat_session_access_internal<'approval>(
    chat: &mut super::ChatSession,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    cancellation: &LocalReadCancellation,
    approval: Option<&'approval mut TuiActionApproval<'approval>>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
    allow_background: bool,
) -> io::Result<ChatMessageTurn> {
    if access.effective_sandbox() == TuiSandboxScope::DangerFullAccess {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Danger Full Access requires its separate host authorization flow",
        ));
    }
    if access.effective_approval().needs_approval_channel() && approval.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the selected approval policy requires approval-channel support",
        ));
    }
    let workspace_reads_only = access.effective_sandbox() == TuiSandboxScope::ReadOnly;
    run_chat_session_message_events_internal(
        chat,
        route,
        goal,
        cancellation,
        deliver,
        access,
        workspace_reads_only,
        approval,
        None,
        false,
        false,
        None,
        false,
        allow_background
            && access.mode == TuiWorkMode::Build
            && access.effective_sandbox() == TuiSandboxScope::Workspace,
        true,
    )
}

/// A trusted, local App Server host may observe public answer and owner-tool
/// events from a retained chat. A negotiated presentation channel does not
/// grant Full Access; enable it only with the same one-use proof required
/// by native chat. Background retention is available only to a trusted host
/// that implements explicit lifetime, transition and teardown controls; it
/// never expands sandbox or process policy.
#[cfg(feature = "app-server")]
#[allow(clippy::too_many_arguments)]
pub fn run_chat_session_owner_presentation_events<'approval>(
    workspace: &LocalReadWorkspace,
    chat: &mut super::ChatSession,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    cancellation: &LocalReadCancellation,
    approval: Option<&'approval mut TuiActionApproval<'approval>>,
    authorization: Option<TuiFullAccessAuthorization>,
    owner_presentation: bool,
    allow_background: bool,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<ChatMessageTurn> {
    verify_presentation_capture(workspace, chat)?;
    if let Err(cause) =
        check_full_access_authorization(workspace, route, goal, access, cancellation, authorization)
    {
        chat.close_background_for_transition()?;
        return Err(cause);
    }
    // Preserve the existing read-only session contract: OnRequest can
    // operate without a negotiated prompt channel, but cannot approve a
    // requested action. Other approval modes still require their channel.
    let read_only_on_request = access.effective_sandbox() == TuiSandboxScope::ReadOnly
        && access.effective_approval() == TuiApprovalMode::OnRequest;
    if access.effective_approval().needs_approval_channel()
        && approval.is_none()
        && !read_only_on_request
    {
        chat.close_background_for_transition()?;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the selected approval policy requires approval-channel support",
        ));
    }
    run_chat_session_message_events_internal(
        chat,
        route,
        goal,
        cancellation,
        deliver,
        access,
        access.effective_sandbox() == TuiSandboxScope::ReadOnly,
        approval,
        None,
        true,
        owner_presentation,
        None,
        false,
        owner_background_requested(access, allow_background),
        false,
    )
}

#[cfg(feature = "app-server")]
fn owner_background_requested(access: TuiTurnAccess, allow_background: bool) -> bool {
    allow_background
        && access.mode == TuiWorkMode::Build
        && matches!(
            access.effective_sandbox(),
            TuiSandboxScope::Workspace | TuiSandboxScope::DangerFullAccess
        )
}

#[cfg(all(test, feature = "app-server"))]
#[test]
fn owner_background_opt_in_cannot_expand_host_access() {
    let mut access = TuiWorkModeState::default();
    assert!(!owner_background_requested(access.snapshot(), true));
    access.select(TuiWorkMode::Build, true).unwrap();
    assert!(!owner_background_requested(access.snapshot(), false));
    assert!(owner_background_requested(access.snapshot(), true));
    access
        .select_build_sandbox(TuiSandboxScope::ExternalSandbox)
        .unwrap();
    assert!(!owner_background_requested(access.snapshot(), true));
    access
        .select_build_sandbox(TuiSandboxScope::DangerFullAccess)
        .unwrap();
    // Only after separate Full Access proof has already been consumed.
    assert!(owner_background_requested(access.snapshot(), true));
    access.select(TuiWorkMode::Plan, true).unwrap();
    assert!(!owner_background_requested(access.snapshot(), true));
}

#[cfg(any(feature = "interactive-host", feature = "app-server"))]
fn verify_presentation_capture(
    workspace: &LocalReadWorkspace,
    chat: &mut super::ChatSession,
) -> io::Result<()> {
    let result = workspace.verify_captured_path().and_then(|()| {
        if chat.matches_presentation_capture(workspace.0.as_ref()) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "chat workspace capture does not match",
            ))
        }
    });
    if result.is_err() {
        chat.close_background_for_transition()?;
    }
    result
}

/// A native renderer may retain provisional answers and selected reasoning in
/// the same host-owned chat used by App Server, with the existing one-use
/// Full Access proof and strict workspace/connection checks.
#[cfg(feature = "interactive-host")]
#[allow(clippy::too_many_arguments)]
pub fn run_retained_tui_streaming_message_events<'approval>(
    workspace: &LocalReadWorkspace,
    chat: &mut super::ChatSession,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    reasoning: super::TuiReasoningTurn,
    cancellation: &LocalReadCancellation,
    approval: Option<&'approval mut TuiActionApproval<'approval>>,
    authorization: Option<TuiFullAccessAuthorization>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<ChatMessageTurn> {
    run_retained_tui_streaming_message_events_with_question(
        workspace,
        chat,
        route,
        goal,
        access,
        reasoning,
        cancellation,
        approval,
        None,
        authorization,
        deliver,
    )
}

/// The retained native-chat path with a host-owned question form callback.
#[cfg(feature = "interactive-host")]
#[allow(clippy::too_many_arguments)]
pub fn run_retained_tui_streaming_message_events_with_question<'approval, 'question>(
    workspace: &LocalReadWorkspace,
    chat: &mut super::ChatSession,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    reasoning: super::TuiReasoningTurn,
    cancellation: &LocalReadCancellation,
    approval: Option<&'approval mut TuiActionApproval<'approval>>,
    question: Option<&'question mut TuiAgentQuestionPrompt<'question>>,
    authorization: Option<TuiFullAccessAuthorization>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<ChatMessageTurn> {
    run_retained_tui_streaming_internal(
        workspace,
        chat,
        route,
        goal,
        access,
        reasoning,
        cancellation,
        approval,
        question,
        authorization,
        deliver,
    )
}

#[cfg(feature = "interactive-host")]
#[allow(clippy::too_many_arguments)]
fn run_retained_tui_streaming_internal<'approval, 'question>(
    workspace: &LocalReadWorkspace,
    chat: &mut super::ChatSession,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    reasoning: super::TuiReasoningTurn,
    cancellation: &LocalReadCancellation,
    approval: Option<&'approval mut TuiActionApproval<'approval>>,
    question: Option<&'question mut TuiAgentQuestionPrompt<'question>>,
    authorization: Option<TuiFullAccessAuthorization>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<ChatMessageTurn> {
    // Compare live capabilities, not paths, including a chat restored
    // from the explicitly captured workspace.
    verify_presentation_capture(workspace, chat)?;
    let reasoning = match reasoning.value_for(route) {
        Ok(reasoning) => reasoning,
        Err(cause) => {
            chat.close_background_for_transition()?;
            return Err(cause);
        }
    };
    if let Err(cause) =
        check_full_access_authorization(workspace, route, goal, access, cancellation, authorization)
    {
        chat.close_background_for_transition()?;
        return Err(cause);
    }
    let approval = match (access.effective_approval(), approval) {
        (TuiApprovalMode::Never, _) => None,
        (TuiApprovalMode::OnRequest, approval) => approval,
        (mode, None) if mode.needs_approval_channel() => {
            chat.close_background_for_transition()?;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the selected approval policy requires approval-channel support",
            ));
        }
        (_, approval) => approval,
    };
    run_chat_session_message_events_internal(
        chat,
        route,
        goal,
        cancellation,
        deliver,
        access,
        access.effective_sandbox() == TuiSandboxScope::ReadOnly,
        approval,
        question,
        true,
        true,
        reasoning,
        access.mode == TuiWorkMode::Plan,
        access.mode == TuiWorkMode::Build,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_chat_session_message_events_internal<'approval, 'question>(
    chat: &mut super::ChatSession,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    cancellation: &LocalReadCancellation,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
    access: TuiTurnAccess,
    workspace_reads_only: bool,
    approval: Option<&'approval mut TuiActionApproval<'approval>>,
    question: Option<&'question mut TuiAgentQuestionPrompt<'question>>,
    allow_catalog: bool,
    stream_answers: bool,
    reasoning: Option<bool>,
    plan_mode: bool,
    allow_background: bool,
    generate_title: bool,
) -> io::Result<ChatMessageTurn> {
    let profile_source = match prepare_session_route_source(route, allow_catalog) {
        Ok(source) => source,
        Err(cause) => {
            chat.close_background_for_transition()?;
            return Err(cause);
        }
    };
    // Protocol adapters own negotiated presentation support; opaque routes remain final-only.
    let frontend_answers = stream_answers;
    validate_model_goal(goal)?;
    let first_submission = !chat.has_first_submission();
    let previous_count = chat.session().list_tasks().len();
    let context_report = std::cell::RefCell::new(None);
    let args = session_turn_arguments_with_policy(
        route,
        goal,
        access.effective_approval(),
        access.effective_sandbox(),
        access.effective_network(),
    );
    let admitted = std::cell::Cell::new(false);
    let prepared = std::cell::RefCell::new(None);
    let title = std::cell::RefCell::new(None);
    let mut deliver_admission = |frame: crate::streaming::StreamEnvelope| {
        let starting = matches!(
            frame.event,
            crate::streaming::StreamEvent::TurnStarted { .. }
        );
        if starting && !admitted.get() && cancellation.requested() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "chat admission cancelled",
            ));
        }
        deliver(frame)?;
        if starting && !admitted.replace(true) && !cancellation.requested() {
            *title.borrow_mut() = prepared.borrow_mut().take().map(
                |request: io::Result<super::thread_title::PreparedTitle>| {
                    request.and_then(super::thread_title::PreparedTitle::start)
                },
            );
        }
        Ok(())
    };
    let mut sink = FrontendFrameSink::new(&mut deliver_admission);
    let answer = std::cell::RefCell::new(None);
    let execution = super::task::run_pinned_frontend_task_in_chat(
        &args,
        &mut sink,
        super::task::RetainedChat {
            chat,
            route,
            plan_mode,
            report_process_settlement: stream_answers || allow_background,
            // Only the host-validated retained interactive chat owns output;
            // background leases or metadata access alone never authorize payloads.
            owner_tool_output: stream_answers,
            // Only hosts implementing explicit lifecycle controls opt in.
            allow_background,
            cancelled: &|| cancellation.requested(),
            report: &context_report,
            on_admission: &|admitted, source| {
                // Title generation is independent of owner presentation.
                // Hosts without a title consumer keep the durable fallback.
                if first_submission && generate_title && !cancellation.requested() {
                    *prepared.borrow_mut() = Some(super::thread_title::PreparedTitle::prepare(
                        admitted, source,
                    ));
                }
            },
        },
        &|flag| cancellation.bind(flag),
        &|session_id, task_id, turn_id, result| {
            *answer.borrow_mut() =
                Some(retained_final_message(session_id, task_id, turn_id, result));
        },
        workspace_reads_only,
        approval,
        question,
        profile_source,
        reasoning,
        frontend_answers,
    );
    let unadmitted_policy_cleanup = if !admitted.get() {
        chat.settle_unadmitted_owner_refusal(execution.as_ref().err())
    } else {
        Ok(())
    };
    if !admitted.get() {
        // No decision or title request can run before the initial delivery
        // succeeds. Roll back only the new, unexecuted task.
        chat.restore_unadmitted(previous_count, first_submission)?;
    }
    let turn = match complete_frontend_result(execution, answer.into_inner()) {
        Ok(turn) => turn,
        Err(cause) => {
            let background_cleanup = if admitted.get() {
                chat.close_background_for_transition()
            } else {
                unadmitted_policy_cleanup
            };
            // Even if cleanup evidence is uncertain, finish recording the
            // actual admitted task failure and keep the durable marker.
            if let Err(recovery) = chat.finalize_failed_submission(previous_count, first_submission)
            {
                return Err(io::Error::new(
                    cause.kind(),
                    format!("{cause}; chat recovery failed: {}", recovery.kind()),
                ));
            }
            background_cleanup?;
            return Err(cause);
        }
    };
    let save_error = if turn.exit_code != 0 {
        chat.finalize_failed_submission(previous_count, first_submission)
            .err()
    } else {
        chat.save().err()
    };
    let (title_job, title_error) = if save_error.is_none() && !cancellation.requested() {
        match title.into_inner() {
            Some(Ok(job)) => (Some(job), None),
            Some(Err(error)) => (None, Some(error)),
            None => (None, None),
        }
    } else {
        (None, None)
    };
    Ok(ChatMessageTurn {
        turn,
        save_error,
        context: context_report
            .into_inner()
            .ok_or_else(|| io::Error::other("runtime did not prepare chat context"))?,
        title_job,
        title_error,
    })
}

/// Submit ordered input against the existing explicit session route. Text is
/// the only executable input today; asset references never cause I/O. The
/// caller still owns the surrounding thread/UI, and receives typed metadata.
#[cfg(feature = "interactive-host")]
pub fn run_session_input_events(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    input: &[InputPart<'_>],
    cancellation: &LocalReadCancellation,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<MessageTurn> {
    let mut sink = FrontendFrameSink::new(deliver);
    run_session_message_turn(
        workspace,
        route,
        input,
        &mut sink,
        cancellation,
        SessionDelivery::TypedInputMetadata,
    )
}

// JsonlSink writes one encoded envelope and flushes it. Adapt that existing
// transport here, not in each renderer. No unbounded capture or second bus.
const FRONTEND_FRAME_LIMIT: usize = 16 * 1024;

struct FrontendFrameSink<'a> {
    deliver: &'a mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
    pending: Vec<u8>,
    next_sequence: u64,
    failed: bool,
}

impl<'a> FrontendFrameSink<'a> {
    fn new(deliver: &'a mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>) -> Self {
        Self {
            deliver,
            pending: Vec::new(),
            next_sequence: 1,
            failed: false,
        }
    }
}

impl Write for FrontendFrameSink<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.failed || bytes.len() > FRONTEND_FRAME_LIMIT.saturating_sub(self.pending.len()) {
            self.failed = true;
            return Err(io::Error::other("frontend event transport unavailable"));
        }
        self.pending.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("frontend event transport unavailable"));
        }
        if self.pending.is_empty() {
            return Ok(());
        }
        let result = (|| {
            if self.pending.last() != Some(&b'\n') {
                return Err(io::Error::other("incomplete frontend event"));
            }
            let event: crate::streaming::StreamEnvelope = serde_json::from_slice(&self.pending)
                .map_err(|_| io::Error::other("invalid frontend event"))?;
            if event.version != crate::streaming::STREAM_ENVELOPE_VERSION
                || event.sequence != self.next_sequence
            {
                return Err(io::Error::other("unexpected frontend event sequence"));
            }
            let next = self
                .next_sequence
                .checked_add(1)
                .ok_or_else(|| io::Error::other("frontend event sequence exhausted"))?;
            (self.deliver)(event)?;
            self.next_sequence = next;
            Ok(())
        })();
        self.failed = result.is_err();
        self.pending.clear();
        result
    }
}

/// The shared typed-input route keeps its model preflight and metadata-only
/// contract. Transient answer text is opted into by the dedicated native TUI.
#[derive(Clone, Copy)]
enum SessionDelivery {
    LegacyOutcome,
    MessageMetadata,
    TransientTui,
    #[cfg(any(feature = "interactive-host", test))]
    TypedInputMetadata,
}

impl SessionDelivery {
    const fn report_usage(self) -> bool {
        !matches!(self, Self::LegacyOutcome)
    }

    #[cfg(any(feature = "interactive-host", test))]
    const fn allows_catalog_profile(self) -> bool {
        !matches!(self, Self::TypedInputMetadata)
    }

    #[cfg(not(any(feature = "interactive-host", test)))]
    const fn allows_catalog_profile(self) -> bool {
        // Headless builds have no separate typed-input frontend entry point.
        true
    }

    const fn stream_answers(self) -> bool {
        matches!(self, Self::TransientTui)
    }
}

fn run_session_message_turn(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    input: &[InputPart<'_>],
    events: &mut dyn Write,
    cancellation: &LocalReadCancellation,
    delivery: SessionDelivery,
) -> io::Result<MessageTurn> {
    run_session_message_turn_with_mode(
        workspace,
        route,
        input,
        events,
        cancellation,
        delivery,
        None,
        None,
        TuiApprovalMode::OnRequest,
        TuiSandboxScope::ReadOnly,
        TuiNetworkScope::Default,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_session_message_turn_with_mode(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    input: &[InputPart<'_>],
    events: &mut dyn Write,
    cancellation: &LocalReadCancellation,
    delivery: SessionDelivery,
    mode: Option<TuiWorkMode>,
    reasoning: Option<bool>,
    approval_mode: TuiApprovalMode,
    sandbox_scope: TuiSandboxScope,
    network_scope: TuiNetworkScope,
    approval: Option<&mut TuiActionApproval<'_>>,
) -> io::Result<MessageTurn> {
    #[cfg(not(feature = "interactive-host"))]
    let _ = reasoning;
    let goal = prepare_text_input(input)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let profile_source = prepare_session_route_source(route, delivery.allows_catalog_profile())?;
    let plan_goal;
    let goal = if mode == Some(TuiWorkMode::Plan) {
        plan_goal = format!("Plan this request. Inspect only as needed and return an actionable plan; do not implement it.\n\nUser request:\n{goal}");
        plan_goal.as_str()
    } else {
        goal
    };
    let args = session_turn_arguments_with_policy(
        route,
        goal,
        approval_mode,
        sandbox_scope,
        network_scope,
    );
    let session = TaskSession::with_workspace_root(Arc::clone(&workspace.0));
    let answer = std::cell::RefCell::new(None);
    let mut approval = approval;
    let has_approval = approval.is_some();
    let mut relay = |task_id, turn_id, action: &crate::agent_loop::WorkspaceAction| {
        approval.as_deref_mut().ok_or(())?(task_id, turn_id, action)
    };
    let execution = super::task::run_pinned_frontend_task_with_build_prompt(
        &args,
        events,
        session,
        &|flag| cancellation.bind(flag),
        &|session_id, task_id, turn_id, result| {
            *answer.borrow_mut() = Some(final_message(session_id, task_id, turn_id, result));
        },
        super::task::PinnedFrontendOptions {
            frontend_usage: delivery.report_usage(),
            frontend_answers: delivery.stream_answers(),
            profile_source,
            #[cfg(feature = "interactive-host")]
            reasoning,
            workspace_reads_only: sandbox_scope == TuiSandboxScope::ReadOnly,
            workspace_build_prompt: has_approval.then_some(&mut relay),
        },
    );
    complete_frontend_result(execution, answer.into_inner())
}

pub(super) fn prepare_session_route_source(
    route: &crate::frontend::session_model::SessionModelRoute,
    allow_catalog: bool,
) -> io::Result<Option<crate::brain::ModelDecisionSource>> {
    use crate::brain::ModelProvider;
    Ok(
        if let Some(provider) = ModelProvider::parse(&route.provider) {
            crate::brain::validate_model_name_for_provider(&route.model, provider)
                .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
            if !crate::catalog_data::builtin_text_tool_session_supported(
                &route.provider,
                &route.model,
            )
            .map_err(io::Error::other)?
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    InputError::IncompatibleTextToolModel,
                ));
            }
            None
        } else {
            if !allow_catalog {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected a built-in session provider",
                ));
            }
            #[cfg(any(feature = "interactive-host", feature = "app-server"))]
            {
                Some(super::model_selection::prepare_session_profile_source(
                    &route.provider,
                    &route.model,
                    SESSION_MAX_ACTIONS,
                    route.connection_binding,
                )?)
            }
            #[cfg(not(any(feature = "interactive-host", feature = "app-server")))]
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "catalog session providers require an interactive host or App Server",
            ));
        },
    )
}

fn complete_frontend_result(
    execution: io::Result<i32>,
    final_message: Option<FinalMessage>,
) -> io::Result<MessageTurn> {
    let (exit_code, event_delivery_error) = match execution {
        Ok(code) => (code, None),
        Err(cause) => {
            let Some(failure) = cause
                .get_ref()
                .and_then(|error| error.downcast_ref::<super::task::FrontendDeliveryFailure>())
            else {
                return Err(cause);
            };
            (failure.exit_code, Some(cause))
        }
    };
    Ok(MessageTurn {
        exit_code,
        final_message,
        event_delivery_error,
    })
}

const SESSION_MAX_ACTIONS: usize = 4;

#[cfg(test)]
fn session_turn_arguments(
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
) -> Vec<std::ffi::OsString> {
    session_turn_arguments_with_policy(
        route,
        goal,
        TuiApprovalMode::OnRequest,
        TuiSandboxScope::ReadOnly,
        TuiNetworkScope::Default,
    )
}

fn session_turn_arguments_with_policy(
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    approval_mode: TuiApprovalMode,
    sandbox_scope: TuiSandboxScope,
    network_scope: TuiNetworkScope,
) -> Vec<std::ffi::OsString> {
    // This sink carries bounded metadata. The host delivers the final reply
    // separately, so raw provider deltas must never compete with the outcome.
    let (sandbox, default_network) = match sandbox_scope {
        TuiSandboxScope::ReadOnly => (SandboxMode::ReadOnly, NetworkPolicy::Restricted),
        TuiSandboxScope::Workspace => (SandboxMode::WorkspaceWrite, NetworkPolicy::Restricted),
        TuiSandboxScope::ExternalSandbox => {
            (SandboxMode::ExternalSandbox, NetworkPolicy::Restricted)
        }
        TuiSandboxScope::DangerFullAccess => {
            (SandboxMode::DangerFullAccess, NetworkPolicy::Enabled)
        }
    };
    let network = match network_scope {
        TuiNetworkScope::Default => default_network,
        TuiNetworkScope::Restricted => NetworkPolicy::Restricted,
        TuiNetworkScope::Enabled => NetworkPolicy::Enabled,
    };
    let approval = approval_mode.setting_value();
    [
        "--approval-policy",
        &approval,
        "--sandbox-mode",
        sandbox.as_str(),
        "--network-policy",
        network.as_str(),
        "--provider",
        &route.provider,
        "--model",
        &route.model,
        "--goal",
        goal,
        "--max-actions",
        &SESSION_MAX_ACTIONS.to_string(),
        "--json",
        "--task-start-event",
        "--task-history-events",
        "--task-outcome-events",
    ]
    .map(std::ffi::OsString::from)
    .into()
}

fn retained_final_message(
    session_id: uuid::Uuid,
    task_id: uuid::Uuid,
    turn_id: uuid::Uuid,
    result: &str,
) -> FinalMessage {
    let mut text = String::with_capacity(
        result
            .len()
            .min(crate::streaming::MAX_FRONTEND_RESULT_BYTES),
    );
    let mut truncated = false;
    for ch in super::task::answer_chars(result) {
        if ch.len_utf8() > crate::streaming::MAX_FRONTEND_RESULT_BYTES - text.len() {
            truncated = true;
            break;
        }
        text.push(ch);
    }
    FinalMessage {
        session_id,
        task_id,
        turn_id,
        text,
        truncated,
    }
}

fn final_message(
    session_id: uuid::Uuid,
    task_id: uuid::Uuid,
    turn_id: uuid::Uuid,
    result: &str,
) -> FinalMessage {
    let mut clean = super::task::answer_chars(result);
    let text = clean.by_ref().take(super::task::ANSWER_LIMIT).collect();
    FinalMessage {
        session_id,
        task_id,
        turn_id,
        text,
        truncated: clean.next().is_some(),
    }
}

fn validate_model_goal(goal: &str) -> io::Result<()> {
    prepare_text_input(&[InputPart::Text(goal)])
        .map(|_| ())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

/// Validate a local pilot model before starting a task.
pub(super) fn validate_tui_local_model_name(model: &str) -> io::Result<()> {
    crate::brain::validate_model_name_for_provider(model, crate::brain::ModelProvider::Ollama)
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    // The pilot accepts local names/tags, not endpoint-like strings or paths.
    if !model
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !model
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || b"-._/:".contains(&ch))
        || model.contains("://")
        || model.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a local Ollama model name",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tool_frame_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn native_chat_capture_preserves_workspace_identity() {
        let dir = crate::test_support::TempDir::with_prefix("rejentt-native-chat-capture-");
        let native = LocalReadWorkspace::capture_session(dir.path()).unwrap();
        let reference = capture_workspace_root_at(dir.path()).unwrap();
        assert_eq!(native.0.identity().unwrap(), reference.identity().unwrap());
        assert!(LocalReadWorkspace::capture_session(Path::new("relative-workspace")).is_err());
        assert_eq!(
            LocalReadWorkspace::capture(dir.path())
                .unwrap()
                .0
                .identity()
                .unwrap(),
            native.0.identity().unwrap()
        );
    }

    #[test]
    #[cfg(all(
        feature = "interactive-host",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    fn captured_native_chat_does_not_follow_workspace_path_replacement() {
        let parent =
            crate::test_support::TempDir::with_prefix("rejentt-captured-chat-replacement-");
        let path = parent.path().join("workspace");
        let moved = parent.path().join("captured-workspace");
        std::fs::create_dir(&path).unwrap();

        let captured = LocalReadWorkspace::capture_session(&path).unwrap();
        let original = captured.new_chat().unwrap();
        let original_id = original.thread_id();
        drop(original);

        std::fs::rename(&path, &moved).unwrap();
        std::fs::create_dir(&path).unwrap();
        let replacement = LocalReadWorkspace::capture_session(&path).unwrap();
        let replacement_chat = replacement.new_chat().unwrap();
        let replacement_id = replacement_chat.thread_id();

        assert!(captured.list_recent_chats(20).is_err());
        assert!(captured.resume_chat(original_id).is_err());
        assert!(captured.resume_chat(replacement_id).is_err());
    }

    #[test]
    #[cfg(all(
        feature = "interactive-host",
        any(target_os = "linux", target_os = "macos")
    ))]
    fn native_retained_chat_rejects_other_capture_and_unconfirmed_full_access() {
        use crate::frontend::session_model::SessionModelRoute;
        let dir = crate::test_support::TempDir::with_prefix("rejentt-native-retained-");
        let workspace = LocalReadWorkspace::capture(dir.path()).unwrap();
        let other_capture = LocalReadWorkspace::capture(dir.path()).unwrap();
        let state = crate::test_support::TempDir::with_prefix("rejentt-native-retained-state-");
        let mut chat = super::super::ChatSession::create_with_session(
            TaskSession::with_workspace_root(Arc::clone(&workspace.0)),
            state.path(),
        )
        .unwrap();
        let route = SessionModelRoute {
            provider: "ollama".into(),
            model: "fixture-model".into(),
            connection_binding: None,
        };
        let mut mode = TuiWorkModeState::default();
        mode.select(TuiWorkMode::Build, true).unwrap();
        mode.select_build_sandbox(TuiSandboxScope::DangerFullAccess)
            .unwrap();
        let reasoning = super::super::TuiReasoningState::default().snapshot(&route);
        let cancellation = LocalReadCancellation::default();
        let proof = prepare_tui_full_access_authorization(
            &other_capture,
            &route,
            "native retained request",
            mode.snapshot(),
            "yes",
        )
        .unwrap();
        let error = run_retained_tui_streaming_message_events(
            &other_capture,
            &mut chat,
            &route,
            "native retained request",
            mode.snapshot(),
            reasoning,
            &cancellation,
            None,
            Some(proof),
            &mut |_| panic!("wrong workspace must not admit"),
        )
        .err()
        .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let error = run_retained_tui_streaming_message_events(
            &workspace,
            &mut chat,
            &route,
            "native retained request",
            mode.snapshot(),
            super::super::TuiReasoningState::default().snapshot(&route),
            &cancellation,
            None,
            None,
            &mut |_| panic!("missing proof must not admit"),
        )
        .err()
        .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(!cancellation.task_was_bound());
        assert_eq!(
            chat.session().list_tasks()[0].state(),
            crate::task_lifecycle::TaskState::Pending
        );
    }

    #[test]
    #[cfg(all(
        feature = "interactive-host",
        any(target_os = "linux", target_os = "macos")
    ))]
    fn native_retained_chat_refuses_new_connection_before_admission() {
        use crate::brain::ModelProvider;
        use crate::frontend::session_model::SessionModelRoute;
        use crate::task_lifecycle::{TaskState, TurnOutcome};
        let dir = crate::test_support::TempDir::with_prefix("rejentt-native-connection-");
        let workspace = LocalReadWorkspace::capture(dir.path()).unwrap();
        let state = crate::test_support::TempDir::with_prefix("rejentt-native-connection-state-");
        let mut chat = super::super::ChatSession::create_with_session(
            TaskSession::with_workspace_root(Arc::clone(&workspace.0)),
            state.path(),
        )
        .unwrap();
        let source = super::super::model_selection::prepare_model_source(
            Some("fixture-model".into()),
            Some(ModelProvider::Ollama),
            1,
            std::net::SocketAddr::from(([127, 0, 0, 1], 11435)),
        )
        .unwrap()
        .unwrap();
        chat.verify_connection(&source).unwrap();
        let (task, turn) = chat.begin_submission("historical private message").unwrap();
        chat.session_mut()
            .complete_turn(
                task,
                turn,
                TurnOutcome::Success {
                    result: "private result".into(),
                },
            )
            .unwrap();
        chat.session_mut()
            .get_task_mut(task)
            .unwrap()
            .transition(TaskState::Succeeded)
            .unwrap();
        chat.save().unwrap();
        let route = SessionModelRoute {
            provider: "ollama".into(),
            model: "fixture-model".into(),
            connection_binding: None,
        };
        let cancellation = LocalReadCancellation::default();
        let access = TuiTurnAccess {
            mode: TuiWorkMode::Plan,
            build_scope: TuiSandboxScope::ReadOnly,
            build_network: TuiNetworkScope::Restricted,
            build_approval: TuiApprovalMode::OnRequest,
        };
        let error = run_retained_tui_streaming_message_events(
            &workspace,
            &mut chat,
            &route,
            "do not transfer prior context",
            access,
            super::super::TuiReasoningState::default().snapshot(&route),
            &cancellation,
            None,
            None,
            &mut |_| panic!("changed connection must not admit"),
        )
        .err()
        .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(!cancellation.task_was_bound());
        assert_eq!(chat.session().list_tasks().len(), 1);
        assert_eq!(
            chat.session().list_tasks()[0].description(),
            "historical private message"
        );
    }

    #[test]
    #[cfg(all(feature = "app-server", any(target_os = "linux", target_os = "macos")))]
    fn owner_presentation_requires_live_capture_route_and_approval_across_resume() {
        use crate::frontend::session_model::SessionModelRoute;
        use crate::test_support::{lock_environment, RestoreEnvironmentVariable, TempDir};

        let _environment = lock_environment();
        let state = TempDir::with_prefix("rejentt-app-server-owner-state-");
        let _home = RestoreEnvironmentVariable::set("HOME", state.path());
        let _config = RestoreEnvironmentVariable::remove("XDG_CONFIG_HOME");
        let base = TempDir::with_prefix("rejentt-app-server-owner-workspace-");
        let path = base.path().join("workspace");
        std::fs::create_dir(&path).unwrap();
        let workspace = LocalReadWorkspace::capture_session(&path).unwrap();
        let other_capture = LocalReadWorkspace::capture_session(&path).unwrap();
        let chat = workspace.new_chat().unwrap();
        let id = chat.thread_id();
        assert_eq!(
            workspace.resume_chat(id).err().unwrap().kind(),
            io::ErrorKind::WouldBlock,
        );
        drop(chat);
        let mut restored = workspace.resume_chat(id).unwrap();

        let bound =
            super::super::bind_app_server_model_route("ollama".into(), "fixture-model".into())
                .unwrap();
        assert_eq!(bound.provider, "ollama");
        assert!(bound.connection_binding.is_none());
        assert!(super::super::bind_app_server_model_route(
            "nonexistent-profile".into(),
            "fixture-model".into()
        )
        .is_err());

        let route = SessionModelRoute {
            provider: "nonexistent-profile".into(),
            model: "fixture-model".into(),
            connection_binding: None,
        };
        let mut access = TuiWorkModeState::default();
        let cancel = LocalReadCancellation::default();
        let mut reject_event = |_| panic!("refused admission must not emit an event");
        let mut request = |capture: &LocalReadWorkspace,
                           access: TuiTurnAccess,
                           proof: Option<TuiFullAccessAuthorization>,
                           enabled: bool| {
            run_chat_session_owner_presentation_events(
                capture,
                &mut restored,
                &route,
                "read fixture",
                access,
                &cancel,
                None,
                proof,
                enabled,
                false,
                &mut reject_event,
            )
            .err()
            .unwrap()
            .kind()
        };
        // Ordinary Plan/Read (OnRequest) retains access to an immutable
        // read turn without a negotiated approval channel under either protocol.
        assert_eq!(
            request(&workspace, access.snapshot(), None, false),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            request(&workspace, access.snapshot(), None, true),
            io::ErrorKind::InvalidInput
        );
        access.select(TuiWorkMode::Build, true).unwrap();
        assert_eq!(
            request(&other_capture, access.snapshot(), None, true),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            request(&workspace, access.snapshot(), None, true),
            io::ErrorKind::Unsupported
        );
        access
            .select_build_sandbox(TuiSandboxScope::DangerFullAccess)
            .unwrap();
        assert_eq!(
            request(&workspace, access.snapshot(), None, true),
            io::ErrorKind::PermissionDenied
        );
        access
            .select_build_approval(TuiApprovalMode::Never, true)
            .unwrap();
        let mismatched = prepare_tui_full_access_authorization(
            &workspace,
            &route,
            "other goal",
            access.snapshot(),
            "yes",
        )
        .unwrap();
        assert_eq!(
            request(&workspace, access.snapshot(), Some(mismatched), true),
            io::ErrorKind::PermissionDenied
        );
        let matching = prepare_tui_full_access_authorization(
            &workspace,
            &route,
            "read fixture",
            access.snapshot(),
            "yes",
        )
        .unwrap();
        // Correct proof reaches route validation, not execution of this unconfigured model.
        assert_eq!(
            request(&workspace, access.snapshot(), Some(matching), true),
            io::ErrorKind::InvalidInput
        );
        access
            .select_build_sandbox(TuiSandboxScope::Workspace)
            .unwrap();
        access
            .select_build_approval(TuiApprovalMode::Never, true)
            .unwrap();
        // A valid restored capture reaches source validation, but an absent
        // configured profile is refused under either negotiated event mode.
        assert_eq!(
            request(&workspace, access.snapshot(), None, true),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            request(&workspace, access.snapshot(), None, false),
            io::ErrorKind::InvalidInput
        );
        std::fs::rename(&path, base.path().join("moved")).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(
            request(&workspace, access.snapshot(), None, true),
            io::ErrorKind::InvalidInput
        );
        assert!(workspace.new_chat().is_err());
        assert!(!cancel.task_was_bound());
    }

    #[test]
    fn retained_chat_access_rejects_missing_approval_and_unconfirmed_full_access() {
        use crate::frontend::session_model::SessionModelRoute;

        let _environment = crate::test_support::lock_environment();
        let dir = crate::test_support::TempDir::with_prefix("rejentt-app-server-access-");
        let mut chat = super::super::ChatSession::new(dir.path()).unwrap();
        let route = SessionModelRoute {
            provider: "ollama".into(),
            model: "fixture".into(),
            connection_binding: None,
        };
        let mut events = |_event| Ok(());
        let cancellation = LocalReadCancellation::default();
        let mut mode = TuiWorkModeState::default();
        mode.select(TuiWorkMode::Build, true).unwrap();

        assert_eq!(
            run_chat_session_access_message_events(
                &mut chat,
                &route,
                "run a command",
                mode.snapshot(),
                &cancellation,
                None,
                &mut events,
            )
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::Unsupported,
        );

        mode.select_build_sandbox(TuiSandboxScope::DangerFullAccess)
            .unwrap();
        let mut deny = |_task, _turn, _action: &crate::agent_loop::WorkspaceAction| Ok(false);
        assert_eq!(
            run_chat_session_access_message_events(
                &mut chat,
                &route,
                "run a command",
                mode.snapshot(),
                &cancellation,
                Some(&mut deny),
                &mut events,
            )
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::PermissionDenied,
        );
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn full_access_session_requires_explicit_scope_selection_and_cannot_leak_or_survive_revocation()
    {
        use crate::frontend::session_model::SessionModelRoute;
        let dir = crate::test_support::TempDir::with_prefix("rejentt-full-session-");
        let workspace = LocalReadWorkspace::capture(dir.path()).unwrap();
        let new_capture = LocalReadWorkspace::capture(dir.path()).unwrap();
        let route = SessionModelRoute {
            provider: "ollama".into(),
            model: "fixture".into(),
            connection_binding: None,
        };
        let other_route = SessionModelRoute {
            model: "other".into(),
            ..route.clone()
        };
        let mut mode = TuiWorkModeState::default();
        let plan = mode.snapshot();
        mode.select(TuiWorkMode::Build, true).unwrap();
        mode.select_build_sandbox(TuiSandboxScope::DangerFullAccess)
            .unwrap();
        let access = mode.snapshot();
        let mut grant = TuiFullAccessSession::default();
        assert!(grant.authorize_selection(&workspace, &route, plan).is_err());
        assert!(grant
            .authorize_selection(&workspace, &other_route, plan)
            .is_err());
        assert!(grant
            .prepare_turn(&workspace, &route, "first", access)
            .is_err());
        grant
            .authorize_selection(&workspace, &route, access)
            .unwrap();

        for goal in ["first", "follow-up"] {
            let proof = grant
                .prepare_turn(&workspace, &route, goal, access)
                .unwrap();
            check_full_access_authorization(
                &workspace,
                &route,
                goal,
                access,
                &LocalReadCancellation::default(),
                Some(proof),
            )
            .unwrap();
        }
        assert!(grant
            .prepare_turn(&workspace, &other_route, "first", access)
            .is_err());
        assert!(grant
            .prepare_turn(&new_capture, &route, "first", access)
            .is_err());
        assert!(grant
            .prepare_turn(&workspace, &route, "first", plan)
            .is_err());
        assert!(TuiFullAccessSession::default()
            .prepare_turn(&workspace, &route, "first", access)
            .is_err());
        let proof = grant
            .prepare_turn(&workspace, &route, "queued", access)
            .unwrap();
        grant.revoke();
        assert!(grant
            .prepare_turn(&workspace, &route, "queued", access)
            .is_err());
        assert!(check_full_access_authorization(
            &workspace,
            &route,
            "queued",
            access,
            &LocalReadCancellation::default(),
            Some(proof),
        )
        .is_err());
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn native_full_access_authorization_is_route_bound_and_expires() {
        use crate::frontend::session_model::SessionModelRoute;
        let dir = crate::test_support::TempDir::with_prefix("rejentt-full-access-proof-");
        let workspace = LocalReadWorkspace::capture(dir.path()).unwrap();
        let distinct_capture = LocalReadWorkspace::capture(dir.path()).unwrap();
        let route = SessionModelRoute {
            provider: "ollama".into(),
            model: "fixture".into(),
            connection_binding: None,
        };
        let other_route = SessionModelRoute {
            provider: "ollama".into(),
            model: "other".into(),
            connection_binding: None,
        };
        let hosted = SessionModelRoute {
            provider: "anthropic".into(),
            model: "fixture".into(),
            connection_binding: None,
        };
        let mut mode = TuiWorkModeState::default();
        assert_eq!(mode.build_approval(), TuiApprovalMode::OnRequest);
        let goal = "print a harmless line";
        let cancel = LocalReadCancellation::default();
        assert!(tui_full_access_supported(&route));
        assert!(tui_full_access_supported(&hosted));
        mode.select_build_sandbox(TuiSandboxScope::DangerFullAccess)
            .unwrap();
        let plan = mode.snapshot();
        assert!(
            prepare_tui_full_access_authorization(&workspace, &route, goal, plan, "yes").is_err()
        );
        mode.select(TuiWorkMode::Build, true).unwrap();
        let full = mode.snapshot();
        assert!(
            prepare_tui_full_access_authorization(&workspace, &route, goal, full, "Yes").is_err()
        );
        assert!(
            prepare_tui_full_access_authorization(&workspace, &hosted, goal, full, "yes").is_ok()
        );
        let proof = || {
            prepare_tui_full_access_authorization(&workspace, &route, goal, full, "yes").unwrap()
        };
        assert!(
            check_full_access_authorization(&workspace, &route, goal, full, &cancel, None).is_err()
        );
        assert!(check_full_access_authorization(
            &workspace,
            &route,
            goal,
            plan,
            &cancel,
            Some(proof())
        )
        .is_err());
        assert!(check_full_access_authorization(
            &distinct_capture,
            &route,
            goal,
            full,
            &cancel,
            Some(proof())
        )
        .is_err());
        assert!(check_full_access_authorization(
            &workspace,
            &other_route,
            goal,
            full,
            &cancel,
            Some(proof())
        )
        .is_err());
        assert!(check_full_access_authorization(
            &workspace,
            &route,
            "changed goal",
            full,
            &cancel,
            Some(proof())
        )
        .is_err());
        let mut expired = proof();
        expired.expires_at = std::time::Instant::now();
        assert!(check_full_access_authorization(
            &workspace,
            &route,
            goal,
            full,
            &cancel,
            Some(expired)
        )
        .is_err());
        assert!(check_full_access_authorization(
            &workspace,
            &route,
            goal,
            full,
            &cancel,
            Some(proof())
        )
        .is_ok());
        mode.select_build_sandbox(TuiSandboxScope::ReadOnly)
            .unwrap();
        assert_eq!(
            mode.snapshot().effective_sandbox(),
            TuiSandboxScope::ReadOnly
        );
        assert!(prepare_tui_full_access_authorization(
            &workspace,
            &route,
            goal,
            mode.snapshot(),
            "yes"
        )
        .is_err());
        cancel.request();
        assert_eq!(
            check_full_access_authorization(&workspace, &route, goal, full, &cancel, Some(proof()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    #[cfg(all(
        feature = "interactive-host",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    fn full_access_without_token_stops_before_provider_and_task() {
        let dir = crate::test_support::TempDir::with_prefix("rejentt-no-full-proof-");
        let workspace = LocalReadWorkspace::capture(dir.path()).unwrap();
        let route = crate::frontend::session_model::SessionModelRoute {
            provider: "ollama".into(),
            model: "fixture".into(),
            connection_binding: None,
        };
        let mut mode = TuiWorkModeState::default();
        mode.select_build_sandbox(TuiSandboxScope::DangerFullAccess)
            .unwrap();
        mode.select(TuiWorkMode::Build, true).unwrap();
        let cancel = LocalReadCancellation::default();
        let result = run_tui_access_message_events(
            &workspace,
            &route,
            "benign placeholder",
            mode.snapshot(),
            super::super::TuiReasoningTurn::default(),
            &cancel,
            None,
            &mut |_| panic!("unconfirmed turn must not deliver events"),
        );
        assert!(matches!(result, Err(ref err) if err.kind() == io::ErrorKind::PermissionDenied));
        assert!(!cancel.task_was_bound());
    }

    #[test]
    fn native_permission_is_bounded_by_plan_and_frozen_for_the_turn() {
        let mut state = TuiWorkModeState::default();
        assert_eq!(state.build_sandbox(), TuiSandboxScope::Workspace);
        assert_eq!(state.build_approval(), TuiApprovalMode::OnRequest);
        assert_eq!(
            state.snapshot().effective_sandbox(),
            TuiSandboxScope::ReadOnly
        );
        assert!(state.select(TuiWorkMode::Build, false).is_err());
        state.select(TuiWorkMode::Build, true).unwrap();
        let turn = state.snapshot();
        state
            .select_build_sandbox(TuiSandboxScope::ReadOnly)
            .unwrap();
        assert_eq!(
            state.snapshot().effective_sandbox(),
            TuiSandboxScope::ReadOnly
        );
        assert_eq!(turn.effective_approval(), TuiApprovalMode::OnRequest);
        assert!(state
            .select_build_approval(TuiApprovalMode::Untrusted, false)
            .is_err());
        state.select(TuiWorkMode::Plan, false).unwrap();
        state
            .select_build_approval(TuiApprovalMode::Untrusted, true)
            .unwrap();
        assert_eq!(
            state.snapshot().effective_sandbox(),
            TuiSandboxScope::ReadOnly
        );
        assert_eq!(
            state.snapshot().effective_approval(),
            TuiApprovalMode::Untrusted
        );
        state.select(TuiWorkMode::Build, true).unwrap();
        assert_eq!(
            state.snapshot().effective_sandbox(),
            TuiSandboxScope::ReadOnly
        );
        assert_eq!(
            state.snapshot().effective_approval(),
            TuiApprovalMode::Untrusted
        );
    }

    #[test]
    fn existing_renderer_permissions_map_to_separate_sandbox_and_approval_axes() {
        let mut state = TuiWorkModeState::default();
        state.select(TuiWorkMode::Build, true).unwrap();

        state
            .select_build_permission(TuiWorkspacePermission::Ask, true)
            .unwrap();
        let ask = state.snapshot();
        assert_eq!(ask.effective_permission(), TuiWorkspacePermission::Ask);
        assert_eq!(ask.effective_sandbox(), TuiSandboxScope::Workspace);
        assert_eq!(ask.effective_approval(), TuiApprovalMode::Untrusted);

        state
            .select_build_permission(TuiWorkspacePermission::Auto, true)
            .unwrap();
        let auto = state.snapshot();
        assert_eq!(auto.effective_permission(), TuiWorkspacePermission::Auto);
        assert_eq!(auto.effective_sandbox(), TuiSandboxScope::Workspace);
        assert_eq!(auto.effective_approval(), TuiApprovalMode::OnRequest);

        state
            .select_build_permission(TuiWorkspacePermission::FullAccess, true)
            .unwrap();
        let full = state.snapshot();
        assert_eq!(
            full.effective_permission(),
            TuiWorkspacePermission::FullAccess
        );
        assert_eq!(full.effective_sandbox(), TuiSandboxScope::DangerFullAccess);
        assert_eq!(full.effective_network(), TuiNetworkScope::Enabled);

        state
            .select_build_permission(TuiWorkspacePermission::ReadOnly, true)
            .unwrap();
        let read_only = state.snapshot();
        assert_eq!(
            read_only.effective_permission(),
            TuiWorkspacePermission::ReadOnly
        );
        assert_eq!(read_only.effective_sandbox(), TuiSandboxScope::ReadOnly);
    }

    #[test]
    fn tui_granular_categories_round_trip_without_collapsing_to_all_enabled() {
        let approval = TuiApprovalMode::GranularCategories(TuiGranularApprovals {
            sandbox_approval: false,
            rules: true,
            skill_approval: false,
            request_permissions: true,
            mcp_elicitations: false,
        });
        assert!(TuiWorkModeState::default()
            .select_build_approval(approval, false)
            .is_err());
        assert_eq!(
            approval.setting_value(),
            "granular:request_permissions,rules"
        );

        let route = crate::frontend::session_model::SessionModelRoute {
            provider: "ollama".to_owned(),
            model: "fixture-model".to_owned(),
            connection_binding: None,
        };
        let args = session_turn_arguments_with_policy(
            &route,
            "Fixture goal",
            approval,
            TuiSandboxScope::Workspace,
            TuiNetworkScope::Default,
        );
        let index = args
            .iter()
            .position(|argument| argument == "--approval-policy")
            .unwrap();
        assert_eq!(args[index + 1], "granular:request_permissions,rules");
    }

    #[test]
    fn enabled_granular_categories_keep_an_approval_channel_available() {
        for approvals in [
            TuiGranularApprovals {
                sandbox_approval: true,
                ..TuiGranularApprovals::default()
            },
            TuiGranularApprovals {
                rules: true,
                ..TuiGranularApprovals::default()
            },
            TuiGranularApprovals {
                skill_approval: true,
                ..TuiGranularApprovals::default()
            },
            TuiGranularApprovals {
                request_permissions: true,
                ..TuiGranularApprovals::default()
            },
            TuiGranularApprovals {
                mcp_elicitations: true,
                ..TuiGranularApprovals::default()
            },
        ] {
            assert!(TuiApprovalMode::GranularCategories(approvals).needs_approval_channel());
        }
        assert!(
            !TuiApprovalMode::GranularCategories(TuiGranularApprovals::default())
                .needs_approval_channel()
        );
        assert!(!TuiApprovalMode::Never.needs_approval_channel());
    }

    #[test]
    fn independent_sandbox_and_approval_combine_without_widening_read_only() {
        let mut state = TuiWorkModeState::default();
        assert_eq!(state.build_sandbox(), TuiSandboxScope::Workspace);
        assert_eq!(state.build_approval(), TuiApprovalMode::OnRequest);
        state.select(TuiWorkMode::Build, true).unwrap();
        state
            .select_build_sandbox(TuiSandboxScope::ReadOnly)
            .unwrap();
        let readonly = state.snapshot();
        state
            .select_build_approval(TuiApprovalMode::Never, false)
            .unwrap();
        assert_eq!(state.build_sandbox(), TuiSandboxScope::ReadOnly);
        assert_eq!(state.build_approval(), TuiApprovalMode::Never);
        assert_eq!(
            state.snapshot().effective_sandbox(),
            TuiSandboxScope::ReadOnly
        );
        state
            .select_build_sandbox(TuiSandboxScope::Workspace)
            .unwrap();
        assert_eq!(
            state.snapshot().effective_sandbox(),
            TuiSandboxScope::Workspace
        );
        assert_eq!(readonly.effective_sandbox(), TuiSandboxScope::ReadOnly);
        assert_eq!(readonly.effective_approval(), TuiApprovalMode::OnRequest);
        state.select(TuiWorkMode::Plan, true).unwrap();
        assert_eq!(
            state.snapshot().effective_sandbox(),
            TuiSandboxScope::ReadOnly
        );
        assert_eq!(
            state.snapshot().effective_approval(),
            TuiApprovalMode::Never
        );
    }

    #[test]
    fn network_selection_is_independent_and_full_access_rejects_unenforceable_restriction() {
        let mut state = TuiWorkModeState::default();
        state.select(TuiWorkMode::Build, true).unwrap();
        assert_eq!(state.build_network(), TuiNetworkScope::Default);
        assert_eq!(
            state.snapshot().effective_network(),
            TuiNetworkScope::Restricted
        );

        state
            .select_build_network(TuiNetworkScope::Enabled)
            .unwrap();
        assert_eq!(
            state.snapshot().effective_network(),
            TuiNetworkScope::Enabled
        );
        state
            .select_build_sandbox(TuiSandboxScope::ReadOnly)
            .unwrap();
        assert_eq!(
            state.snapshot().effective_sandbox(),
            TuiSandboxScope::ReadOnly
        );
        assert_eq!(
            state.snapshot().effective_network(),
            TuiNetworkScope::Enabled
        );

        state
            .select_build_network(TuiNetworkScope::Restricted)
            .unwrap();
        assert!(state
            .select_build_sandbox(TuiSandboxScope::DangerFullAccess)
            .is_err());
        assert_eq!(state.build_sandbox(), TuiSandboxScope::ReadOnly);
        assert_eq!(
            state.snapshot().effective_network(),
            TuiNetworkScope::Restricted
        );

        state
            .select_build_network(TuiNetworkScope::Default)
            .unwrap();
        state
            .select_build_sandbox(TuiSandboxScope::DangerFullAccess)
            .unwrap();
        assert_eq!(
            state.snapshot().effective_network(),
            TuiNetworkScope::Enabled
        );
        assert!(state
            .select_build_network(TuiNetworkScope::Restricted)
            .is_err());
        assert_eq!(state.build_network(), TuiNetworkScope::Default);

        let mut planned = TuiWorkModeState::default();
        planned
            .select_build_sandbox(TuiSandboxScope::DangerFullAccess)
            .unwrap();
        assert!(planned
            .select_build_network(TuiNetworkScope::Restricted)
            .is_err());
        planned
            .select_build_network(TuiNetworkScope::Enabled)
            .unwrap();
        planned.select(TuiWorkMode::Build, true).unwrap();
        assert_eq!(
            planned.snapshot().effective_network(),
            TuiNetworkScope::Enabled
        );
    }

    #[test]
    fn explicit_network_policy_reaches_every_enforceable_sandbox_scope() {
        let route = crate::frontend::session_model::SessionModelRoute {
            provider: "ollama".to_owned(),
            model: "fixture-model".to_owned(),
            connection_binding: None,
        };
        for sandbox in [
            TuiSandboxScope::ReadOnly,
            TuiSandboxScope::Workspace,
            TuiSandboxScope::ExternalSandbox,
        ] {
            for (network, expected) in [
                (TuiNetworkScope::Restricted, "restricted"),
                (TuiNetworkScope::Enabled, "enabled"),
            ] {
                let args = session_turn_arguments_with_policy(
                    &route,
                    "Fixture goal",
                    TuiApprovalMode::OnRequest,
                    sandbox,
                    network,
                );
                let index = args
                    .iter()
                    .position(|argument| argument == "--network-policy")
                    .expect("network policy argument");
                assert_eq!(args[index + 1], expected, "{sandbox:?} {network:?}");
            }
        }
    }

    #[test]
    fn all_codex_approval_modes_are_independent_from_sandbox_scope() {
        let mut state = TuiWorkModeState::default();
        let scopes = [
            TuiSandboxScope::ReadOnly,
            TuiSandboxScope::Workspace,
            TuiSandboxScope::ExternalSandbox,
            TuiSandboxScope::DangerFullAccess,
        ];
        state.select(TuiWorkMode::Build, true).unwrap();
        for approval in [
            TuiApprovalMode::Untrusted,
            TuiApprovalMode::OnRequest,
            TuiApprovalMode::Granular,
            TuiApprovalMode::GranularCategories(TuiGranularApprovals {
                sandbox_approval: false,
                rules: true,
                skill_approval: false,
                request_permissions: true,
                mcp_elicitations: false,
            }),
            TuiApprovalMode::Never,
        ] {
            state
                .select_build_sandbox(TuiSandboxScope::Workspace)
                .unwrap();
            state.select_build_approval(approval, true).unwrap();
            assert_eq!(state.snapshot().effective_approval(), approval);
            for scope in scopes {
                state.select_build_sandbox(scope).unwrap();
                assert_eq!(state.snapshot().effective_sandbox(), scope);
                assert_eq!(state.snapshot().effective_approval(), approval);
            }
        }
        state.select(TuiWorkMode::Plan, true).unwrap();
        assert_eq!(
            state.snapshot().effective_sandbox(),
            TuiSandboxScope::ReadOnly
        );
        assert_eq!(
            state.snapshot().effective_approval(),
            TuiApprovalMode::Never
        );
    }

    #[test]
    #[cfg(all(
        feature = "interactive-host",
        any(target_os = "linux", target_os = "macos")
    ))]
    fn typed_submission_rejects_non_executable_input_before_binding_or_delivery() {
        let root = crate::test_support::TempDir::with_prefix("rejentt-typed-admission-");
        let workspace = super::LocalReadWorkspace::capture(root.path()).unwrap();
        let mut route = crate::frontend::session_model::SessionModelRoute {
            provider: "ollama".into(),
            model: "fixture".into(),
            connection_binding: None,
        };
        let cancellation = super::LocalReadCancellation::default();
        let check = |route: &_, parts: &[_], expected| {
            let error = super::run_session_input_events(
                &workspace,
                route,
                parts,
                &cancellation,
                &mut |_| panic!("rejected input must not emit an event"),
            )
            .err()
            .unwrap();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(
                error
                    .get_ref()
                    .and_then(|cause| cause.downcast_ref::<super::InputError>()),
                Some(&expected)
            );
            assert!(cancellation.0.lock().unwrap().task_binding.is_none());
        };
        check(
            &route,
            &[
                super::InputPart::Text("valid"),
                super::InputPart::Image {
                    url: "https://example.invalid/image",
                },
            ],
            super::InputError::MultiplePartsUnsupported,
        );
        check(
            &route,
            &[super::InputPart::LocalImage {
                path: std::path::Path::new("absent.png"),
            }],
            super::InputError::UnsupportedLocalImage,
        );
        route.provider = "gemini".into();
        route.model = "gemini-3.1-flash-tts-preview".into();
        check(
            &route,
            &[super::InputPart::Text("valid")],
            super::InputError::IncompatibleTextToolModel,
        );
    }

    #[test]
    fn typed_sink_delivers_original_envelopes_and_stops_on_disconnect() {
        use crate::streaming::{EventSink, JsonlSink, StreamEnvelope, StreamEvent};
        let mut received = Vec::new();
        let mut deliver = |event: StreamEnvelope| {
            if event.sequence == 2 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            received.push(event);
            Ok(())
        };
        let mut sink = JsonlSink::new(FrontendFrameSink::new(&mut deliver));
        let envelope = |sequence| StreamEnvelope {
            version: crate::streaming::STREAM_ENVELOPE_VERSION,
            sequence,
            event: StreamEvent::TurnStarted {
                task_id: "task".into(),
                turn_id: "turn".into(),
            },
        };
        sink.send(&envelope(1)).unwrap();
        assert!(sink.send(&envelope(2)).is_err());
        assert!(sink.send(&envelope(3)).is_err());
        drop(sink);
        assert_eq!(received, vec![envelope(1)]);
    }

    #[test]
    fn completed_frontend_reply_survives_delivery_error_but_not_execution_error() {
        let reply = final_message(
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
            "canonical answer",
        );
        let result = complete_frontend_result(
            Err(io::Error::other(
                super::super::task::FrontendDeliveryFailure {
                    exit_code: 0,
                    cause: io::ErrorKind::BrokenPipe.into(),
                },
            )),
            Some(reply.clone()),
        )
        .unwrap();
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.final_message, Some(reply.clone()));
        assert!(result.event_delivery_error.is_some());
        assert!(
            complete_frontend_result(Err(io::Error::other("execution failed")), Some(reply),)
                .is_err()
        );
    }

    #[test]
    fn retained_final_reply_uses_host_budget_without_splitting_or_leaking_controls() {
        let (session, task, turn) = (
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
        );
        let large = "ภาษาไทย".repeat(1200);
        let reply = retained_final_message(session, task, turn, &format!("{large}\x1b"));
        assert_eq!(reply.text, large);
        assert!(!reply.truncated);
        let limit = crate::streaming::MAX_FRONTEND_RESULT_BYTES;
        let near_limit = format!("{}ก", "x".repeat(limit - 1));
        let clipped = retained_final_message(session, task, turn, &near_limit);
        assert_eq!(clipped.text.len(), limit - 1);
        assert!(clipped.truncated);
    }

    #[test]
    fn final_message_preserves_authoritative_identity_and_legacy_text_boundary() {
        let session = uuid::Uuid::new_v4();
        let task = uuid::Uuid::new_v4();
        let turn = uuid::Uuid::new_v4();
        let result = "ภาษาไทย\nanswer\x1b[31m";
        let reply = final_message(session, task, turn, result);
        assert_eq!(
            (reply.session_id, reply.task_id, reply.turn_id),
            (session, task, turn)
        );
        assert_eq!(reply.text, "ภาษาไทย\nanswer[31m");
        assert!(!reply.truncated);
        let large = "x".repeat(4097);
        let limited = final_message(session, task, turn, &large);
        assert_eq!(limited.text.len(), 4096);
        assert!(limited.truncated);
        let exact = format!("{}\u{202e}", "ก".repeat(4096));
        assert!(!final_message(session, task, turn, &exact).truncated);
        assert!(final_message(session, task, turn, "\u{202e}")
            .text
            .is_empty());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn native_session_rejects_known_audio_only_model_before_worker_binding() {
        let root = crate::test_support::TempDir::with_prefix("rejentt-tui-audio-only-");
        let workspace = LocalReadWorkspace::capture(root.path()).unwrap();
        let route = crate::frontend::session_model::SessionModelRoute {
            provider: "gemini".to_owned(),
            model: "gemini-3.1-flash-tts-preview".to_owned(),
            connection_binding: None,
        };
        let control = LocalReadCancellation::default();
        let mut output = Vec::new();
        let error = run_tui_session_turn(&workspace, &route, "Fixture goal", &mut output, &control)
            .err()
            .expect("audio-only model cannot start a text-and-tool session");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error
                .get_ref()
                .and_then(|error| error.downcast_ref::<InputError>()),
            Some(&InputError::IncompatibleTextToolModel),
        );
        assert!(output.is_empty());
        assert!(control.0.lock().unwrap().task_binding.is_none());
    }

    #[test]
    fn only_native_delivery_opts_into_transient_assistant_text() {
        for delivery in [
            SessionDelivery::LegacyOutcome,
            SessionDelivery::MessageMetadata,
            SessionDelivery::TypedInputMetadata,
        ] {
            assert!(!delivery.stream_answers());
        }
        assert!(SessionDelivery::TransientTui.stream_answers());
        assert!(!SessionDelivery::TypedInputMetadata.allows_catalog_profile());
        assert!(SessionDelivery::TransientTui.allows_catalog_profile());
    }

    #[test]
    fn session_turns_use_metadata_events_even_for_stream_capable_routes() {
        for provider in ["openai", "xai", "anthropic", "ollama"] {
            let route = crate::frontend::session_model::SessionModelRoute {
                provider: provider.to_owned(),
                model: "fixture-model".to_owned(),
                connection_binding: None,
            };
            let args = session_turn_arguments(&route, "Fixture goal");
            assert!(!args.iter().any(|arg| arg == "--stream-text-jsonl"));
            assert!(args.iter().any(|arg| arg == "--task-outcome-events"));
            assert!(args.iter().any(|arg| arg == "--task-history-events"));
            assert!(args.iter().any(|arg| arg == "--approval-policy"));
            assert!(args.iter().any(|arg| arg == "on-request"));
            assert!(args.iter().any(|arg| arg == "--sandbox-mode"));
            assert!(args.iter().any(|arg| arg == "read-only"));
            assert!(args.iter().any(|arg| arg == "--network-policy"));
            assert!(args.iter().any(|arg| arg == "restricted"));
            assert_eq!(args[7], provider);
            assert_eq!(args[11], "Fixture goal");
        }
    }

    #[test]
    fn tui_full_access_translates_to_codex_sandbox_mode_without_changing_approval() {
        let route = crate::frontend::session_model::SessionModelRoute {
            provider: "ollama".to_owned(),
            model: "fixture-model".to_owned(),
            connection_binding: None,
        };
        let args = session_turn_arguments_with_policy(
            &route,
            "Fixture goal",
            TuiApprovalMode::Never,
            TuiSandboxScope::DangerFullAccess,
            TuiNetworkScope::Default,
        );

        let value_after = |flag: &str| {
            let index = args.iter().position(|arg| arg == flag).expect("flag");
            args[index + 1].to_str().expect("UTF-8 value")
        };
        assert_eq!(value_after("--approval-policy"), "never");
        assert_eq!(value_after("--sandbox-mode"), "danger-full-access");
        assert_eq!(value_after("--network-policy"), "enabled");
    }

    #[test]
    fn every_approval_mode_combines_independently_with_each_sandbox_scope() {
        let route = crate::frontend::session_model::SessionModelRoute {
            provider: "ollama".to_owned(),
            model: "fixture-model".to_owned(),
            connection_binding: None,
        };
        let approval_modes = [
            TuiApprovalMode::Untrusted,
            TuiApprovalMode::OnRequest,
            TuiApprovalMode::Granular,
            TuiApprovalMode::GranularCategories(TuiGranularApprovals {
                sandbox_approval: false,
                rules: true,
                skill_approval: false,
                request_permissions: true,
                mcp_elicitations: false,
            }),
            TuiApprovalMode::Never,
        ];
        let sandbox_scopes = [
            TuiSandboxScope::ReadOnly,
            TuiSandboxScope::Workspace,
            TuiSandboxScope::ExternalSandbox,
            TuiSandboxScope::DangerFullAccess,
        ];
        for approval in approval_modes {
            for scope in sandbox_scopes {
                let args = session_turn_arguments_with_policy(
                    &route,
                    "Fixture goal",
                    approval,
                    scope,
                    TuiNetworkScope::Default,
                );
                let value_after = |flag: &str| {
                    let index = args.iter().position(|arg| arg == flag).expect("flag");
                    args[index + 1].to_str().expect("UTF-8 value")
                };
                assert_eq!(value_after("--approval-policy"), approval.setting_value());
                assert_eq!(
                    value_after("--sandbox-mode"),
                    match scope {
                        TuiSandboxScope::ReadOnly => "read-only",
                        TuiSandboxScope::Workspace => "workspace-write",
                        TuiSandboxScope::ExternalSandbox => "external-sandbox",
                        TuiSandboxScope::DangerFullAccess => "danger-full-access",
                    }
                );
                assert_eq!(
                    value_after("--network-policy"),
                    if scope == TuiSandboxScope::DangerFullAccess {
                        "enabled"
                    } else {
                        "restricted"
                    }
                );
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn local_model_pilot_rejects_invalid_goal_and_model_before_binding() {
        let root = crate::test_support::TempDir::with_prefix("rejentt-tui-invalid-goal-");
        let workspace = LocalReadWorkspace::capture(root.path()).unwrap();
        let long_goal = "x".repeat(4097);
        for (model, goal) in [
            ("fixture", ""),
            ("fixture", "bad\0goal"),
            ("fixture", long_goal.as_str()),
            ("https://example.invalid", "goal"),
        ] {
            let control = LocalReadCancellation::default();
            let mut output = Vec::new();
            let error =
                run_tui_local_model_read_only(&workspace, model, goal, &mut output, &control)
                    .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(output.is_empty());
            assert!(control.0.lock().unwrap().task_binding.is_none());
        }
    }

    #[test]
    fn cancellation_after_binding_updates_the_active_task_flag() {
        let control = LocalReadCancellation::default();
        let request_handle = control.clone();
        let active = Arc::new(AtomicBool::new(false));
        assert!(!control.task_was_bound());
        let active_for_request = Arc::clone(&active);
        let request: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            active_for_request.store(true, Ordering::SeqCst);
        });
        control
            .bind(TaskCancellationBinding {
                flag: Arc::clone(&active),
                signal_pending: Arc::new(AtomicBool::new(false)),
                request,
            })
            .unwrap();
        assert!(!control.requested());
        assert!(control.task_was_bound());
        assert!(!active.load(Ordering::SeqCst));

        request_handle.request();

        assert!(control.requested());
        assert!(active.load(Ordering::SeqCst));

        let subsequent = LocalReadCancellation::default();
        let subsequent_flag = Arc::new(AtomicBool::new(false));
        let subsequent_for_request = Arc::clone(&subsequent_flag);
        let request: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            subsequent_for_request.store(true, Ordering::SeqCst);
        });
        subsequent
            .bind(TaskCancellationBinding {
                flag: Arc::clone(&subsequent_flag),
                signal_pending: Arc::new(AtomicBool::new(false)),
                request,
            })
            .unwrap();
        assert!(!subsequent.requested());
        assert!(!subsequent_flag.load(Ordering::SeqCst));
    }
}
