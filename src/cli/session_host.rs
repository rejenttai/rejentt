//! Renderer-independent session host over the existing runtime and task runner.
//! Legacy TUI-named entry points are compatibility shims, not UI policy.

pub use ChatMessageTurn as TuiChatMessageTurn;
pub use FinalMessage as TuiFinalMessage;
pub use MessageTurn as TuiMessageTurn;
pub use SessionTurn as TuiSessionTurn;

use crate::task_lifecycle::TaskSession;
use crate::tools::{capture_workspace_root_at, WorkspaceRoot};
use crate::{prepare_text_input, InputError, InputPart};
use std::io::{self, Write};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// A workspace captured before terminal takeover. Reads cannot silently bind
/// to a replacement directory or to a changed symlink target.
#[derive(Clone)]
pub struct LocalReadWorkspace(Arc<WorkspaceRoot>);

impl LocalReadWorkspace {
    pub fn capture(path: &Path) -> io::Result<Self> {
        if !cfg!(any(target_os = "linux", target_os = "macos")) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "local frontend tasks require a supported workspace backend",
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
    task_flag: Option<Arc<AtomicBool>>,
}

impl LocalReadCancellation {
    pub fn request(&self) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.requested = true;
        if let Some(flag) = &state.task_flag {
            flag.store(true, Ordering::SeqCst);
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
            .task_flag
            .is_some()
    }

    fn bind(&self, flag: Arc<AtomicBool>) -> io::Result<()> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.task_flag.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "local read control has already been bound",
            ));
        }
        if state.requested {
            flag.store(true, Ordering::SeqCst);
        }
        state.task_flag = Some(flag);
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
    /// True when the cleaned reply exceeded the legacy 4096-character limit.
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

/// Session preference for bounded build edits, or a request for separately
/// confirmed Full Access. Selecting a preference never grants authority.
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

/// A bounded workspace scope independent of the edit-approval policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TuiSandboxScope {
    ReadOnly,
    Workspace,
}

impl TuiSandboxScope {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReadOnly => "Read-only",
            Self::Workspace => "Workspace",
        }
    }
}

/// Immutable work mode and effective permissions for a single submitted turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TuiTurnAccess {
    mode: TuiWorkMode,
    build_scope: TuiSandboxScope,
    build_approval: TuiWorkspacePermission,
}

impl TuiTurnAccess {
    pub const fn effective_sandbox(self) -> TuiSandboxScope {
        match self.mode {
            TuiWorkMode::Plan => TuiSandboxScope::ReadOnly,
            TuiWorkMode::Build => self.build_scope,
        }
    }

    pub const fn effective_permission(self) -> TuiWorkspacePermission {
        match self.effective_sandbox() {
            TuiSandboxScope::ReadOnly => TuiWorkspacePermission::ReadOnly,
            TuiSandboxScope::Workspace => self.build_approval,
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
            build_approval: TuiWorkspacePermission::Ask,
        })
    }

    pub fn selected(&self) -> TuiWorkMode {
        self.0.mode
    }

    pub fn build_permission(&self) -> TuiWorkspacePermission {
        match self.0.build_scope {
            TuiSandboxScope::ReadOnly => TuiWorkspacePermission::ReadOnly,
            TuiSandboxScope::Workspace => self.0.build_approval,
        }
    }

    pub fn build_sandbox(&self) -> TuiSandboxScope {
        self.0.build_scope
    }

    pub fn build_approval(&self) -> TuiWorkspacePermission {
        self.0.build_approval
    }

    pub fn select_build_sandbox(&mut self, scope: TuiSandboxScope) -> TuiSandboxScope {
        self.0.build_scope = scope;
        self.0.effective_sandbox()
    }

    /// Set how a Workspace-scoped Build requests permission for a file edit.
    /// Plan and Read-only sandbox selections never turn into write authority.
    pub fn select_build_approval(
        &mut self,
        approval: TuiWorkspacePermission,
        supports_build_approvals: bool,
    ) -> io::Result<TuiWorkspacePermission> {
        if approval == TuiWorkspacePermission::ReadOnly {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Read-only is a sandbox scope, not an approval policy",
            ));
        }
        if approval == TuiWorkspacePermission::Ask && !supports_build_approvals {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Ask requires workspace approval support",
            ));
        }
        if approval == TuiWorkspacePermission::FullAccess && !cfg!(target_os = "linux") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Full Access requires Linux",
            ));
        }
        self.0.build_approval = approval;
        Ok(approval)
    }

    pub fn snapshot(&self) -> TuiTurnAccess {
        self.0
    }

    pub fn select_build_permission(
        &mut self,
        permission: TuiWorkspacePermission,
        supports_build_approvals: bool,
    ) -> io::Result<TuiWorkspacePermission> {
        match permission {
            TuiWorkspacePermission::ReadOnly => {
                self.select_build_sandbox(TuiSandboxScope::ReadOnly);
            }
            TuiWorkspacePermission::Ask
            | TuiWorkspacePermission::Auto
            | TuiWorkspacePermission::FullAccess => {
                self.select_build_approval(permission, supports_build_approvals)?;
                self.select_build_sandbox(TuiSandboxScope::Workspace);
            }
        }
        Ok(self.0.effective_permission())
    }

    pub fn select(
        &mut self,
        mode: TuiWorkMode,
        supports_build_approvals: bool,
    ) -> io::Result<TuiWorkMode> {
        if mode == TuiWorkMode::Build
            && self.build_permission() == TuiWorkspacePermission::Ask
            && !supports_build_approvals
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Build with Ask requires workspace approval support",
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

/// Decision for one exact registered workspace mutation. Errors deny the
/// action and surface an unavailable frontend. No process requests are routed.
pub type TuiBuildApproval<'a> = crate::harness::execution::PermissionPrompt<'a>;

pub fn run_tui_work_mode_message_events(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    mode: TuiWorkMode,
    cancellation: &LocalReadCancellation,
    approval: Option<&mut TuiBuildApproval<'_>>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<TuiMessageTurn> {
    run_tui_access_message_events_internal(
        workspace,
        route,
        goal,
        TuiTurnAccess {
            mode,
            build_scope: TuiSandboxScope::Workspace,
            build_approval: TuiWorkspacePermission::Ask,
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
    approval: Option<&mut TuiBuildApproval<'_>>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
) -> io::Result<TuiMessageTurn> {
    run_tui_access_message_events(
        workspace,
        route,
        goal,
        TuiTurnAccess {
            mode,
            build_scope: TuiSandboxScope::Workspace,
            build_approval: TuiWorkspacePermission::Ask,
        },
        reasoning,
        cancellation,
        approval,
        deliver,
    )
}

/// One-use confirmation for an exact native turn. The untrusted model never
/// receives this value; a typed trusted frontend interaction must mint it.
pub struct TuiFullAccessConfirmation {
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
    pub fn confirm(
        &mut self,
        workspace: &LocalReadWorkspace,
        route: &crate::frontend::session_model::SessionModelRoute,
        access: TuiTurnAccess,
    ) -> io::Result<()> {
        // This is the explicit, disclosed Full Access menu choice, not
        // merely restoring a saved approval preference. Plan stays read-only.
        if !tui_full_access_supported(route)
            || access.build_scope != TuiSandboxScope::Workspace
            || access.build_approval != TuiWorkspacePermission::FullAccess
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Full Access cannot be granted on this route or scope",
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
    ) -> io::Result<TuiFullAccessConfirmation> {
        let scope = self
            .scope
            .as_ref()
            .filter(|scope| Arc::ptr_eq(&scope.workspace, &workspace.0) && &scope.route == route)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Full Access is not confirmed for this session and route",
                )
            })?;
        let mut proof =
            prepare_tui_full_access_confirmation(workspace, route, goal, access, "yes")?;
        proof.session = Some(Arc::downgrade(scope));
        Ok(proof)
    }
}

pub fn tui_full_access_supported(
    route: &crate::frontend::session_model::SessionModelRoute,
) -> bool {
    cfg!(target_os = "linux")
        && route.provider == "ollama"
        && crate::brain::validate_model_name(&route.model).is_ok()
}

/// Confirm only after the user deliberately acknowledges the host-process
/// disclosure on a trusted UI surface. Do not pass model text or a saved setting.
pub fn prepare_tui_full_access_confirmation(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    confirmation: &str,
) -> io::Result<TuiFullAccessConfirmation> {
    validate_full_access_consent(route, access, confirmation)?;
    prepare_text_input(&[InputPart::Text(goal)])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    Ok(TuiFullAccessConfirmation {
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
    confirmation: &str,
) -> io::Result<()> {
    if !tui_full_access_supported(route) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Full Access requires Linux and the built-in local Ollama route",
        ));
    }
    if access.effective_permission() != TuiWorkspacePermission::FullAccess || confirmation != "yes"
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Full Access was not confirmed for this turn",
        ));
    }
    Ok(())
}

fn check_full_access_confirmation(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    cancellation: &LocalReadCancellation,
    confirmation: Option<TuiFullAccessConfirmation>,
) -> io::Result<()> {
    if access.effective_permission() != TuiWorkspacePermission::FullAccess {
        return if confirmation.is_none() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Full Access confirmation does not match this turn",
            ))
        };
    }
    if cancellation.requested() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Full Access turn was canceled",
        ));
    }
    if !tui_full_access_supported(route) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Full Access requires Linux and the built-in local Ollama route",
        ));
    }
    if !confirmation.is_some_and(|proof| {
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
            "Full Access requires a fresh confirmation for this exact turn",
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
    approval: Option<&mut TuiBuildApproval<'_>>,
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
    approval: Option<&mut TuiBuildApproval<'_>>,
    confirmation: Option<TuiFullAccessConfirmation>,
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
        confirmation,
        deliver,
        SessionDelivery::MessageMetadata,
    )
}

/// Opt the native renderer into provisional text without changing the
/// effective permission or the requirements for Full Access confirmation.
#[cfg(feature = "interactive-host")]
#[allow(clippy::too_many_arguments)]
pub fn run_tui_access_streaming_message_events(
    workspace: &LocalReadWorkspace,
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    access: TuiTurnAccess,
    reasoning: super::TuiReasoningTurn,
    cancellation: &LocalReadCancellation,
    approval: Option<&mut TuiBuildApproval<'_>>,
    confirmation: Option<TuiFullAccessConfirmation>,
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
        confirmation,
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
    approval: Option<&mut TuiBuildApproval<'_>>,
    confirmation: Option<TuiFullAccessConfirmation>,
    deliver: &mut dyn FnMut(crate::streaming::StreamEnvelope) -> io::Result<()>,
    delivery: SessionDelivery,
) -> io::Result<TuiMessageTurn> {
    check_full_access_confirmation(workspace, route, goal, access, cancellation, confirmation)?;
    let mut sink = FrontendFrameSink::new(deliver);
    let input = [InputPart::Text(goal)];
    let approval = match (access.effective_permission(), approval) {
        (TuiWorkspacePermission::ReadOnly | TuiWorkspacePermission::FullAccess, _) => None,
        (TuiWorkspacePermission::Auto, approval) => approval,
        (TuiWorkspacePermission::Ask, Some(approval)) => Some(approval),
        (TuiWorkspacePermission::Ask, None) => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Ask requires workspace approval support",
            ));
        }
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
        access.effective_permission(),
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
    use crate::brain::ModelProvider;

    let provider = ModelProvider::parse(&route.provider).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a built-in session provider",
        )
    })?;
    crate::brain::validate_model_name_for_provider(&route.model, provider)
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    if !crate::catalog_data::builtin_text_tool_session_supported(&route.provider, &route.model)
        .map_err(io::Error::other)?
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            InputError::IncompatibleTextToolModel,
        ));
    }
    validate_model_goal(goal)?;
    let first_submission = !chat.has_first_submission();
    let previous_count = chat.session().list_tasks().len();
    let context_report = std::cell::RefCell::new(None);
    let args = session_turn_arguments(route, goal);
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
            cancelled: &|| cancellation.requested(),
            report: &context_report,
            on_admission: &|admitted, source| {
                if first_submission && !cancellation.requested() {
                    *prepared.borrow_mut() = Some(super::thread_title::PreparedTitle::prepare(
                        admitted, source,
                    ));
                }
            },
        },
        &|flag| cancellation.bind(flag),
        &|session_id, task_id, turn_id, result| {
            *answer.borrow_mut() = Some(final_message(session_id, task_id, turn_id, result));
        },
    );
    if !admitted.get() {
        // No decision or title request can run before the initial delivery
        // succeeds. Roll back only the new, unexecuted task.
        chat.restore_unadmitted(previous_count, first_submission)?;
    }
    let turn = match complete_frontend_result(execution, answer.into_inner()) {
        Ok(turn) => turn,
        Err(cause) => {
            if let Err(recovery) = chat.finalize_failed_submission(previous_count, first_submission)
            {
                return Err(io::Error::new(
                    cause.kind(),
                    format!("{cause}; chat recovery failed: {}", recovery.kind()),
                ));
            }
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
        TuiWorkspacePermission::ReadOnly,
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
    permission: TuiWorkspacePermission,
    approval: Option<&mut TuiBuildApproval<'_>>,
) -> io::Result<MessageTurn> {
    #[cfg(not(feature = "interactive-host"))]
    let _ = reasoning;
    use crate::brain::ModelProvider;

    let goal = prepare_text_input(input)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let profile_source = if let Some(provider) = ModelProvider::parse(&route.provider) {
        crate::brain::validate_model_name_for_provider(&route.model, provider)
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
        if !crate::catalog_data::builtin_text_tool_session_supported(&route.provider, &route.model)
            .map_err(io::Error::other)?
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                InputError::IncompatibleTextToolModel,
            ));
        }
        None
    } else {
        if !delivery.allows_catalog_profile() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a built-in session provider",
            ));
        }
        #[cfg(feature = "interactive-host")]
        {
            Some(super::model_selection::prepare_session_profile_source(
                &route.provider,
                &route.model,
                SESSION_MAX_ACTIONS,
                route.connection_binding,
            )?)
        }
        #[cfg(not(feature = "interactive-host"))]
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "catalog session providers require the TUI feature",
        ));
    };
    let plan_goal;
    let goal = if mode == Some(TuiWorkMode::Plan) {
        plan_goal = format!("Plan this request. Inspect only as needed and return an actionable plan; do not implement it.\n\nUser request:\n{goal}");
        plan_goal.as_str()
    } else {
        goal
    };
    let full_access = permission == TuiWorkspacePermission::FullAccess;
    let args = session_turn_arguments_with_permission(route, goal, full_access);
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
            frontend_answers: delivery.stream_answers() && profile_source.is_none(),
            profile_source,
            #[cfg(feature = "interactive-host")]
            reasoning,
            auto_workspace_build: permission == TuiWorkspacePermission::Auto,
            frontend_full_access_confirmed: full_access,
            workspace_build_prompt: has_approval.then_some(&mut relay),
        },
    );
    complete_frontend_result(execution, answer.into_inner())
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

fn session_turn_arguments(
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
) -> [std::ffi::OsString; 14] {
    session_turn_arguments_with_permission(route, goal, false)
}

fn session_turn_arguments_with_permission(
    route: &crate::frontend::session_model::SessionModelRoute,
    goal: &str,
    full_access: bool,
) -> [std::ffi::OsString; 14] {
    // This sink carries bounded metadata. The host delivers the final reply
    // separately, so raw provider deltas must never compete with the outcome.
    [
        "--permission-mode",
        if full_access { "full-access" } else { "ask" },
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
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn full_access_session_requires_consent_and_cannot_leak_or_survive_revocation() {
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
        mode.select_build_approval(TuiWorkspacePermission::FullAccess, true)
            .unwrap();
        let access = mode.snapshot();
        let mut grant = TuiFullAccessSession::default();
        assert!(grant.confirm(&workspace, &route, plan).is_err());
        assert!(grant.confirm(&workspace, &other_route, plan).is_err());
        assert!(grant
            .prepare_turn(&workspace, &route, "first", access)
            .is_err());
        grant.confirm(&workspace, &route, access).unwrap();

        for goal in ["first", "follow-up"] {
            let proof = grant
                .prepare_turn(&workspace, &route, goal, access)
                .unwrap();
            check_full_access_confirmation(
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
        assert!(check_full_access_confirmation(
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
    #[cfg(target_os = "linux")]
    fn native_full_access_confirmation_is_local_exact_and_expires() {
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
        assert_eq!(mode.build_approval(), TuiWorkspacePermission::Ask);
        let goal = "print a harmless line";
        let cancel = LocalReadCancellation::default();
        assert!(tui_full_access_supported(&route));
        assert!(!tui_full_access_supported(&hosted));
        mode.select_build_approval(TuiWorkspacePermission::FullAccess, true)
            .unwrap();
        let plan = mode.snapshot();
        assert!(
            prepare_tui_full_access_confirmation(&workspace, &route, goal, plan, "yes").is_err()
        );
        mode.select(TuiWorkMode::Build, true).unwrap();
        let full = mode.snapshot();
        assert!(
            prepare_tui_full_access_confirmation(&workspace, &route, goal, full, "Yes").is_err()
        );
        assert!(
            prepare_tui_full_access_confirmation(&workspace, &hosted, goal, full, "yes").is_err()
        );
        let proof =
            || prepare_tui_full_access_confirmation(&workspace, &route, goal, full, "yes").unwrap();
        assert!(
            check_full_access_confirmation(&workspace, &route, goal, full, &cancel, None).is_err()
        );
        assert!(check_full_access_confirmation(
            &workspace,
            &route,
            goal,
            plan,
            &cancel,
            Some(proof())
        )
        .is_err());
        assert!(check_full_access_confirmation(
            &distinct_capture,
            &route,
            goal,
            full,
            &cancel,
            Some(proof())
        )
        .is_err());
        assert!(check_full_access_confirmation(
            &workspace,
            &other_route,
            goal,
            full,
            &cancel,
            Some(proof())
        )
        .is_err());
        assert!(check_full_access_confirmation(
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
        assert!(check_full_access_confirmation(
            &workspace,
            &route,
            goal,
            full,
            &cancel,
            Some(expired)
        )
        .is_err());
        assert!(check_full_access_confirmation(
            &workspace,
            &route,
            goal,
            full,
            &cancel,
            Some(proof())
        )
        .is_ok());
        mode.select_build_sandbox(TuiSandboxScope::ReadOnly);
        assert_eq!(
            mode.snapshot().effective_permission(),
            TuiWorkspacePermission::ReadOnly
        );
        assert!(prepare_tui_full_access_confirmation(
            &workspace,
            &route,
            goal,
            mode.snapshot(),
            "yes"
        )
        .is_err());
        cancel.request();
        assert_eq!(
            check_full_access_confirmation(&workspace, &route, goal, full, &cancel, Some(proof()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    #[cfg(all(feature = "interactive-host", target_os = "linux"))]
    fn full_access_without_token_stops_before_provider_and_task() {
        let dir = crate::test_support::TempDir::with_prefix("rejentt-no-full-proof-");
        let workspace = LocalReadWorkspace::capture(dir.path()).unwrap();
        let route = crate::frontend::session_model::SessionModelRoute {
            provider: "ollama".into(),
            model: "fixture".into(),
            connection_binding: None,
        };
        let mut mode = TuiWorkModeState::default();
        mode.select_build_approval(TuiWorkspacePermission::FullAccess, true)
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
        assert_eq!(state.build_permission(), TuiWorkspacePermission::Ask);
        assert_eq!(
            state.snapshot().effective_permission(),
            TuiWorkspacePermission::ReadOnly
        );
        assert!(state.select(TuiWorkMode::Build, false).is_err());
        state.select(TuiWorkMode::Build, true).unwrap();
        let turn = state.snapshot();
        state
            .select_build_permission(TuiWorkspacePermission::ReadOnly, true)
            .unwrap();
        assert_eq!(
            state.snapshot().effective_permission(),
            TuiWorkspacePermission::ReadOnly
        );
        assert_eq!(turn.effective_permission(), TuiWorkspacePermission::Ask);
        assert!(state
            .select_build_permission(TuiWorkspacePermission::Ask, false)
            .is_err());
        state.select(TuiWorkMode::Plan, false).unwrap();
        state
            .select_build_permission(TuiWorkspacePermission::Ask, true)
            .unwrap();
        assert_eq!(
            state.snapshot().effective_permission(),
            TuiWorkspacePermission::ReadOnly
        );
        state.select(TuiWorkMode::Build, true).unwrap();
        assert_eq!(
            state.snapshot().effective_permission(),
            TuiWorkspacePermission::Ask
        );
    }

    #[test]
    fn independent_sandbox_and_approval_combine_without_widening_read_only() {
        let mut state = TuiWorkModeState::default();
        assert_eq!(state.build_sandbox(), TuiSandboxScope::Workspace);
        assert_eq!(state.build_approval(), TuiWorkspacePermission::Ask);
        state.select(TuiWorkMode::Build, true).unwrap();
        state.select_build_sandbox(TuiSandboxScope::ReadOnly);
        let readonly = state.snapshot();
        state
            .select_build_approval(TuiWorkspacePermission::Auto, false)
            .unwrap();
        assert_eq!(state.build_sandbox(), TuiSandboxScope::ReadOnly);
        assert_eq!(state.build_approval(), TuiWorkspacePermission::Auto);
        assert_eq!(
            state.snapshot().effective_permission(),
            TuiWorkspacePermission::ReadOnly
        );
        assert!(state
            .select_build_approval(TuiWorkspacePermission::ReadOnly, true)
            .is_err());
        state.select_build_sandbox(TuiSandboxScope::Workspace);
        assert_eq!(
            state.snapshot().effective_permission(),
            TuiWorkspacePermission::Auto
        );
        assert_eq!(
            readonly.effective_permission(),
            TuiWorkspacePermission::ReadOnly
        );
        state.select(TuiWorkMode::Plan, true).unwrap();
        assert_eq!(
            state.snapshot().effective_sandbox(),
            TuiSandboxScope::ReadOnly
        );
        assert_eq!(
            state.snapshot().effective_permission(),
            TuiWorkspacePermission::ReadOnly
        );
    }

    #[test]
    fn auto_is_explicit_and_plan_never_inherits_build_mutation_authority() {
        let mut state = TuiWorkModeState::default();
        let plan = state.snapshot();
        assert_eq!(
            state
                .select_build_permission(TuiWorkspacePermission::Auto, false)
                .unwrap(),
            TuiWorkspacePermission::ReadOnly
        );
        state.select(TuiWorkMode::Build, false).unwrap();
        let build = state.snapshot();
        assert_eq!(build.effective_permission(), TuiWorkspacePermission::Auto);
        state.select(TuiWorkMode::Plan, false).unwrap();
        assert_eq!(
            state.snapshot().effective_permission(),
            TuiWorkspacePermission::ReadOnly
        );
        assert_eq!(
            plan.effective_permission(),
            TuiWorkspacePermission::ReadOnly
        );
        assert_eq!(build.effective_permission(), TuiWorkspacePermission::Auto);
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
            assert!(cancellation.0.lock().unwrap().task_flag.is_none());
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
        assert!(control.0.lock().unwrap().task_flag.is_none());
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
            assert_eq!(args[3], provider);
            assert_eq!(args[7], "Fixture goal");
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
            assert!(control.0.lock().unwrap().task_flag.is_none());
        }
    }

    #[test]
    fn cancellation_after_binding_updates_the_active_task_flag() {
        let control = LocalReadCancellation::default();
        let request_handle = control.clone();
        let active = Arc::new(AtomicBool::new(false));
        assert!(!control.task_was_bound());
        control.bind(Arc::clone(&active)).unwrap();
        assert!(!control.requested());
        assert!(control.task_was_bound());
        assert!(!active.load(Ordering::SeqCst));

        request_handle.request();

        assert!(control.requested());
        assert!(active.load(Ordering::SeqCst));

        let subsequent = LocalReadCancellation::default();
        let subsequent_flag = Arc::new(AtomicBool::new(false));
        subsequent.bind(Arc::clone(&subsequent_flag)).unwrap();
        assert!(!subsequent.requested());
        assert!(!subsequent_flag.load(Ordering::SeqCst));
    }
}
