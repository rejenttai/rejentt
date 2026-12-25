use rejentt::cli::{
    self, ChatSession, LocalReadCancellation, TuiNetworkScope, TuiSandboxScope, TuiTurnAccess,
    TuiWorkMode, TuiWorkModeState,
};
use rejentt::frontend::session_model::{SessionModelDefault, SessionModelRoute};
use rejentt::frontend::FrontendProtocol;
use rejentt::streaming::StreamEnvelope;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufReader};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use uuid::Uuid;

use super::{protocol, wire};

#[cfg(all(
    any(test, feature = "linked-managed-runtime-qualification"),
    target_os = "linux",
    feature = "explicit-proxy-host-fixture"
))]
mod network_approval_qualification;

#[derive(Clone, Copy)]
struct HostAccess {
    sandbox: TuiSandboxScope,
    network: TuiNetworkScope,
    approval: cli::TuiApprovalMode,
}

impl HostAccess {
    fn from_args(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let (mut sandbox, mut network) = (TuiSandboxScope::ReadOnly, TuiNetworkScope::Restricted);
        let mut approval_override = None;
        let mut args = args;
        while let Some(option) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| format!("missing value for {option}"))?;
            match (option.as_str(), value.as_str()) {
                ("--sandbox-mode", "read-only") => sandbox = TuiSandboxScope::ReadOnly,
                ("--sandbox-mode", "workspace-write") => sandbox = TuiSandboxScope::Workspace,
                ("--network-policy", "restricted") => network = TuiNetworkScope::Restricted,
                ("--network-policy", "enabled") => network = TuiNetworkScope::Enabled,
                ("--approval-policy", value) => {
                    approval_override =
                        Some(cli::TuiApprovalMode::parse_setting(value).map_err(str::to_owned)?);
                }
                ("--sandbox-mode", _) => {
                    return Err("App Server supports host-selected read-only or workspace-write sandbox mode".into());
                }
                ("--network-policy", _) => {
                    return Err("network policy must be restricted or enabled".into());
                }
                _ => return Err(format!("unknown App Server option: {option}")),
            }
        }

        let approval = match approval_override {
            Some(approval) => approval,
            None => cli::session_approval_default().map_err(|error| error.kind().to_string())?,
        };
        Ok(Self {
            sandbox,
            network,
            approval,
        })
    }

    fn turn_access(self) -> io::Result<TuiTurnAccess> {
        let mut state = TuiWorkModeState::new();
        state.select_build_sandbox(self.sandbox)?;
        state.select_build_network(self.network)?;
        state.select_build_approval(self.approval, true)?;
        // Build/Plan controls the tools offered to the model. The selected
        // sandbox is an independent policy and must not hide exec_command.
        state.select(TuiWorkMode::Build, true)?;
        Ok(state.snapshot())
    }
}

// A dropped channel item owns the same host lifecycle, not an orphaned
// background process. The guard follows the actual chat into the worker.
struct HostOwnedChat(Box<ChatSession>, bool);
impl HostOwnedChat {
    fn close(&mut self) -> io::Result<()> {
        if !self.1 {
            self.0.recover_after_host_failure()?;
            self.1 = true;
        }
        Ok(())
    }
}
impl Drop for HostOwnedChat {
    fn drop(&mut self) {
        if self.close().is_err() {
            eprintln!("App Server background cleanup is not verified");
        }
    }
}

struct HostedThread {
    chat: HostOwnedChat,
    route: SessionModelRoute,
}

struct ActiveTurn {
    thread_id: Uuid,
    #[cfg(all(target_os = "linux", feature = "linked-managed-runtime-qualification"))]
    start_request_id: u32,
    route: SessionModelRoute,
    cancellation: LocalReadCancellation,
    worker: JoinHandle<()>,
    #[cfg(all(
        any(test, feature = "linked-managed-runtime-qualification"),
        target_os = "linux",
        feature = "explicit-proxy-host-fixture"
    ))]
    network_approval_context: Option<network_approval_qualification::TurnContext>,
}

enum ServerEvent {
    Input(io::Result<wire::Frame>),
    Stream {
        request_id: u32,
        thread_id: Uuid,
        envelope: StreamEnvelope,
    },
    Approval(ApprovalRequest),
    #[cfg(all(target_os = "linux", feature = "linked-managed-runtime-qualification"))]
    NetworkApproval {
        context: network_approval_qualification::TurnContext,
        pending: rejentt::frontend::network_approval_qualification::PendingNetworkApproval,
        accepted: std::sync::mpsc::SyncSender<bool>,
    },
    TurnFinished {
        request_id: u32,
        thread_id: Uuid,
        chat: HostOwnedChat,
        result: Result<FinishedTurn, TurnFailure>,
    },
}

struct ApprovalRequest {
    request_id: u32,
    approval_id: String,
    task_id: Uuid,
    turn_id: Uuid,
    summary: String,
    cancellation: LocalReadCancellation,
    reply: Sender<bool>,
}

// Preserve the existing WorkspaceAction channel and map. The separate typed
// request can occupy it only in the explicit, binary-unit-test qualification.
enum PendingApproval {
    Workspace(Sender<bool>),
    #[cfg(all(
        any(test, feature = "linked-managed-runtime-qualification"),
        target_os = "linux",
        feature = "explicit-proxy-host-fixture"
    ))]
    Network(network_approval_qualification::Pending),
}

impl PendingApproval {
    fn deny(self) {
        match self {
            Self::Workspace(reply) => {
                let _ = reply.send(false);
            }
            #[cfg(all(
                any(test, feature = "linked-managed-runtime-qualification"),
                target_os = "linux",
                feature = "explicit-proxy-host-fixture"
            ))]
            Self::Network(pending) => pending.deny(),
        }
    }
}

struct TurnFailure {
    kind: io::ErrorKind,
    workspace_cleanup_pending: bool,
    diagnostic_code: Option<&'static str>,
}

impl From<io::Error> for TurnFailure {
    fn from(error: io::Error) -> Self {
        Self {
            kind: error.kind(),
            workspace_cleanup_pending: error
                .get_ref()
                .is_some_and(|cause| cause.is::<cli::ChatProcessCleanupPending>()),
            // Host-readable category from a typed shared Runtime failure;
            // never expose raw provider errors, workspace paths or guidance.
            diagnostic_code: match error.get_ref().and_then(|cause| {
                cause.downcast_ref::<rejentt::harness::execution::GoalTurnError>()
            }) {
                Some(rejentt::harness::execution::GoalTurnError::RootProjectGuidance(_)) => {
                    Some("project_guidance_unavailable")
                }
                _ => None,
            },
        }
    }
}

struct FinishedTurn {
    exit_code: i32,
    final_message: Option<cli::FinalMessage>,
    save_failed: bool,
    event_delivery_failed: bool,
}

#[derive(Deserialize)]
struct RequestHeader {
    request_id: u32,
    method: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyParams {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ThreadStartRequest {
    request_id: u32,
    method: String,
    #[serde(rename = "params")]
    _params: EmptyParams,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TurnStartParams {
    thread_id: String,
    message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TurnStartRequest {
    request_id: u32,
    method: String,
    params: TurnStartParams,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TurnInterruptParams {
    thread_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TurnInterruptRequest {
    request_id: u32,
    method: String,
    params: TurnInterruptParams,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApprovalRespondParams {
    approval_id: String,
    approved: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalRespondRequest {
    request_id: u32,
    method: String,
    params: ApprovalRespondParams,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackgroundListParams {
    thread_id: String,
    cursor: Option<String>,
    limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackgroundTerminateParams {
    thread_id: String,
    process_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackgroundRequest<T> {
    request_id: u32,
    method: String,
    params: T,
}

pub(super) fn entry(args: impl Iterator<Item = String>) -> ExitCode {
    let access = match HostAccess::from_args(args) {
        Ok(access) => access,
        Err(message) => {
            eprintln!("App Server host configuration error: {message}");
            return ExitCode::FAILURE;
        }
    };
    match serve(access) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("App Server I/O failed: {}", error.kind());
            ExitCode::FAILURE
        }
    }
}

fn serve(access: HostAccess) -> io::Result<()> {
    let workspace = std::env::current_dir()?;
    let (events, receiver) = mpsc::channel();
    let reader_events = events.clone();
    thread::Builder::new()
        .name("rejentt-app-server-stdin".into())
        .spawn(move || {
            let stdin = io::stdin();
            let mut input = BufReader::new(stdin.lock());
            loop {
                let frame = wire::read_request(&mut input);
                let finished = matches!(frame, Ok(wire::Frame::Eof) | Err(_));
                if reader_events.send(ServerEvent::Input(frame)).is_err() || finished {
                    break;
                }
            }
        })?;

    let mut output = io::stdout().lock();
    let mut server = Server {
        events,
        output: &mut output,
        workspace,
        access,
        protocol: None,
        threads: HashMap::new(),
        active: None,
        pending_approvals: HashMap::new(),
        shutting_down: false,
    };
    server.run(receiver)
}

struct Server<'output> {
    events: Sender<ServerEvent>,
    output: &'output mut dyn io::Write,
    workspace: PathBuf,
    access: HostAccess,
    protocol: Option<FrontendProtocol>,
    threads: HashMap<Uuid, HostedThread>,
    active: Option<ActiveTurn>,
    pending_approvals: HashMap<String, PendingApproval>,
    shutting_down: bool,
}

impl Server<'_> {
    fn run(&mut self, receiver: Receiver<ServerEvent>) -> io::Result<()> {
        while let Ok(event) = receiver.recv() {
            match event {
                ServerEvent::Input(Ok(wire::Frame::Complete(bytes))) => {
                    self.handle_request(&bytes)?;
                }
                ServerEvent::Input(Ok(wire::Frame::Eof)) | ServerEvent::Input(Err(_)) => {
                    self.disconnect();
                }
                ServerEvent::Input(Ok(wire::Frame::Oversized)) => {
                    self.write_error(None, "frame_too_large")?;
                    self.disconnect();
                }
                ServerEvent::Input(Ok(wire::Frame::Truncated)) => {
                    self.write_error(None, "truncated_frame")?;
                    self.disconnect();
                }
                ServerEvent::Stream {
                    request_id,
                    thread_id,
                    envelope,
                } => {
                    #[cfg(all(
                        target_os = "linux",
                        feature = "linked-managed-runtime-qualification"
                    ))]
                    if let rejentt::streaming::StreamEvent::TurnStarted { task_id, turn_id } =
                        &envelope.event
                    {
                        self.bind_network_turn_started(request_id, thread_id, task_id, turn_id);
                    }
                    self.write_json(json!({
                        "method": "turn/event",
                        "params": {
                            "requestId": request_id,
                            "threadId": thread_id.to_string(),
                            "event": envelope,
                        }
                    }))?;
                }
                ServerEvent::Approval(approval) => self.register_approval(approval)?,
                #[cfg(all(target_os = "linux", feature = "linked-managed-runtime-qualification"))]
                ServerEvent::NetworkApproval {
                    context,
                    pending,
                    accepted,
                } => {
                    self.accept_network_owner_event(context, pending, accepted)?;
                }
                ServerEvent::TurnFinished {
                    request_id,
                    thread_id,
                    chat,
                    result,
                } => {
                    self.finish_turn(request_id, thread_id, chat, result)?;
                    if self.shutting_down {
                        return self.close_threads();
                    }
                }
            }
            if self.shutting_down && self.active.is_none() {
                return self.close_threads();
            }
        }
        Ok(())
    }

    fn handle_request(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.protocol.is_none() {
            let initialization = protocol::initialize(bytes);
            let ready = initialization.protocol.is_some();
            let reply = initialization.reply;
            wire::write_reply(&mut self.output, &reply)?;
            if ready {
                self.protocol = initialization.protocol;
            }
            return Ok(());
        }
        let Ok(header) = serde_json::from_slice::<RequestHeader>(bytes) else {
            return self.write_error(None, "invalid_request");
        };
        if header.method == "initialize" {
            return self.write_error(Some(header.request_id), "already_initialized");
        }
        if !self
            .protocol
            .is_some_and(|protocol| protocol.supports_task_execution())
        {
            return self.write_error(Some(header.request_id), "task_execution_not_negotiated");
        }
        let background_method = header.method.starts_with("thread/backgroundTerminals/");
        if background_method
            && !self
                .protocol
                .is_some_and(|protocol| protocol.supports_background_terminals())
        {
            return self.write_error(
                Some(header.request_id),
                "background_terminals_not_negotiated",
            );
        }
        match header.method.as_str() {
            "thread/start" => self.start_thread(bytes),
            "turn/start" => self.start_turn(bytes),
            "turn/interrupt" => self.interrupt_turn(bytes),
            "approval/respond" => self.respond_to_approval(bytes),
            #[cfg(all(
                any(test, feature = "linked-managed-runtime-qualification"),
                target_os = "linux",
                feature = "explicit-proxy-host-fixture"
            ))]
            "network_approval/respond" => self.respond_to_network_approval(bytes),
            "thread/backgroundTerminals/list" => self.list_background(bytes),
            "thread/backgroundTerminals/terminate" => self.terminate_background(bytes),
            "thread/backgroundTerminals/clean" => self.clean_background(bytes),
            _ => self.write_error(Some(header.request_id), "method_not_supported"),
        }
    }

    fn start_thread(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Ok(request) = serde_json::from_slice::<ThreadStartRequest>(bytes) else {
            return self.write_error(None, "invalid_request");
        };
        if request.method != "thread/start" {
            return self.write_error(Some(request.request_id), "invalid_request");
        }
        let route = match cli::session_model_default() {
            Ok(SessionModelDefault::Manual(route)) => route,
            Ok(SessionModelDefault::Unconfigured) => {
                return self.write_error(Some(request.request_id), "model_not_configured");
            }
            Ok(SessionModelDefault::Automatic) => {
                return self.write_error(Some(request.request_id), "automatic_model_not_supported");
            }
            Err(error) => {
                return self.write_error(Some(request.request_id), &error.kind().to_string())
            }
        };
        let chat = match ChatSession::new(&self.workspace) {
            Ok(chat) => chat,
            Err(error) => {
                return self.write_error(Some(request.request_id), &error.kind().to_string())
            }
        };
        let thread_id = chat.thread_id();
        let title = chat.title();
        self.threads.insert(
            thread_id,
            HostedThread {
                chat: HostOwnedChat(Box::new(chat), false),
                route,
            },
        );
        self.write_json(json!({
            "request_id": request.request_id,
            "thread": {"id": thread_id.to_string(), "title": title}
        }))
    }

    fn start_turn(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Ok(request) = serde_json::from_slice::<TurnStartRequest>(bytes) else {
            return self.write_error(None, "invalid_request");
        };
        if request.method != "turn/start" {
            return self.write_error(Some(request.request_id), "invalid_request");
        }
        let thread_id = match Uuid::parse_str(&request.params.thread_id) {
            Ok(thread_id) => thread_id,
            Err(_) => return self.write_error(Some(request.request_id), "invalid_request"),
        };
        if self.active.is_some() {
            return self.write_error(Some(request.request_id), "turn_already_running");
        }
        // The current App Server shares one workspace and task worker. Do
        // not cross into another session's workspace mutation fence while an
        // earlier session still owns a native lifetime or unresolved cleanup.
        if self.threads.iter().any(|(id, other)| {
            *id != thread_id
                && (other.chat.0.background_cleanup_pending()
                    || other
                        .chat
                        .0
                        .background_processes()
                        .map_or(true, |p| !p.is_empty()))
        }) {
            return self.write_error(
                Some(request.request_id),
                "background_thread_has_live_processes",
            );
        }
        let Some(thread) = self.threads.remove(&thread_id) else {
            return self.write_error(Some(request.request_id), "thread_not_found");
        };
        let access = match self.access.turn_access() {
            Ok(access) => access,
            Err(error) => {
                self.threads.insert(thread_id, thread);
                return self.write_error(Some(request.request_id), &error.kind().to_string());
            }
        };
        let cancellation = LocalReadCancellation::default();
        let worker_cancellation = cancellation.clone();
        let worker_events = self.events.clone();
        let active_route = thread.route.clone();
        let worker_thread = Arc::new(Mutex::new(Some(thread)));
        let thread_for_worker = Arc::clone(&worker_thread);
        let request_id = request.request_id;
        let message = request.params.message;
        let background = self
            .protocol
            .is_some_and(|protocol| protocol.supports_background_terminals());
        let approval_events = worker_events.clone();
        let approval_cancellation = worker_cancellation.clone();
        #[cfg(all(target_os = "linux", feature = "linked-managed-runtime-qualification"))]
        let network_events = worker_events.clone();
        #[cfg(all(target_os = "linux", feature = "linked-managed-runtime-qualification"))]
        let network_cancellation = worker_cancellation.clone();
        let worker = match thread::Builder::new()
            .name("rejentt-app-server-turn".into())
            .spawn(move || {
                let Some(HostedThread { mut chat, route }) = thread_for_worker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                else {
                    return;
                };
                let mut approval = move |
                    task_id: Uuid,
                    turn_id: Uuid,
                    action: &rejentt::harness::execution::WorkspaceAction,
                | {
                    let summary = format!("{action:?}");
                    if summary.len() > 16 * 1024 {
                        return Err(());
                    }
                    let approval_id = Uuid::new_v4().to_string();
                    let (reply, decision) = mpsc::channel();
                    approval_events
                        .send(ServerEvent::Approval(ApprovalRequest {
                            request_id,
                            approval_id,
                            task_id,
                            turn_id,
                            summary,
                            cancellation: approval_cancellation.clone(),
                            reply,
                        }))
                        .map_err(|_| ())?;
                    wait_for_approval(decision, &approval_cancellation)
                };
                let mut deliver = |envelope: StreamEnvelope| {
                    worker_events
                        .send(ServerEvent::Stream {
                            request_id,
                            thread_id,
                            envelope,
                        })
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::BrokenPipe, "client disconnected")
                        })
                };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    #[cfg(all(
                        target_os = "linux",
                        feature = "linked-managed-runtime-qualification"
                    ))]
                    {
                        let mut network_owner =
                            |pending, cancelled: &std::sync::atomic::AtomicBool| {
                                network_approval_qualification::relay_owner_request(
                                    &network_events,
                                    request_id,
                                    thread_id,
                                    pending,
                                    cancelled,
                                    &network_cancellation,
                                )
                            };
                        cli::run_chat_session_with_network_owner(
                            &mut chat.0,
                            &route,
                            &message,
                            access,
                            &worker_cancellation,
                            Some(&mut approval),
                            &mut deliver,
                            background,
                            &mut network_owner,
                        )
                    }
                    #[cfg(not(all(
                        target_os = "linux",
                        feature = "linked-managed-runtime-qualification"
                    )))]
                    {
                        let run = if background {
                            cli::run_chat_session_background_message_events
                        } else {
                            cli::run_chat_session_access_message_events
                        };
                        run(
                            &mut chat.0,
                            &route,
                            &message,
                            access,
                            &worker_cancellation,
                            Some(&mut approval),
                            &mut deliver,
                        )
                    }
                }))
                .map_err(|_| {
                    // Panic recovery never treats a lost worker as native cleanup.
                    let recovery = chat.0.recover_after_host_failure();
                    TurnFailure {
                        kind: io::ErrorKind::Other,
                        workspace_cleanup_pending: recovery.is_err(),
                        diagnostic_code: None,
                    }
                })
                .and_then(|result| {
                    result
                        .map(|turn| FinishedTurn {
                            exit_code: turn.turn.exit_code,
                            final_message: turn.turn.final_message,
                            save_failed: turn.save_error.is_some(),
                            event_delivery_failed: turn.turn.event_delivery_error.is_some(),
                        })
                        .map_err(TurnFailure::from)
                });
                let _ = worker_events.send(ServerEvent::TurnFinished {
                    request_id,
                    thread_id,
                    chat,
                    result,
                });
            }) {
            Ok(worker) => worker,
            Err(error) => {
                if let Some(thread) = worker_thread
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    self.threads.insert(thread_id, thread);
                }
                return self.write_error(Some(request_id), &error.kind().to_string());
            }
        };
        self.active = Some(ActiveTurn {
            thread_id,
            #[cfg(all(target_os = "linux", feature = "linked-managed-runtime-qualification"))]
            start_request_id: request_id,
            route: active_route,
            cancellation,
            worker,
            #[cfg(all(
                any(test, feature = "linked-managed-runtime-qualification"),
                target_os = "linux",
                feature = "explicit-proxy-host-fixture"
            ))]
            network_approval_context: None,
        });
        self.write_json(json!({
            "request_id": request_id,
            "accepted": true,
            "thread_id": thread_id.to_string(),
        }))
    }

    fn interrupt_turn(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Ok(request) = serde_json::from_slice::<TurnInterruptRequest>(bytes) else {
            return self.write_error(None, "invalid_request");
        };
        if request.method != "turn/interrupt" {
            return self.write_error(Some(request.request_id), "invalid_request");
        }
        let thread_id = match Uuid::parse_str(&request.params.thread_id) {
            Ok(thread_id) => thread_id,
            Err(_) => return self.write_error(Some(request.request_id), "invalid_request"),
        };
        let Some(active) = self.active.as_ref() else {
            return self.write_error(Some(request.request_id), "no_active_turn");
        };
        if active.thread_id != thread_id {
            return self.write_error(Some(request.request_id), "thread_not_found");
        }
        active.cancellation.request();
        self.deny_pending_approvals();
        self.write_json(json!({"request_id":request.request_id,"accepted":true}))
    }

    fn respond_to_approval(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Ok(request) = serde_json::from_slice::<ApprovalRespondRequest>(bytes) else {
            return self.write_error(None, "invalid_request");
        };
        if request.method != "approval/respond" {
            return self.write_error(Some(request.request_id), "invalid_request");
        }
        // A WorkspaceAction reply must never consume a typed network request.
        if !matches!(
            self.pending_approvals.get(&request.params.approval_id),
            Some(PendingApproval::Workspace(_))
        ) {
            return self.write_error(Some(request.request_id), "approval_not_found");
        }
        let Some(PendingApproval::Workspace(reply)) =
            self.pending_approvals.remove(&request.params.approval_id)
        else {
            unreachable!("workspace approval checked above");
        };
        if reply.send(request.params.approved).is_err() {
            return self.write_error(Some(request.request_id), "approval_expired");
        }
        self.write_json(json!({"request_id":request.request_id,"accepted":true}))
    }

    fn register_approval(&mut self, approval: ApprovalRequest) -> io::Result<()> {
        let ApprovalRequest {
            request_id,
            approval_id,
            task_id,
            turn_id,
            summary,
            cancellation,
            reply,
        } = approval;
        if self.shutting_down
            || cancellation.requested()
            || self
                .active
                .as_ref()
                .is_none_or(|active| active.cancellation.requested())
        {
            let _ = reply.send(false);
            return Ok(());
        }
        self.pending_approvals
            .insert(approval_id.clone(), PendingApproval::Workspace(reply));
        self.write_json(json!({
            "method": "approval/requested",
            "params": {
                "requestId": request_id,
                "approvalId": approval_id,
                "taskId": task_id.to_string(),
                "turnId": turn_id.to_string(),
                "action": summary,
            }
        }))
    }

    fn finish_turn(
        &mut self,
        request_id: u32,
        thread_id: Uuid,
        mut chat: HostOwnedChat,
        result: Result<FinishedTurn, TurnFailure>,
    ) -> io::Result<()> {
        if self
            .active
            .as_ref()
            .is_none_or(|active| active.thread_id != thread_id)
        {
            return Err(io::Error::other(
                "completed turn did not match the active thread",
            ));
        }
        let active = self.active.take().expect("active turn checked above");
        #[cfg(all(
            any(test, feature = "linked-managed-runtime-qualification"),
            target_os = "linux",
            feature = "explicit-proxy-host-fixture"
        ))]
        self.discard_network_approvals();
        let _ = active.worker.join();
        let route = active.route;
        let settlements = chat.0.take_background_settlements();
        let cleanup_pending = chat.0.background_cleanup_pending()
            || result
                .as_ref()
                .err()
                .is_some_and(|error| error.workspace_cleanup_pending);
        self.threads.insert(thread_id, HostedThread { chat, route });
        let result = match result {
            Ok(result)
                if !result.save_failed && !result.event_delivery_failed && !cleanup_pending =>
            {
                json!({
                    "status": if result.exit_code == 0 { "completed" } else { "failed" },
                    "exitCode": result.exit_code,
                    "finalMessage": result.final_message.map(|message| json!({
                        "taskId": message.task_id.to_string(),
                        "turnId": message.turn_id.to_string(),
                        "text": message.text,
                        "truncated": message.truncated,
                    })),
                })
            }
            Ok(result) => json!({
                "status": "failed",
                "exitCode": result.exit_code,
                "saveFailed": result.save_failed,
                "eventDeliveryFailed": result.event_delivery_failed,
            }),
            Err(failure) => {
                let mut result = json!({"status":"failed","errorKind":failure.kind.to_string()});
                if failure.workspace_cleanup_pending {
                    result["code"] = json!("workspace_process_cleanup_pending");
                } else if let Some(code) = failure.diagnostic_code {
                    result["code"] = json!(code);
                }
                result
            }
        };
        let mut result = result;
        if self
            .protocol
            .is_some_and(|protocol| protocol.supports_background_terminals())
        {
            result["backgroundSettlements"] = json!(settlements
                .iter()
                .map(settlement_metadata)
                .collect::<Vec<_>>());
            result["backgroundCleanupPending"] = json!(cleanup_pending);
        }
        self.write_json(json!({
            "method": "turn/completed",
            "params": {
                "requestId": request_id,
                "threadId": thread_id.to_string(),
                "result": result,
            }
        }))
    }

    fn idle_thread(&mut self, thread_id: &str) -> Result<&mut HostedThread, &'static str> {
        let thread_id = Uuid::parse_str(thread_id).map_err(|_| "invalid_request")?;
        if self
            .active
            .as_ref()
            .is_some_and(|active| active.thread_id == thread_id)
        {
            return Err("turn_already_running");
        }
        self.threads.get_mut(&thread_id).ok_or("thread_not_found")
    }

    fn list_background(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Ok(request) = serde_json::from_slice::<BackgroundRequest<BackgroundListParams>>(bytes)
        else {
            return self.write_error(None, "invalid_request");
        };
        if request.method != "thread/backgroundTerminals/list" {
            return self.write_error(Some(request.request_id), "invalid_request");
        }
        let cursor = match request
            .params
            .cursor
            .as_deref()
            .map(str::parse::<i32>)
            .transpose()
        {
            Ok(cursor) => cursor,
            Err(_) => return self.write_error(Some(request.request_id), "invalid_request"),
        };
        let chat = match self.idle_thread(&request.params.thread_id) {
            Ok(thread) => &thread.chat.0,
            Err(code) => return self.write_error(Some(request.request_id), code),
        };
        let mut entries = match chat.background_processes() {
            Ok(entries) => entries,
            Err(error) => {
                return self.write_error(Some(request.request_id), &error.kind().to_string())
            }
        };
        let cleanup_pending = chat.background_cleanup_pending();
        entries.sort_by_key(|entry| entry.process_id);
        if let Some(cursor) = cursor {
            entries.retain(|entry| entry.process_id > cursor);
        }
        let limit = request
            .params
            .limit
            .map(|limit| limit.max(1) as usize)
            .unwrap_or(entries.len());
        let more = entries.len() > limit;
        entries.truncate(limit);
        let next_cursor = more
            .then(|| entries.last().map(|entry| entry.process_id.to_string()))
            .flatten();
        let data: Vec<_> = entries.iter().map(|p| json!({
            "itemId": p.run_id.to_string(), "processId": p.process_id.to_string(),
            "originTaskId": p.origin_task_id.to_string(), "originTurnId": p.origin_turn_id.to_string(),
            "profile": p.profile, "exited": p.exited, "cleanupConfirmed": p.cleanup_confirmed,
            "interactionAllowed": p.interaction_allowed,
            "osPid": null, "cpuPercent": null, "rssKb": null,
        })).collect();
        self.write_json(json!({"request_id":request.request_id,"data":data,"nextCursor":next_cursor,"cleanupPending":cleanup_pending}))
    }

    fn terminate_background(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Ok(request) =
            serde_json::from_slice::<BackgroundRequest<BackgroundTerminateParams>>(bytes)
        else {
            return self.write_error(None, "invalid_request");
        };
        if request.method != "thread/backgroundTerminals/terminate" {
            return self.write_error(Some(request.request_id), "invalid_request");
        }
        let process_id = match request.params.process_id.parse::<i32>() {
            Ok(id) if id > 0 => id,
            _ => return self.write_error(Some(request.request_id), "invalid_request"),
        };
        self.close_background(
            request.request_id,
            &request.params.thread_id,
            Some(process_id),
        )
    }

    fn clean_background(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Ok(request) = serde_json::from_slice::<BackgroundRequest<TurnInterruptParams>>(bytes)
        else {
            return self.write_error(None, "invalid_request");
        };
        if request.method != "thread/backgroundTerminals/clean" {
            return self.write_error(Some(request.request_id), "invalid_request");
        }
        self.close_background(request.request_id, &request.params.thread_id, None)
    }

    fn close_background(
        &mut self,
        request_id: u32,
        thread_id: &str,
        process_id: Option<i32>,
    ) -> io::Result<()> {
        let chat = match self.idle_thread(thread_id) {
            Ok(thread) => &mut thread.chat.0,
            Err(code) => return self.write_error(Some(request_id), code),
        };
        let results = match chat.close_background_processes(process_id) {
            Ok(results) => results,
            Err(error) => return self.write_error(Some(request_id), &error.kind().to_string()),
        };
        let cleanup_pending = chat.background_cleanup_pending();
        let save_failed = chat.save().is_err();
        let settled = results.iter().map(settlement_metadata).collect::<Vec<_>>();
        let terminated = results.iter().any(|result| {
            result.cleanup_confirmed && matches!(result.outcome, rejentt::ProcessOutcome::Cancelled)
        });
        let mut response = json!({"request_id": request_id, "settlements": settled, "cleanupPending": cleanup_pending, "saveFailed": save_failed});
        if process_id.is_some() {
            response["terminated"] = json!(terminated);
        }
        if cleanup_pending || save_failed {
            response["status"] = json!("error");
        }
        self.write_json(response)
    }

    fn close_threads(&mut self) -> io::Result<()> {
        let mut failed = false;
        for (_, mut thread) in self.threads.drain() {
            failed |= thread.chat.close().is_err();
        }
        if failed {
            Err(io::Error::other("background cleanup is not verified"))
        } else {
            Ok(())
        }
    }

    fn deny_pending_approvals(&mut self) {
        for (_, pending) in self.pending_approvals.drain() {
            pending.deny();
        }
    }

    fn disconnect(&mut self) {
        self.shutting_down = true;
        if let Some(active) = self.active.as_ref() {
            active.cancellation.request();
        }
        self.deny_pending_approvals();
    }

    fn write_error(&mut self, request_id: Option<u32>, code: &str) -> io::Result<()> {
        self.write_json(json!({"request_id":request_id,"status":"error","code":code}))
    }

    fn write_json(&mut self, value: Value) -> io::Result<()> {
        wire::write_reply(&mut self.output, &value)
    }
}

fn settlement_metadata(result: &rejentt::ProcessResult) -> Value {
    json!({"itemId":result.run_id.to_string(), "outcome":result.outcome, "profile":result.profile,
        "cleanupConfirmed":result.cleanup_confirmed, "recoveryHold":result.recovery_hold,
        "outputBytes":result.output_bytes,"truncated":result.truncated})
}

fn wait_for_approval(
    decision: Receiver<bool>,
    cancellation: &LocalReadCancellation,
) -> Result<bool, ()> {
    loop {
        if cancellation.requested() {
            return Err(());
        }
        match decision.recv_timeout(Duration::from_millis(25)) {
            Ok(_) if cancellation.requested() => return Err(()),
            Ok(approved) => return Ok(approved),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err(()),
        }
    }
}

impl Drop for Server<'_> {
    fn drop(&mut self) {
        self.disconnect();
        if let Some(active) = self.active.take() {
            let _ = active.worker.join();
        }
        let _ = self.close_threads();
    }
}

#[cfg(test)]
mod tests {
    use super::{wait_for_approval, ApprovalRequest, HostAccess, Server};
    use rejentt::cli::{LocalReadCancellation, TuiApprovalMode, TuiNetworkScope, TuiSandboxScope};
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::sync::mpsc;
    use std::thread;
    use uuid::Uuid;

    #[test]
    fn root_guidance_failure_projects_only_safe_typed_diagnostic() {
        use rejentt::harness::execution::GoalTurnError;
        use rejentt::task_lifecycle::WorkspaceGuidanceReadError;
        let failure = super::TurnFailure::from(std::io::Error::other(
            GoalTurnError::RootProjectGuidance(WorkspaceGuidanceReadError::ReadFailed),
        ));
        assert_eq!(
            failure.diagnostic_code,
            Some("project_guidance_unavailable")
        );
        let unrelated =
            super::TurnFailure::from(std::io::Error::other("private provider error fixture"));
        assert_eq!(unrelated.diagnostic_code, None);
        assert!(!failure.workspace_cleanup_pending);
    }

    #[test]
    fn cancelled_approval_wait_finishes_without_a_host_reply() {
        let cancellation = LocalReadCancellation::default();
        let worker_cancellation = cancellation.clone();
        let (started, ready) = mpsc::channel();
        let worker = thread::spawn(move || {
            let (reply, decision) = mpsc::channel();
            started.send(()).expect("signal approval wait start");
            let result = wait_for_approval(decision, &worker_cancellation);
            drop(reply);
            result
        });
        ready.recv().expect("approval wait started");
        thread::sleep(std::time::Duration::from_millis(40));
        cancellation.request();
        assert_eq!(worker.join().expect("join approval wait"), Err(()));
    }

    #[test]
    fn late_approval_after_interrupt_is_denied_without_publication() {
        let (events, _receiver) = mpsc::channel();
        let mut output = Cursor::new(Vec::new());
        let mut server = Server {
            events,
            output: &mut output,
            workspace: std::env::temp_dir(),
            access: HostAccess {
                sandbox: TuiSandboxScope::ReadOnly,
                network: TuiNetworkScope::Restricted,
                approval: TuiApprovalMode::Untrusted,
            },
            protocol: None,
            threads: HashMap::new(),
            active: None,
            pending_approvals: HashMap::new(),
            shutting_down: false,
        };
        let cancellation = LocalReadCancellation::default();
        cancellation.request();
        let (reply, decision) = mpsc::channel();
        server
            .register_approval(ApprovalRequest {
                request_id: 7,
                approval_id: "late-approval".into(),
                task_id: Uuid::from_u128(1),
                turn_id: Uuid::from_u128(2),
                summary: "write file".into(),
                cancellation,
                reply,
            })
            .expect("discard a late approval");
        assert!(!decision.recv().expect("worker receives denial"));
        assert!(server.pending_approvals.is_empty());
        drop(server);
        assert!(output.get_ref().is_empty());
    }
}
