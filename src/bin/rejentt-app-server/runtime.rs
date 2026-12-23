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

struct HostedThread {
    chat: ChatSession,
    route: SessionModelRoute,
}

struct ActiveTurn {
    thread_id: Uuid,
    route: SessionModelRoute,
    cancellation: LocalReadCancellation,
    worker: JoinHandle<()>,
}

enum ServerEvent {
    Input(io::Result<wire::Frame>),
    Stream {
        request_id: u32,
        thread_id: Uuid,
        envelope: StreamEnvelope,
    },
    Approval {
        request_id: u32,
        approval_id: String,
        task_id: Uuid,
        turn_id: Uuid,
        summary: String,
        cancellation: LocalReadCancellation,
        reply: Sender<bool>,
    },
    TurnFinished {
        request_id: u32,
        thread_id: Uuid,
        chat: ChatSession,
        result: Result<FinishedTurn, io::ErrorKind>,
    },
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
    pending_approvals: HashMap<String, Sender<bool>>,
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
                    self.write_json(json!({
                        "method": "turn/event",
                        "params": {
                            "requestId": request_id,
                            "threadId": thread_id.to_string(),
                            "event": envelope,
                        }
                    }))?;
                }
                ServerEvent::Approval {
                    request_id,
                    approval_id,
                    task_id,
                    turn_id,
                    summary,
                    cancellation,
                    reply,
                } => {
                    self.register_approval(
                        request_id,
                        approval_id,
                        task_id,
                        turn_id,
                        summary,
                        cancellation,
                        reply,
                    )?;
                }
                ServerEvent::TurnFinished {
                    request_id,
                    thread_id,
                    chat,
                    result,
                } => {
                    self.finish_turn(request_id, thread_id, chat, result)?;
                    if self.shutting_down {
                        return Ok(());
                    }
                }
            }
            if self.shutting_down && self.active.is_none() {
                return Ok(());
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
        match header.method.as_str() {
            "thread/start" => self.start_thread(bytes),
            "turn/start" => self.start_turn(bytes),
            "turn/interrupt" => self.interrupt_turn(bytes),
            "approval/respond" => self.respond_to_approval(bytes),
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
        self.threads.insert(thread_id, HostedThread { chat, route });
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
        let approval_events = worker_events.clone();
        let approval_cancellation = worker_cancellation.clone();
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
                        .send(ServerEvent::Approval {
                            request_id,
                            approval_id,
                            task_id,
                            turn_id,
                            summary,
                            cancellation: approval_cancellation.clone(),
                            reply,
                        })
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
                    cli::run_chat_session_access_message_events(
                        &mut chat,
                        &route,
                        &message,
                        access,
                        &worker_cancellation,
                        Some(&mut approval),
                        &mut deliver,
                    )
                }))
                .map_err(|_| io::ErrorKind::Other)
                .and_then(|result| {
                    result
                        .map(|turn| FinishedTurn {
                            exit_code: turn.turn.exit_code,
                            final_message: turn.turn.final_message,
                            save_failed: turn.save_error.is_some(),
                            event_delivery_failed: turn.turn.event_delivery_error.is_some(),
                        })
                        .map_err(|error| error.kind())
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
            route: active_route,
            cancellation,
            worker,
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
        let Some(reply) = self.pending_approvals.remove(&request.params.approval_id) else {
            return self.write_error(Some(request.request_id), "approval_not_found");
        };
        if reply.send(request.params.approved).is_err() {
            return self.write_error(Some(request.request_id), "approval_expired");
        }
        self.write_json(json!({"request_id":request.request_id,"accepted":true}))
    }

    fn register_approval(
        &mut self,
        request_id: u32,
        approval_id: String,
        task_id: Uuid,
        turn_id: Uuid,
        summary: String,
        cancellation: LocalReadCancellation,
        reply: Sender<bool>,
    ) -> io::Result<()> {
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
        self.pending_approvals.insert(approval_id.clone(), reply);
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
        chat: ChatSession,
        result: Result<FinishedTurn, io::ErrorKind>,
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
        let _ = active.worker.join();
        let route = active.route;
        self.threads.insert(thread_id, HostedThread { chat, route });
        let result = match result {
            Ok(result) if !result.save_failed && !result.event_delivery_failed => json!({
                "status": if result.exit_code == 0 { "completed" } else { "failed" },
                "exitCode": result.exit_code,
                "finalMessage": result.final_message.map(|message| json!({
                    "taskId": message.task_id.to_string(),
                    "turnId": message.turn_id.to_string(),
                    "text": message.text,
                    "truncated": message.truncated,
                })),
            }),
            Ok(result) => json!({
                "status": "failed",
                "exitCode": result.exit_code,
                "saveFailed": result.save_failed,
                "eventDeliveryFailed": result.event_delivery_failed,
            }),
            Err(kind) => json!({"status":"failed","errorKind":kind.to_string()}),
        };
        self.write_json(json!({
            "method": "turn/completed",
            "params": {
                "requestId": request_id,
                "threadId": thread_id.to_string(),
                "result": result,
            }
        }))
    }

    fn deny_pending_approvals(&mut self) {
        for (_, reply) in self.pending_approvals.drain() {
            let _ = reply.send(false);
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

#[cfg(test)]
mod tests {
    use super::{wait_for_approval, HostAccess, Server};
    use rejentt::cli::{LocalReadCancellation, TuiApprovalMode, TuiNetworkScope, TuiSandboxScope};
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::sync::mpsc;
    use std::thread;
    use uuid::Uuid;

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
            .register_approval(
                7,
                "late-approval".into(),
                Uuid::from_u128(1),
                Uuid::from_u128(2),
                "write file".into(),
                cancellation,
                reply,
            )
            .expect("discard a late approval");
        assert!(!decision.recv().expect("worker receives denial"));
        assert!(server.pending_approvals.is_empty());
        drop(server);
        assert!(output.get_ref().is_empty());
    }
}

impl Drop for Server<'_> {
    fn drop(&mut self) {
        self.disconnect();
        if let Some(active) = self.active.take() {
            let _ = active.worker.join();
        }
    }
}
