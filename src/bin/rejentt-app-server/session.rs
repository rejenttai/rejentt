//! Local owner-authorized JSON-RPC. Transport capabilities describe delivery,
//! never authentication or permission. Only a locally spawned process with a
//! trusted workspace, model route and immutable policy can enter this mode.
mod rpc;
mod worker;

use rejentt::cli::{
    self, ChatSession, LocalReadWorkspace, TuiTurnAccess, TuiWorkMode, TuiWorkModeState,
    TuiWorkspacePermission,
};
use rejentt::frontend::session_model::SessionModelRoute;
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    ffi::OsString,
    io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::Duration,
};
use uuid::Uuid;

const SESSION_CAP: &str = "rejentt.session-rpc.v1";
const EVENT_CAP: &str = "rejentt.live-events.v1";
const APPROVAL_CAP: &str = "rejentt.approval.v1";
const HISTORY_CAP: &str = rejentt::frontend::TASK_HISTORY_CAPABILITY;
const MAX_REQUEST: usize = 64 * 1024;
const MAILBOX: usize = 64;
const REPLAY_BYTES: usize = 1024 * 1024;
const REPLAY_COUNT: usize = 512;
const PAGE_BYTES: usize = 128 * 1024;
const PAGE_COUNT: usize = 64;
type ParamsResult = Result<Value, rpc::Fault>;

struct Host {
    workspace: LocalReadWorkspace,
    route: SessionModelRoute,
    access: TuiTurnAccess,
    needs_approval: bool,
}

impl Host {
    fn from_args(args: &[OsString]) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid local owner launch");
        let (mut workspace, mut provider, mut model, mut permission) = (None, None, None, None);
        for pair in args.chunks(2) {
            if pair.len() != 2 {
                return Err(invalid());
            }
            let slot = match pair[0].to_str() {
                Some("--workspace") => &mut workspace,
                Some("--provider") => &mut provider,
                Some("--model") => &mut model,
                Some("--permission") => &mut permission,
                _ => return Err(invalid()),
            };
            if slot.replace(pair[1].clone()).is_some() {
                return Err(invalid());
            }
        }
        let absolute = PathBuf::from(workspace.ok_or_else(invalid)?);
        let workspace = LocalReadWorkspace::capture_session(&absolute)?;
        let provider = provider
            .and_then(|value| value.into_string().ok())
            .ok_or_else(invalid)?;
        let model = model
            .and_then(|value| value.into_string().ok())
            .ok_or_else(invalid)?;
        let route = cli::bind_app_server_model_route(provider, model)?;
        let mut policy = TuiWorkModeState::new();
        let permission = match permission.as_deref() {
            Some(value) => value.to_str().ok_or_else(invalid)?,
            None => "read",
        };
        let needs_approval = match permission {
            "read" => false,
            "ask" | "auto" => {
                policy.select_build_permission(
                    if permission == "ask" {
                        TuiWorkspacePermission::Ask
                    } else {
                        TuiWorkspacePermission::Auto
                    },
                    true,
                )?;
                policy.select(TuiWorkMode::Build, true)?;
                true
            }
            "full" => {
                // Explicit startup selection by the local host: never a wire
                // choice or restored grant. Each turn receives its own proof.
                policy.select_build_permission(TuiWorkspacePermission::FullAccess, true)?;
                policy.select_build_approval(cli::TuiApprovalMode::Never, false)?;
                policy.select(TuiWorkMode::Build, false)?;
                false
            }
            _ => return Err(invalid()),
        };
        Ok(Self {
            workspace,
            route,
            access: policy.snapshot(),
            needs_approval,
        })
    }
}

/// Per attachment, never a persisted history or checkpoint cursor.
struct Replay {
    epoch: Uuid,
    next: u64,
    bytes: usize,
    events: VecDeque<(u64, usize, Value)>,
}
impl Replay {
    fn new() -> Self {
        Self {
            epoch: Uuid::new_v4(),
            next: 1,
            bytes: 0,
            events: VecDeque::new(),
        }
    }
    fn push(
        &mut self,
        thread_id: Uuid,
        invocation_id: Uuid,
        event: rejentt::streaming::StreamEnvelope,
    ) -> io::Result<Value> {
        let sequence = self.next;
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| io::Error::other("event sequence exhausted"))?;
        let value = json!({"thread_id":thread_id,"epoch":self.epoch,"sequence":sequence,
            "invocation_id":invocation_id,"event":event});
        let size = serde_json::to_vec(&value).map_err(io::Error::other)?.len();
        if size > PAGE_BYTES {
            return Err(io::Error::other("event too large"));
        }
        while self.events.len() >= REPLAY_COUNT || self.bytes + size > REPLAY_BYTES {
            let (_, old, _) = self
                .events
                .pop_front()
                .ok_or_else(|| io::Error::other("event retention"))?;
            self.bytes -= old;
        }
        self.bytes += size;
        self.events.push_back((sequence, size, value.clone()));
        Ok(value)
    }
    fn page(&self, epoch: Uuid, after: u64, limit: usize) -> ParamsResult {
        if epoch != self.epoch {
            return Err(rpc::Fault::State("cursor_expired"));
        }
        let earliest = self.events.front().map_or(self.next, |row| row.0);
        if after < earliest.saturating_sub(1) {
            return Err(rpc::Fault::State("cursor_expired"));
        }
        if after >= self.next || limit == 0 || limit > PAGE_COUNT {
            return Err(rpc::Fault::Invalid);
        }
        let (mut bytes, mut next, mut events) = (0, after, Vec::new());
        for (seq, size, value) in self
            .events
            .iter()
            .filter(|entry| entry.0 > after)
            .take(limit)
        {
            if bytes + size > PAGE_BYTES {
                break;
            }
            bytes += size;
            next = *seq;
            events.push(value);
        }
        Ok(json!({"events":events,"next":next,"has_more":next.saturating_add(1)<self.next}))
    }
}

/// The pipe endpoints can revoke admission and cancellation immediately,
/// independently of the bounded controller mailbox. Installing a new
/// cancellation handle after revocation requests cancellation before it can
/// enter the shared Runtime. The flag is never reset on this connection.
#[derive(Clone, Default)]
struct Connection {
    closed: Arc<AtomicBool>,
    active: Arc<Mutex<Option<rejentt::cli::LocalReadCancellation>>>,
}
impl Connection {
    fn live(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }
    fn install(&self, cancellation: rejentt::cli::LocalReadCancellation) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.live() {
            cancellation.request()
        }
        *active = Some(cancellation);
    }
    fn clear(&self) {
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }
    fn revoke(&self) {
        self.closed.store(true, Ordering::Release);
        let active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cancellation) = active.as_ref() {
            cancellation.request()
        }
    }
}
enum Incoming {
    Request(rpc::Request),
    Invalid(rpc::Fault),
    Closed,
    Worker(worker::Observation),
}

struct Session {
    host: Host,
    initialized: bool,
    session_rpc: bool,
    live_events: bool,
    approval: bool,
    history: bool,
    history_cursors: VecDeque<(Uuid, Uuid, rejentt::streaming::TaskHistoryCursor)>,
    thread_id: Option<Uuid>,
    chat: Option<ChatSession>,
    active: Option<worker::Active>,
    replay: Replay,
}
impl Session {
    fn new(host: Host) -> Self {
        Self {
            host,
            initialized: false,
            session_rpc: false,
            live_events: false,
            approval: false,
            history: false,
            history_cursors: VecDeque::new(),
            thread_id: None,
            chat: None,
            active: None,
            replay: Replay::new(),
        }
    }
    fn check_thread(&self, id: Uuid) -> Result<(), rpc::Fault> {
        if self.thread_id != Some(id) {
            return Err(rpc::Fault::State("thread_not_attached"));
        }
        Ok(())
    }
    fn idle(&self) -> Result<(), rpc::Fault> {
        if self.active.is_some() {
            return Err(rpc::Fault::State("turn_active"));
        }
        Ok(())
    }
    fn attached(&mut self, chat: ChatSession) -> ParamsResult {
        let thread = chat.thread_id();
        self.thread_id = Some(thread);
        self.chat = Some(chat);
        self.replay = Replay::new();
        self.history_cursors.clear();
        Ok(
            json!({"thread_id":thread,"epoch":self.replay.epoch,"cleanup_pending":self.chat.as_ref().is_some_and(ChatSession::background_cleanup_pending)}),
        )
    }
    fn request(
        &mut self,
        request: rpc::Command,
        input: &mpsc::SyncSender<Incoming>,
        connection: &Connection,
    ) -> ParamsResult {
        if !connection.live() {
            return Err(rpc::Fault::State("connection_closed"));
        }
        use rpc::Command as C;
        if let C::Initialize(p) = request {
            if self.initialized {
                return Err(rpc::Fault::State("already_initialized"));
            }
            if p.version != 1 {
                return Err(rpc::Fault::State("unsupported_version"));
            }
            let allowed = [SESSION_CAP, EVENT_CAP, APPROVAL_CAP, HISTORY_CAP];
            if p.required_capabilities
                .iter()
                .any(|n| !allowed.contains(&n.as_str()))
            {
                return Err(rpc::Fault::State("unsupported_required_capability"));
            }
            let has = |cap: &str| {
                p.required_capabilities
                    .iter()
                    .chain(&p.optional_capabilities)
                    .any(|n| n == cap)
            };
            self.session_rpc = has(SESSION_CAP);
            // No orphan delivery capabilities without the owner session contract.
            self.live_events = self.session_rpc && has(EVENT_CAP);
            self.approval = self.session_rpc && has(APPROVAL_CAP);
            self.history = self.session_rpc && has(HISTORY_CAP);
            if p.required_capabilities.iter().any(|name| {
                (name == EVENT_CAP && !self.live_events)
                    || (name == APPROVAL_CAP && !self.approval)
                    || (name == HISTORY_CAP && !self.history)
            }) {
                return Err(rpc::Fault::State("unsupported_required_capability"));
            }
            self.initialized = true;
            let selected: Vec<_> = allowed
                .into_iter()
                .zip([
                    self.session_rpc,
                    self.live_events,
                    self.approval,
                    self.history,
                ])
                .filter_map(|(cap, on)| on.then_some(cap))
                .collect();
            return Ok(json!({"version":1,"capabilities":selected}));
        }
        if !self.initialized {
            return Err(rpc::Fault::State("not_initialized"));
        }
        if !self.session_rpc {
            return Err(rpc::Fault::State("capability_not_negotiated"));
        }
        match request {
            C::Initialize(_) => unreachable!(),
            C::ThreadStart => {
                self.idle()?;
                if self
                    .chat
                    .as_ref()
                    .is_some_and(ChatSession::background_cleanup_pending)
                {
                    return Err(rpc::Fault::State("cleanup_pending"));
                }
                let chat = self
                    .host
                    .workspace
                    .new_chat()
                    .map_err(|_| rpc::Fault::State("thread_open_failed"))?;
                self.attached(chat)
            }
            C::ThreadResume(p) => {
                self.idle()?;
                if self.thread_id == Some(p.thread_id) {
                    return Ok(json!({"thread_id":p.thread_id,"epoch":self.replay.epoch,
                    "cleanup_pending":self.chat.as_ref().is_some_and(ChatSession::background_cleanup_pending)}));
                }
                if self
                    .chat
                    .as_ref()
                    .is_some_and(ChatSession::background_cleanup_pending)
                {
                    return Err(rpc::Fault::State("cleanup_pending"));
                }
                let mut chat = self
                    .host
                    .workspace
                    .resume_chat(p.thread_id)
                    .map_err(|_| rpc::Fault::State("thread_open_failed"))?;
                use rejentt::task_lifecycle::{TaskState, TurnState};
                let interrupted = chat.session().list_tasks().last().is_some_and(|task| {
                    task.state() == TaskState::Running
                        || task.turns().iter().any(|turn| {
                            matches!(turn.state(), TurnState::Pending | TurnState::Running)
                        })
                });
                if interrupted && !chat.background_cleanup_pending() {
                    chat.recover_after_host_failure()
                        .map_err(|_| rpc::Fault::State("thread_recovery_failed"))?;
                }
                self.attached(chat)
            }
            C::ThreadClose(p) => {
                self.check_thread(p.thread_id)?;
                self.idle()?;
                if self
                    .chat
                    .as_ref()
                    .is_some_and(ChatSession::background_cleanup_pending)
                {
                    return Err(rpc::Fault::State("cleanup_pending"));
                }
                self.chat.take();
                self.thread_id = None;
                self.replay = Replay::new();
                self.history_cursors.clear();
                Ok(json!({"closed":true}))
            }
            C::ThreadRead(p) => {
                self.check_thread(p.thread_id)?;
                self.idle()?;
                let chat = self
                    .chat
                    .as_ref()
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                rpc::read_thread(chat, p.after)
            }
            C::ThreadHistory(p) => {
                if !self.history {
                    return Err(rpc::Fault::State("capability_not_negotiated"));
                }
                self.check_thread(p.thread_id)?;
                self.idle()?;
                let chat = self
                    .chat
                    .as_ref()
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                let after = match p.cursor {
                    Some(cursor) => Some(
                        self.history_cursors
                            .iter()
                            .find(|(key, task, _)| *key == cursor && *task == p.task_id)
                            .map(|(_, _, position)| *position)
                            .ok_or(rpc::Fault::State("cursor_expired"))?,
                    ),
                    None => None,
                };
                let (events, progress) = rpc::read_history(chat, p.task_id, after, p.limit)?;
                let token = Uuid::new_v4();
                if self.history_cursors.len() >= 64 {
                    self.history_cursors.pop_front();
                }
                self.history_cursors
                    .push_back((token, p.task_id, progress.acknowledged));
                Ok(
                    json!({"events":events,"cursor":token,"has_more":progress.has_more,
                    "lifecycle_position":progress.acknowledged.lifecycle_position(),
                    "activity_position":progress.acknowledged.activity_position()}),
                )
            }
            C::ThreadList(p) => {
                self.idle()?;
                if p.limit == 0 || p.limit > 64 {
                    return Err(rpc::Fault::Invalid);
                }
                let list = self
                    .host
                    .workspace
                    .list_recent_chats(p.limit)
                    .map_err(|_| rpc::Fault::State("thread_list_failed"))?;
                let threads: Vec<_> = list
                    .sessions
                    .iter()
                    .map(|item| json!({"thread_id":item.thread_id,"title":item.title}))
                    .collect();
                Ok(json!({"threads":threads,"skipped":list.skipped}))
            }
            C::TurnStart(p) => {
                self.check_thread(p.thread_id)?;
                self.idle()?;
                if self.host.needs_approval && !self.approval {
                    return Err(rpc::Fault::State("approval_not_negotiated"));
                }
                if self
                    .chat
                    .as_ref()
                    .is_some_and(ChatSession::background_cleanup_pending)
                {
                    return Err(rpc::Fault::State("cleanup_pending"));
                }
                if p.text.trim().is_empty() {
                    return Err(rpc::Fault::Invalid);
                }
                let control = rejentt::cli::LocalReadCancellation::default();
                let authorization = if self.host.access.effective_permission()
                    == TuiWorkspacePermission::FullAccess
                {
                    Some(
                        cli::prepare_tui_full_access_authorization(
                            &self.host.workspace,
                            &self.host.route,
                            &p.text,
                            self.host.access,
                            "yes",
                        )
                        .map_err(|_| rpc::Fault::State("full_access_not_authorized"))?,
                    )
                } else {
                    None
                };
                let chat = self
                    .chat
                    .take()
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                // Register the cancellation path before spawning any worker.
                // EOF racing this admission cannot leave unbound work.
                connection.install(control.clone());
                let active = worker::start(
                    &self.host,
                    chat,
                    worker::TurnLaunch {
                        goal: p.text,
                        live: self.live_events,
                        approval: self.approval,
                        cancellation: control,
                        authorization,
                        connection: connection.clone(),
                    },
                    input.clone(),
                );
                let id = active.id;
                self.active = Some(active);
                Ok(json!({"invocation_id":id}))
            }
            C::Interrupt(p) => {
                self.check_thread(p.thread_id)?;
                let active = self
                    .active
                    .as_mut()
                    .filter(|a| a.id == p.invocation_id)
                    .ok_or(rpc::Fault::State("invocation_not_active"))?;
                active.cancel();
                Ok(json!({"requested":true}))
            }
            C::Approval(p) => {
                if !self.approval {
                    return Err(rpc::Fault::State("approval_not_negotiated"));
                }
                self.check_thread(p.thread_id)?;
                let active = self
                    .active
                    .as_mut()
                    .filter(|a| a.id == p.invocation_id)
                    .ok_or(rpc::Fault::State("invocation_not_active"))?;
                if !connection.live() {
                    return Err(rpc::Fault::State("connection_closed"));
                }
                active.respond(p.approval_id, p.approve)?;
                Ok(json!({"accepted":true}))
            }
            C::EventRead(p) => {
                if !self.live_events {
                    return Err(rpc::Fault::State("capability_not_negotiated"));
                }
                self.check_thread(p.thread_id)?;
                self.replay.page(p.epoch, p.after, p.limit)
            }
        }
    }
    fn observe(
        &mut self,
        message: worker::Observation,
        out: &mpsc::SyncSender<Value>,
        connection: &Connection,
    ) -> io::Result<()> {
        let Some(active) = self.active.as_mut() else {
            return Ok(());
        };
        let Some(thread) = self.thread_id else {
            return Err(io::Error::other("lost thread"));
        };
        let id = active.id;
        match message {
            worker::Observation::Event(event) => {
                if self.live_events {
                    let value = self.replay.push(thread, id, *event)?;
                    send(out, rpc::notification("event", value))?;
                }
            }
            worker::Observation::Approval(p) => {
                if !self.approval || active.cancelled() || std::time::Instant::now() >= p.deadline {
                    let _ = p.answer.try_send(false);
                    return Ok(());
                }
                let value = json!({"thread_id":thread,"invocation_id":id,"approval_id":p.id,
                    "task_id":p.task_id,"turn_id":p.turn_id,"intent":p.intent});
                active.approval = Some(p);
                send(out, rpc::notification("approval/request", value))?;
            }
            worker::Observation::Settled { chat, settlement } => {
                self.chat = Some(*chat);
                let mut active = self
                    .active
                    .take()
                    .ok_or_else(|| io::Error::other("lost invocation"))?;
                active.cancel_approval();
                active.join()?;
                connection.clear();
                send(
                    out,
                    rpc::notification("turn/settled", settlement.message(thread, id)),
                )?;
            }
        }
        Ok(())
    }
    fn close(&mut self) -> io::Result<()> {
        if let Some(mut active) = self.active.take() {
            active.cancel();
            // Receiver continues draining until the actual worker has returned.
            self.active = Some(active);
        }
        Ok(())
    }
}

fn send(out: &mpsc::SyncSender<Value>, value: Value) -> io::Result<()> {
    out.try_send(value)
        .map_err(|_| io::Error::other("local client stopped consuming"))
}

/// One reader, one writer, a bounded control mailbox and a host worker. A
/// disconnected/slow client closes admission, denies any approval, cancels
/// the active invocation, and waits for the actual Runtime worker to settle.
pub(super) fn serve(args: &[OsString]) -> io::Result<()> {
    let host = Host::from_args(args)?;
    let connection = Connection::default();
    let reader_connection = connection.clone();
    let writer_connection = connection.clone();
    let (input, rx) = mpsc::sync_channel(MAILBOX);
    let (out, output) = mpsc::sync_channel(MAILBOX);
    let reader = input.clone();
    thread::spawn(move || {
        let stdin = io::stdin();
        let mut stdin = stdin.lock();
        loop {
            let msg = match super::wire::read_bounded_request(&mut stdin, MAX_REQUEST) {
                Ok(super::wire::Frame::Complete(bytes)) => match rpc::parse(&bytes) {
                    Ok(req) => Incoming::Request(req),
                    Err(fault) => Incoming::Invalid(fault),
                },
                _ => {
                    reader_connection.revoke();
                    let _ = reader.send(Incoming::Closed);
                    return;
                }
            };
            if reader.send(msg).is_err() {
                return;
            }
        }
    });
    let writer = input.clone();
    let (writer_finished, writer_done) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let stdout = io::stdout();
        let mut stdout = stdout.lock();
        for value in output {
            if super::wire::write_reply(&mut stdout, &value).is_err() {
                writer_connection.revoke();
                let _ = writer.send(Incoming::Closed);
                let _ = writer_finished.try_send(());
                return;
            }
        }
        let _ = writer_finished.try_send(());
    });
    let mut session = Session::new(host);
    let mut connected = true;
    loop {
        let msg = match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(msg) => msg,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Panic or other unexpected worker termination cannot imply
                // cancellation/cleanup. Stop this connection and preserve the
                // existing chat recovery marker instead of re-admitting.
                if session
                    .active
                    .as_ref()
                    .is_some_and(worker::Active::finished)
                {
                    // Worker may have enqueued settlement immediately after
                    // the timeout. A finished sender cannot produce more, so
                    // check the mailbox before treating absence as a failure.
                    rx.try_recv().map_err(|_| {
                        io::Error::other("session worker terminated without settlement")
                    })?
                } else {
                    if !connected && session.active.is_none() {
                        break;
                    }
                    continue;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        if !connection.live() && connected {
            connected = false;
            session.close()?;
        }
        if !connected {
            if let Incoming::Worker(worker::Observation::Settled { chat, .. }) = msg {
                if let Some(mut active) = session.active.take() {
                    active.join()?
                }
                connection.clear();
                if chat.background_cleanup_pending() {
                    return Err(io::Error::other("process cleanup remains unconfirmed"));
                }
            }
            if session.active.is_none() {
                break;
            }
            continue;
        }
        let result = match msg {
            Incoming::Closed => Err(io::Error::other("connection closed")),
            Incoming::Invalid(fault) => send(&out, rpc::reply(Value::Null, Err(fault))),
            Incoming::Request(req) => {
                let result = req
                    .command
                    .and_then(|command| session.request(command, &input, &connection));
                send(&out, rpc::reply(req.id, result))
            }
            Incoming::Worker(message) => session.observe(message, &out, &connection),
        };
        if result.is_err() {
            connection.revoke();
            connected = false;
            session.close()?;
            if session.active.is_none() {
                break;
            }
        }
    }
    // Flush any already accepted responses on graceful end-of-input. The
    // sole writer may be blocked forever on a peer that ceased reading, so
    // never join an untrusted pipe. Runtime settlement was completed above.
    drop(out);
    let _ = writer_done.recv_timeout(Duration::from_millis(500));
    if session
        .chat
        .as_ref()
        .is_some_and(ChatSession::background_cleanup_pending)
    {
        return Err(io::Error::other("process cleanup remains unconfirmed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rejentt::streaming::{StreamEnvelope, StreamEvent};

    #[test]
    fn pipe_revocation_cancels_existing_and_racing_admission() {
        let conn = Connection::default();
        let existing = rejentt::cli::LocalReadCancellation::default();
        conn.install(existing.clone());
        assert!(conn.live());
        conn.clone().revoke();
        assert!(existing.requested());
        assert!(!conn.live());
        conn.clear();
        let next = rejentt::cli::LocalReadCancellation::default();
        conn.install(next.clone());
        assert!(next.requested());
        assert!(!conn.live());
    }
    #[test]
    fn replay_rejects_expired_or_foreign_cursor_without_silent_gap() {
        let mut replay = Replay::new();
        let thread = Uuid::new_v4();
        let invocation = Uuid::new_v4();
        for sequence in 1..=(REPLAY_COUNT as u64 + 1) {
            replay
                .push(
                    thread,
                    invocation,
                    StreamEnvelope {
                        version: 1,
                        sequence,
                        event: StreamEvent::TextDelta {
                            item_id: "answer".into(),
                            text: "bounded".into(),
                        },
                    },
                )
                .unwrap();
        }
        assert_eq!(replay.events.len(), REPLAY_COUNT);
        assert!(matches!(
            replay.page(replay.epoch, 0, 1),
            Err(rpc::Fault::State("cursor_expired"))
        ));
        assert!(matches!(
            replay.page(Uuid::new_v4(), 1, 1),
            Err(rpc::Fault::State("cursor_expired"))
        ));
        assert!(matches!(
            replay.page(replay.epoch, replay.next, 1),
            Err(rpc::Fault::Invalid)
        ));
        let row = replay.page(replay.epoch, 1, 1).ok().unwrap();
        assert_eq!(row["next"], 2);
        assert_eq!(row["events"][0]["sequence"], 2);
        assert_eq!(row["has_more"], true);
    }
}
