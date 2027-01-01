//! Local owner-authorized JSON-RPC. Transport capabilities describe delivery,
//! never authentication or permission. Only a locally spawned process with a
//! trusted workspace, model route and immutable policy can enter this mode.
#[cfg(feature = "app-server-websocket")]
mod authority;
mod rpc;
#[cfg(feature = "app-server-websocket")]
mod supervisor;
#[cfg(feature = "app-server-websocket")]
mod websocket;
mod worker;
#[cfg(feature = "app-server-websocket")]
pub(super) use supervisor::serve as serve_websocket;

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
const EVENT_CAP_V1: &str = "rejentt.live-events.v1";
const EVENT_CAP_V2: &str = "rejentt.live-events.v2";
const APPROVAL_CAP: &str = "rejentt.approval.v1";
const HISTORY_CAP_V1: &str = rejentt::frontend::TASK_HISTORY_CAPABILITY;
const HISTORY_CAP_V2: &str = rejentt::frontend::TASK_HISTORY_CAPABILITY_V2;
const RESULT_CAP: &str = "rejentt.turn-result-pages.v1";
const ACTIVITY_DETAIL_CAP: &str = "rejentt.retained-activity-pages.v1";
const MAX_REQUEST: usize = 64 * 1024;
const MAILBOX: usize = 64;
const REPLAY_BYTES: usize = 1024 * 1024;
const REPLAY_COUNT: usize = 512;
const PAGE_BYTES: usize = 128 * 1024;
const PAGE_COUNT: usize = 64;
type ParamsResult = Result<Value, rpc::Fault>;

#[derive(Clone)]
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
    events: VecDeque<ReplayEvent>,
    legacy_invocation: Option<Uuid>,
    legacy_next_event_sequence: u64,
}

struct ReplayEvent {
    sequence: u64,
    bytes: usize,
    v1: Option<(usize, Value)>,
    v2: (usize, Value),
}

fn legacy_event(
    event: &rejentt::streaming::StreamEnvelope,
) -> Option<rejentt::streaming::StreamEnvelope> {
    use rejentt::streaming::{
        StreamEvent, ToolDetailField, ToolPresentationDetail, ToolProgressPhase,
    };

    let mut event = event.clone();
    if matches!(
        &event.event,
        StreamEvent::TaskToolProgress {
            phase: ToolProgressPhase::AwaitingUser,
            ..
        } | StreamEvent::TaskActivityRecorded {
            kind: rejentt::task_lifecycle::TaskActivityKind::AgentQuestion,
            ..
        } | StreamEvent::TaskToolDetailPart {
            field: ToolDetailField::AgentQuestion | ToolDetailField::AgentAnswer,
            ..
        }
    ) {
        return None;
    }
    if let StreamEvent::TaskToolProgress { detail, .. } = &mut event.event {
        if matches!(detail, Some(ToolPresentationDetail::AgentQuestion { .. })) {
            *detail = None;
        }
    }
    event.version = 1;
    Some(event)
}
impl Replay {
    fn new() -> Self {
        Self {
            epoch: Uuid::new_v4(),
            next: 1,
            bytes: 0,
            events: VecDeque::new(),
            legacy_invocation: None,
            legacy_next_event_sequence: 1,
        }
    }
    fn push(
        &mut self,
        thread_id: Uuid,
        invocation_id: Uuid,
        event: rejentt::streaming::StreamEnvelope,
    ) -> io::Result<u64> {
        let sequence = self.next;
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| io::Error::other("event sequence exhausted"))?;
        let mut event = event;
        event.version = 2;
        let value_v2 = json!({"thread_id":thread_id,"epoch":self.epoch,"sequence":sequence,
            "invocation_id":invocation_id,"event":event});
        let size_v2 = serde_json::to_vec(&value_v2)
            .map_err(io::Error::other)?
            .len();
        if size_v2 > PAGE_BYTES {
            return Err(io::Error::other("event too large"));
        }

        if self.legacy_invocation != Some(invocation_id) {
            self.legacy_invocation = Some(invocation_id);
            self.legacy_next_event_sequence = 1;
        }
        let value_v1 = match legacy_event(&event) {
            Some(mut legacy) => {
                legacy.sequence = self.legacy_next_event_sequence;
                self.legacy_next_event_sequence = self
                    .legacy_next_event_sequence
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("legacy event sequence exhausted"))?;
                Some(
                    json!({"thread_id":thread_id,"epoch":self.epoch,"sequence":sequence,
                    "invocation_id":invocation_id,"event":legacy}),
                )
            }
            None => None,
        };
        let size_v1 = value_v1
            .as_ref()
            .map(|value| serde_json::to_vec(value).map(|bytes| bytes.len()))
            .transpose()
            .map_err(io::Error::other)?;
        let retained_bytes = size_v2.saturating_add(size_v1.unwrap_or(0));
        while self.events.len() >= REPLAY_COUNT
            || self.bytes.saturating_add(retained_bytes) > REPLAY_BYTES
        {
            let old = self
                .events
                .pop_front()
                .ok_or_else(|| io::Error::other("event retention"))?;
            self.bytes -= old.bytes;
        }
        self.bytes += retained_bytes;
        self.events.push_back(ReplayEvent {
            sequence,
            bytes: retained_bytes,
            v1: size_v1.zip(value_v1),
            v2: (size_v2, value_v2),
        });
        Ok(sequence)
    }

    fn value(&self, sequence: u64, version: u8) -> Option<Value> {
        let event = self
            .events
            .iter()
            .find(|event| event.sequence == sequence)?;
        match version {
            1 => event.v1.as_ref().map(|(_, value)| value.clone()),
            2 => Some(event.v2.1.clone()),
            _ => None,
        }
    }

    fn page(&self, epoch: Uuid, after: u64, limit: usize, version: u8) -> ParamsResult {
        if epoch != self.epoch {
            return Err(rpc::Fault::State("cursor_expired"));
        }
        let earliest = self.events.front().map_or(self.next, |row| row.sequence);
        if after < earliest.saturating_sub(1) {
            return Err(rpc::Fault::State("cursor_expired"));
        }
        if after >= self.next || limit == 0 || limit > PAGE_COUNT || !matches!(version, 1 | 2) {
            return Err(rpc::Fault::Invalid);
        }
        let (mut bytes, mut next, mut events): (usize, u64, Vec<Value>) = (0, after, Vec::new());
        for entry in self.events.iter().filter(|entry| entry.sequence > after) {
            let selected = match version {
                1 => entry.v1.as_ref(),
                2 => Some(&entry.v2),
                _ => None,
            };
            let Some((size, value)) = selected else {
                next = entry.sequence;
                continue;
            };
            if events.len() == limit {
                break;
            }
            if bytes.saturating_add(*size) > PAGE_BYTES {
                break;
            }
            bytes += *size;
            next = entry.sequence;
            events.push(value.clone());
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
    host_closed: Option<Arc<AtomicBool>>,
    closed: Arc<AtomicBool>,
    active: Arc<Mutex<Option<rejentt::cli::LocalReadCancellation>>>,
}
impl Connection {
    fn live(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
            && self
                .host_closed
                .as_ref()
                .is_none_or(|closed| !closed.load(Ordering::Acquire))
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
    // Complete an explicit detach only while this origin still owns the
    // cancellation binding. Ordinary settlement may use unconditional clear.
    #[cfg(feature = "app-server-websocket")]
    fn detach_if_live(&self) -> bool {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.live() {
            return false;
        }
        active.take();
        true
    }
    fn revoke(&self) {
        let active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.closed.store(true, Ordering::Release);
        if let Some(cancellation) = active.as_ref() {
            cancellation.request()
        }
    }
}
enum Incoming {
    Request(rpc::Request),
    Invalid(rpc::Fault),
    Closed,
    Worker(Uuid, worker::Observation),
    #[cfg(feature = "app-server-websocket")]
    Peer(supervisor::PeerMessage),
}

struct Session {
    host: Host,
    initialized: bool,
    session_rpc: bool,
    live_events: bool,
    live_event_version: u8,
    approval: bool,
    history: bool,
    history_version: u8,
    result_pages: bool,
    activity_pages: bool,
    background: bool,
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
            live_event_version: 1,
            approval: false,
            history: false,
            history_version: 1,
            result_pages: false,
            activity_pages: false,
            background: false,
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
        origin: Option<&Connection>,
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
            let allowed = [
                SESSION_CAP,
                EVENT_CAP_V1,
                EVENT_CAP_V2,
                APPROVAL_CAP,
                HISTORY_CAP_V1,
                HISTORY_CAP_V2,
                RESULT_CAP,
                ACTIVITY_DETAIL_CAP,
            ];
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
            let live_v1 = self.session_rpc && has(EVENT_CAP_V1);
            let live_v2 = self.session_rpc && has(EVENT_CAP_V2);
            self.live_events = live_v1 || live_v2;
            self.live_event_version = if live_v2 { 2 } else { 1 };
            self.approval = self.session_rpc && has(APPROVAL_CAP);
            let history_v1 = self.session_rpc && has(HISTORY_CAP_V1);
            let history_v2 = self.session_rpc && has(HISTORY_CAP_V2);
            self.history = history_v1 || history_v2;
            self.history_version = if history_v2 { 2 } else { 1 };
            self.activity_pages = self.session_rpc && has(ACTIVITY_DETAIL_CAP);
            self.result_pages = self.session_rpc && has(RESULT_CAP);
            if p.required_capabilities.iter().any(|name| {
                (name == EVENT_CAP_V1 && !live_v1)
                    || (name == EVENT_CAP_V2 && !live_v2)
                    || (name == APPROVAL_CAP && !self.approval)
                    || (name == HISTORY_CAP_V1 && !history_v1)
                    || (name == HISTORY_CAP_V2 && !history_v2)
                    || (name == ACTIVITY_DETAIL_CAP && !self.activity_pages)
                    || (name == RESULT_CAP && !self.result_pages)
            }) {
                return Err(rpc::Fault::State("unsupported_required_capability"));
            }
            self.initialized = true;
            let selected: Vec<_> = allowed
                .into_iter()
                .zip([
                    self.session_rpc,
                    live_v1,
                    live_v2,
                    self.approval,
                    history_v1,
                    history_v2,
                    self.result_pages,
                    self.activity_pages,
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
            C::ActivityDetail(p) => {
                if !self.activity_pages {
                    return Err(rpc::Fault::State("capability_not_negotiated"));
                }
                self.check_thread(p.thread_id)?;
                self.idle()?;
                let chat = self
                    .chat
                    .as_ref()
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                rpc::read_activity_page(chat, p)
            }
            C::TurnResult(p) => {
                if !self.result_pages {
                    return Err(rpc::Fault::State("capability_not_negotiated"));
                }
                self.check_thread(p.thread_id)?;
                self.idle()?;
                let chat = self
                    .chat
                    .as_ref()
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                rpc::read_result(chat, p)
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
                rpc::history_page(chat, &mut self.history_cursors, p, self.history_version)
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
                if let Some(origin) = origin {
                    origin.install(control.clone());
                }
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
                        allow_background: self.background,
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
                active.respond(p.approval_id, p.approve, None)?;
                Ok(json!({"accepted":true}))
            }
            #[cfg(feature = "app-server-websocket")]
            C::ThreadAttach(_)
            | C::ThreadDetach(_)
            | C::ClientGrant(_)
            | C::ClientRevoke(_)
            | C::ServerShutdown
            | C::BackgroundList(_)
            | C::BackgroundClose(_) => Err(rpc::Fault::Unknown),
            C::EventRead(p) => {
                if !self.live_events {
                    return Err(rpc::Fault::State("capability_not_negotiated"));
                }
                self.check_thread(p.thread_id)?;
                self.replay
                    .page(p.epoch, p.after, p.limit, self.live_event_version)
            }
        }
    }
    fn observe(
        &mut self,
        message: worker::Observation,
        connection: &Connection,
    ) -> io::Result<Option<Value>> {
        let Some(active) = self.active.as_mut() else {
            return Ok(None);
        };
        let Some(thread) = self.thread_id else {
            return Err(io::Error::other("lost thread"));
        };
        let id = active.id;
        Ok(match message {
            worker::Observation::Event(event) if self.live_events => {
                let sequence = self.replay.push(thread, id, *event)?;
                self.replay
                    .value(sequence, self.live_event_version)
                    .map(|value| rpc::notification("event", value))
            }
            worker::Observation::Event(_) => None,
            worker::Observation::Approval(p) => {
                if !self.approval || active.cancelled() || std::time::Instant::now() >= p.deadline {
                    p.deny();
                    return Ok(None);
                }
                let value = json!({"thread_id":thread,"invocation_id":id,"approval_id":p.id,
                    "task_id":p.task_id,"turn_id":p.turn_id,"intent":p.intent});
                active.approval = Some(p);
                Some(rpc::notification("approval/request", value))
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
                Some(rpc::notification(
                    "turn/settled",
                    settlement.message(thread, id),
                ))
            }
        })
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
            if let Incoming::Worker(_, worker::Observation::Settled { chat, .. }) = msg {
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
                    .and_then(|command| session.request(command, &input, &connection, None));
                send(&out, rpc::reply(req.id, result))
            }
            Incoming::Worker(thread, message) => {
                if session.thread_id != Some(thread) {
                    Err(io::Error::other("worker thread mismatch"))
                } else {
                    session.observe(message, &connection).and_then(|value| {
                        if let Some(value) = value {
                            send(&out, value)
                        } else {
                            Ok(())
                        }
                    })
                }
            }
            #[cfg(feature = "app-server-websocket")]
            Incoming::Peer(_) => Err(io::Error::other("unexpected peer on stdio")),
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
            replay.page(replay.epoch, 0, 1, 2),
            Err(rpc::Fault::State("cursor_expired"))
        ));
        assert!(matches!(
            replay.page(Uuid::new_v4(), 1, 1, 2),
            Err(rpc::Fault::State("cursor_expired"))
        ));
        assert!(matches!(
            replay.page(replay.epoch, replay.next, 1, 2),
            Err(rpc::Fault::Invalid)
        ));
        let row = replay.page(replay.epoch, 1, 1, 2).ok().unwrap();
        assert_eq!(row["next"], 2);
        assert_eq!(row["events"][0]["sequence"], 2);
        assert_eq!(row["has_more"], true);
    }

    #[test]
    fn replay_projects_v2_question_events_without_breaking_v1_consumers() {
        use rejentt::streaming::{ToolPresentationDetail, ToolProgressPhase};

        let mut replay = Replay::new();
        let thread = Uuid::new_v4();
        let invocation = Uuid::new_v4();
        let waiting = replay
            .push(
                thread,
                invocation,
                StreamEnvelope {
                    version: 2,
                    sequence: 1,
                    event: StreamEvent::TaskToolProgress {
                        session_id: "session".into(),
                        task_id: "task".into(),
                        turn_id: "turn".into(),
                        invocation_id: "invoke".into(),
                        tool_call_id: None,
                        operation: "ask_user".into(),
                        phase: ToolProgressPhase::AwaitingUser,
                        elapsed_ms: 10,
                        run_id: None,
                        detail: None,
                    },
                },
            )
            .unwrap();
        assert!(replay.value(waiting, 1).is_none());
        assert_eq!(
            replay.value(waiting, 2).unwrap()["event"]["phase"],
            "awaiting_user"
        );

        let detail: ToolPresentationDetail = serde_json::from_value(json!({
            "kind":"agent_question",
            "question":{"text":"Which label?","clipped":false},
            "status":"answered",
            "answer":{"text":"Short","clipped":false}
        }))
        .unwrap();
        let answered = replay
            .push(
                thread,
                invocation,
                StreamEnvelope {
                    version: 2,
                    sequence: 2,
                    event: StreamEvent::TaskToolProgress {
                        session_id: "session".into(),
                        task_id: "task".into(),
                        turn_id: "turn".into(),
                        invocation_id: "invoke".into(),
                        tool_call_id: None,
                        operation: "ask_user".into(),
                        phase: ToolProgressPhase::Completed,
                        elapsed_ms: 42,
                        run_id: None,
                        detail: Some(detail),
                    },
                },
            )
            .unwrap();
        let v1 = replay.value(answered, 1).unwrap();
        assert_eq!(v1["event"]["version"], 1);
        assert!(v1["event"]["detail"].is_null());
        assert_eq!(v1["event"]["sequence"], 1);
        let v2 = replay.value(answered, 2).unwrap();
        assert_eq!(v2["event"]["version"], 2);
        assert_eq!(v2["event"]["detail"]["kind"], "agent_question");

        for field in [
            rejentt::streaming::ToolDetailField::AgentQuestion,
            rejentt::streaming::ToolDetailField::AgentAnswer,
        ] {
            let detail_part = replay
                .push(
                    thread,
                    invocation,
                    StreamEnvelope {
                        version: 2,
                        sequence: 3,
                        event: StreamEvent::TaskToolDetailPart {
                            session_id: "session".into(),
                            task_id: "task".into(),
                            turn_id: "turn".into(),
                            invocation_id: "invoke".into(),
                            run_id: None,
                            field,
                            part: 0,
                            last: true,
                            text: "private question data ".repeat(256),
                        },
                    },
                )
                .unwrap();
            assert!(replay.value(detail_part, 1).is_none());
            let current = replay.value(detail_part, 2).unwrap();
            assert_eq!(current["event"]["version"], 2);
            assert_eq!(
                current["event"]["field"],
                serde_json::to_value(field).unwrap()
            );
        }

        let legacy_page = replay.page(replay.epoch, 0, 8, 1).ok().unwrap();
        assert_eq!(legacy_page["next"], 4);
        assert_eq!(legacy_page["events"].as_array().unwrap().len(), 1);
        assert_eq!(legacy_page["events"][0]["event"]["sequence"], 1);
        let current_page = replay.page(replay.epoch, 0, 8, 2).ok().unwrap();
        assert_eq!(current_page["events"].as_array().unwrap().len(), 4);
    }
}
