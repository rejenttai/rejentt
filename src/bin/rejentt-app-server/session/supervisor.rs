//! Explicit, authenticated loopback owner service. Sessions remain host-owned
//! when their initiating connection explicitly detaches. Every attachment,
//! replay cursor and approval recipient is checked against server-issued
//! actor scope before the shared session controller is reached.
use super::authority::{Authority, Role};
use super::*;
use std::{collections::HashMap, sync::Arc, time::Instant};

const PEER_QUEUE: usize = 32;
const MAX_SESSIONS: usize = 16;
const SUPERVISED_CAP: &str = "rejentt.supervised-local-session.v1";

pub(super) enum PeerMessage {
    Connected {
        peer: Uuid,
        actor: Uuid,
        out: mpsc::SyncSender<Value>,
        connection: Connection,
    },
    Request {
        peer: Uuid,
        request: rpc::Request,
    },
    Invalid {
        peer: Uuid,
        fault: rpc::Fault,
    },
    Closed {
        peer: Uuid,
    },
}
#[derive(Clone, Copy, Default)]
struct Capabilities {
    initialized: bool,
    session: bool,
    live: bool,
    live_version: u8,
    approval: bool,
    history: bool,
    history_version: u8,
    result_pages: bool,
    activity_pages: bool,
    supervised: bool,
}
impl Capabilities {
    fn negotiate(&mut self, role: Role, p: rpc::Init) -> ParamsResult {
        if self.initialized {
            return Err(rpc::Fault::State("already_initialized"));
        }
        if p.version != 1 {
            return Err(rpc::Fault::State("unsupported_version"));
        }
        let has = |cap: &str| {
            p.required_capabilities
                .iter()
                .chain(&p.optional_capabilities)
                .any(|n| n == cap)
        };
        let session = has(SESSION_CAP);
        let live_v1 = session && has(EVENT_CAP_V1);
        let live_v2 = session && has(EVENT_CAP_V2);
        let live = live_v1 || live_v2;
        let approval = session && has(APPROVAL_CAP) && role == Role::Owner;
        let history_v1 = session && has(HISTORY_CAP_V1);
        let history_v2 = session && has(HISTORY_CAP_V2);
        let history = history_v1 || history_v2;
        let activity_pages = session && role == Role::Owner && has(ACTIVITY_DETAIL_CAP);
        let result_pages = session && role == Role::Owner && has(RESULT_CAP);
        let supervised = session && has(SUPERVISED_CAP);
        let pairs = [
            (SESSION_CAP, session),
            (EVENT_CAP_V1, live_v1),
            (EVENT_CAP_V2, live_v2),
            (APPROVAL_CAP, approval),
            (HISTORY_CAP_V1, history_v1),
            (HISTORY_CAP_V2, history_v2),
            (RESULT_CAP, result_pages),
            (ACTIVITY_DETAIL_CAP, activity_pages),
            (SUPERVISED_CAP, supervised),
        ];
        if p.required_capabilities.iter().any(|name| {
            !pairs
                .iter()
                .any(|(cap, supported)| *supported && *cap == name)
        }) {
            return Err(rpc::Fault::State("unsupported_required_capability"));
        }
        *self = Self {
            initialized: true,
            session,
            live,
            live_version: if live_v2 {
                2
            } else if live_v1 {
                1
            } else {
                0
            },
            approval,
            history,
            history_version: if history_v2 {
                2
            } else if history_v1 {
                1
            } else {
                0
            },
            result_pages,
            activity_pages,
            supervised,
        };
        Ok(
            json!({"version":1,"capabilities":pairs.into_iter().filter_map(|(cap,enabled)|enabled.then_some(cap)).collect::<Vec<_>>() }),
        )
    }
}
struct Peer {
    actor: Uuid,
    out: mpsc::SyncSender<Value>,
    connection: Connection,
    caps: Capabilities,
    attached: Option<Uuid>,
    cursors: rpc::HistoryCursors,
}
#[derive(Clone, Copy)]
struct Origin {
    peer: Uuid,
    actor: Uuid,
    detached: bool,
}
struct Managed {
    session: Session,
    turn_connection: Connection,
    origin: Option<Origin>,
    approver: Option<Uuid>,
}
impl Managed {
    fn new(host: Host) -> Self {
        // This is the same retained stdio controller, with the trusted
        // service (not a wire client) as its internal presentation recipient.
        let mut session = Session::new(host);
        session.initialized = true;
        session.session_rpc = true;
        session.live_events = true;
        session.live_event_version = 2;
        session.approval = true;
        session.history = true;
        session.history_version = 2;
        session.result_pages = true;
        session.activity_pages = true;
        session.background = true;
        Self {
            session,
            turn_connection: Connection::default(),
            origin: None,
            approver: None,
        }
    }
    fn attached(&self) -> Value {
        json!({"thread_id":self.session.thread_id,"epoch":self.session.replay.epoch,
            "active_invocation":self.session.active.as_ref().map(|a|a.id),
            "cleanup_pending":self.session.chat.as_ref().is_some_and(ChatSession::background_cleanup_pending)})
    }
    fn deny_approval(&mut self) {
        self.approver = None;
        if let Some(active) = self.session.active.as_mut() {
            active.cancel_approval()
        }
    }
    fn cancel(&mut self) {
        self.turn_connection.revoke();
        self.deny_approval();
        if let Some(active) = self.session.active.as_mut() {
            active.cancel();
        }
    }
    fn recover(&mut self) -> io::Result<()> {
        self.session
            .idle()
            .map_err(|_| io::Error::other("active worker cannot recover"))?;
        if let Some(chat) = self.session.chat.as_mut() {
            chat.recover_after_host_failure()?;
        }
        Ok(())
    }
}
mod lifetime;
use lifetime::HostLifetime;
mod transport;
pub(crate) use transport::serve;

struct Service {
    lifetime: HostLifetime,
    host: Host,
    authority: Authority,
    peers: HashMap<Uuid, Peer>,
    sessions: HashMap<Uuid, Managed>,
    stopping: bool,
}
impl Service {
    fn new(host: Host, authority: Authority, lifetime: HostLifetime) -> Self {
        Self {
            host,
            authority,
            lifetime,
            peers: HashMap::new(),
            sessions: HashMap::new(),
            stopping: false,
        }
    }
    fn peer_live(&self, id: Uuid) -> bool {
        self.peers
            .get(&id)
            .is_some_and(|p| p.connection.live() && self.authority.get(p.actor).is_some())
    }
    fn output(&mut self, peer: Uuid, value: Value) {
        let delivered = self
            .peers
            .get(&peer)
            .is_some_and(|p| p.connection.live() && p.out.try_send(value).is_ok());
        if !delivered {
            self.disconnect(peer)
        }
    }
    fn disconnect(&mut self, peer: Uuid) {
        if let Some(p) = self.peers.remove(&peer) {
            p.connection.revoke();
        }
        for managed in self.sessions.values_mut() {
            if managed.approver == Some(peer) {
                managed.deny_approval()
            }
            if managed
                .origin
                .is_some_and(|origin| origin.peer == peer && !origin.detached)
            {
                managed.cancel()
            }
        }
    }
    fn prune(&mut self) {
        let dead: Vec<_> = self
            .peers
            .keys()
            .copied()
            .filter(|id| !self.peer_live(*id))
            .collect();
        for peer in dead {
            self.disconnect(peer)
        }
        // Even a detached invocation still belongs to its originally granted
        // actor. Revoking/expiring that actor cancels its uncompleted work.
        for managed in self.sessions.values_mut() {
            if managed
                .origin
                .is_some_and(|origin| self.authority.get(origin.actor).is_none())
            {
                managed.cancel()
            }
        }
    }
    fn attach(&mut self, peer: Uuid, thread: Uuid) -> ParamsResult {
        let client = self
            .peers
            .get(&peer)
            .ok_or(rpc::Fault::State("connection_closed"))?;
        if client.attached != Some(thread)
            && client.attached.is_some_and(|old| {
                self.sessions
                    .get(&old)
                    .and_then(|s| s.origin)
                    .is_some_and(|origin| origin.peer == peer && !origin.detached)
            })
        {
            return Err(rpc::Fault::State("detach_active_turn_first"));
        }
        // Abandoning a previous approval recipient must decline, not transfer.
        if let Some(old) = client.attached.filter(|old| *old != thread) {
            if let Some(managed) = self.sessions.get_mut(&old) {
                if managed.approver == Some(peer) {
                    managed.deny_approval()
                }
            }
        }
        let managed = self
            .sessions
            .get(&thread)
            .ok_or(rpc::Fault::State("thread_not_attached"))?;
        let result = managed.attached();
        let client = self
            .peers
            .get_mut(&peer)
            .ok_or(rpc::Fault::State("connection_closed"))?;
        if client.attached != Some(thread) {
            client.cursors.clear();
        }
        client.attached = Some(thread);
        Ok(result)
    }
    fn detach(&mut self, peer: Uuid, thread: Uuid) -> ParamsResult {
        let managed = self
            .sessions
            .get_mut(&thread)
            .ok_or(rpc::Fault::State("thread_not_attached"))?;
        if managed.approver == Some(peer) {
            managed.deny_approval()
        }
        let client = self
            .peers
            .get_mut(&peer)
            .ok_or(rpc::Fault::State("connection_closed"))?;
        // Explicit owner-authorized detach disarms that peer's cancellation
        // binding. Irreversible revocation racing this operation still wins.
        if let Some(origin) = managed.origin.as_mut().filter(|origin| origin.peer == peer) {
            if !client.connection.detach_if_live() {
                return Err(rpc::Fault::State("connection_closed"));
            }
            origin.detached = true;
        }
        client.attached = None;
        client.cursors.clear();
        Ok(
            json!({"thread_id":thread,"detached":true,"active_invocation":managed.session.active.as_ref().map(|a|a.id)}),
        )
    }
    fn can_attach(&self, peer: Uuid, thread: Uuid) -> Result<Role, rpc::Fault> {
        let client = self
            .peers
            .get(&peer)
            .ok_or(rpc::Fault::State("connection_closed"))?;
        let grant = self
            .authority
            .get(client.actor)
            .ok_or(rpc::Fault::State("actor_revoked"))?;
        if !grant.allows(thread) {
            return Err(rpc::Fault::State("thread_scope_denied"));
        }
        Ok(grant.role)
    }
    fn attached_scope(&self, peer: Uuid, thread: Uuid) -> Result<Role, rpc::Fault> {
        let role = self.can_attach(peer, thread)?;
        if self.peers.get(&peer).and_then(|p| p.attached) != Some(thread) {
            return Err(rpc::Fault::State("thread_not_attached"));
        }
        Ok(role)
    }
    fn require_owner(role: Role) -> Result<(), rpc::Fault> {
        if role != Role::Owner {
            Err(rpc::Fault::State("owner_required"))
        } else {
            Ok(())
        }
    }
    fn require_control(role: Role) -> Result<(), rpc::Fault> {
        if role == Role::Viewer {
            Err(rpc::Fault::State("control_required"))
        } else {
            Ok(())
        }
    }
    fn eligible_approver(&self, thread: Uuid, prefer: Option<Uuid>) -> Option<Uuid> {
        let eligible = |peer: Uuid| {
            self.peers.get(&peer).is_some_and(|p| {
                p.attached == Some(thread)
                    && p.caps.approval
                    && p.connection.live()
                    && self
                        .authority
                        .get(p.actor)
                        .is_some_and(|g| g.role == Role::Owner)
            })
        };
        prefer
            .filter(|peer| eligible(*peer))
            .or_else(|| self.peers.keys().copied().filter(|id| eligible(*id)).min())
    }
    fn request(
        &mut self,
        peer: Uuid,
        command: rpc::Command,
        input: &mpsc::SyncSender<Incoming>,
    ) -> ParamsResult {
        use rpc::Command as C;
        if self.stopping || !self.peer_live(peer) {
            return Err(rpc::Fault::State("connection_closed"));
        }
        let p = self
            .peers
            .get(&peer)
            .ok_or(rpc::Fault::State("connection_closed"))?;
        let actor = p.actor;
        let role = self
            .authority
            .get(actor)
            .ok_or(rpc::Fault::State("actor_revoked"))?
            .role;
        let caps = p.caps;
        let peer_connection = p.connection.clone();
        if let C::Initialize(init) = command {
            return self
                .peers
                .get_mut(&peer)
                .ok_or(rpc::Fault::State("connection_closed"))?
                .caps
                .negotiate(role, init);
        }
        if !caps.initialized {
            return Err(rpc::Fault::State("not_initialized"));
        }
        if !caps.session {
            return Err(rpc::Fault::State("capability_not_negotiated"));
        }
        if !caps.supervised
            && matches!(
                &command,
                C::ThreadAttach(_)
                    | C::ThreadDetach(_)
                    | C::ClientGrant(_)
                    | C::ClientRevoke(_)
                    | C::BackgroundList(_)
                    | C::BackgroundClose(_)
                    | C::ServerShutdown
            )
        {
            return Err(rpc::Fault::State("capability_not_negotiated"));
        }
        match command {
            C::Initialize(_) => unreachable!(),
            C::ThreadStart => {
                Self::require_owner(role)?;
                if self.sessions.len() >= MAX_SESSIONS {
                    return Err(rpc::Fault::State("retained_threads_full"));
                }
                // Reject switching an active origin before creating a saved empty chat.
                if p.attached
                    .and_then(|id| self.sessions.get(&id))
                    .and_then(|s| s.origin)
                    .is_some_and(|origin| origin.peer == peer && !origin.detached)
                {
                    return Err(rpc::Fault::State("detach_active_turn_first"));
                }
                let mut managed = Managed::new(self.host.clone());
                managed
                    .session
                    .request(C::ThreadStart, input, &managed.turn_connection, None)?;
                let id = managed
                    .session
                    .thread_id
                    .ok_or(rpc::Fault::State("thread_open_failed"))?;
                self.sessions.insert(id, managed);
                self.attach(peer, id)
            }
            C::ThreadResume(params) => {
                Self::require_owner(role)?;
                let id = params.thread_id;
                if p.attached != Some(id)
                    && p.attached
                        .and_then(|id| self.sessions.get(&id))
                        .and_then(|s| s.origin)
                        .is_some_and(|origin| origin.peer == peer && !origin.detached)
                {
                    return Err(rpc::Fault::State("detach_active_turn_first"));
                }
                if !self.sessions.contains_key(&id) {
                    if self.sessions.len() >= MAX_SESSIONS {
                        return Err(rpc::Fault::State("retained_threads_full"));
                    }
                    let mut managed = Managed::new(self.host.clone());
                    managed.session.request(
                        C::ThreadResume(params),
                        input,
                        &managed.turn_connection,
                        None,
                    )?;
                    self.sessions.insert(id, managed);
                }
                self.attach(peer, id)
            }
            C::ThreadAttach(p) => {
                self.can_attach(peer, p.thread_id)?;
                self.attach(peer, p.thread_id)
            }
            C::ThreadDetach(p) => {
                self.attached_scope(peer, p.thread_id)?;
                self.detach(peer, p.thread_id)
            }
            C::ThreadList(params) => {
                Self::require_owner(role)?;
                if params.limit == 0 || params.limit > 64 {
                    return Err(rpc::Fault::Invalid);
                }
                let list = self
                    .host
                    .workspace
                    .list_recent_chats(params.limit)
                    .map_err(|_| rpc::Fault::State("thread_list_failed"))?;
                let threads: Vec<_> = list
                    .sessions
                    .iter()
                    .map(|item| json!({"thread_id":item.thread_id,"title":item.title}))
                    .collect();
                Ok(json!({"threads":threads,"skipped":list.skipped}))
            }
            C::ClientGrant(p) => {
                Self::require_owner(role)?;
                self.attached_scope(peer, p.thread_id)?;
                if !self.sessions.contains_key(&p.thread_id) {
                    return Err(rpc::Fault::State("thread_not_attached"));
                }
                let role = match p.role.as_str() {
                    "viewer" => Role::Viewer,
                    "controller" => Role::Controller,
                    _ => return Err(rpc::Fault::Invalid),
                };
                let (actor_id, token) = self
                    .authority
                    .grant(actor, role, p.thread_id)
                    .ok_or(rpc::Fault::State("actor_grant_unavailable"))?;
                Ok(json!({"actor_id":actor_id,"token":token}))
            }
            C::ClientRevoke(p) => {
                Self::require_owner(role)?;
                if !self.authority.revoke(actor, p.actor_id) {
                    return Err(rpc::Fault::State("actor_not_revocable"));
                }
                self.prune();
                Ok(json!({"revoked":true}))
            }
            C::ThreadClose(p) => {
                Self::require_owner(role)?;
                self.attached_scope(peer, p.thread_id)?;
                let managed = self
                    .sessions
                    .get_mut(&p.thread_id)
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                managed.session.idle()?;
                managed
                    .recover()
                    .map_err(|_| rpc::Fault::State("cleanup_pending"))?;
                self.sessions.remove(&p.thread_id);
                self.authority.revoke_thread(actor, p.thread_id);
                self.prune();
                for client in self
                    .peers
                    .values_mut()
                    .filter(|c| c.attached == Some(p.thread_id))
                {
                    client.attached = None;
                    client.cursors.clear();
                }
                Ok(json!({"closed":true}))
            }
            C::ThreadRead(params) => {
                let role = self.attached_scope(peer, params.thread_id)?;
                let managed = self
                    .sessions
                    .get_mut(&params.thread_id)
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                // Reading the retained checkpoint belongs to this attachment,
                // independent of the previous invocation's cancellation.
                let mut value = managed.session.request(
                    C::ThreadRead(params),
                    input,
                    &peer_connection,
                    None,
                )?;
                if role != Role::Owner {
                    value.as_object_mut().map(|v| v.remove("title"));
                    if let Some(tasks) = value.get_mut("tasks").and_then(Value::as_array_mut) {
                        for task in tasks {
                            if let Some(object) = task.as_object_mut() {
                                object.remove("goal");
                                object.remove("answer");
                            }
                        }
                    }
                }
                Ok(value)
            }
            C::ActivityDetail(p) => {
                Self::require_owner(self.attached_scope(peer, p.thread_id)?)?;
                if !caps.activity_pages {
                    return Err(rpc::Fault::State("capability_not_negotiated"));
                }
                self.sessions
                    .get_mut(&p.thread_id)
                    .ok_or(rpc::Fault::State("thread_not_attached"))?
                    .session
                    .request(C::ActivityDetail(p), input, &peer_connection, None)
            }
            C::TurnResult(p) => {
                // Check the live peer and binding before projecting any owner content.
                Self::require_owner(self.attached_scope(peer, p.thread_id)?)?;
                if !caps.result_pages {
                    return Err(rpc::Fault::State("capability_not_negotiated"));
                }
                self.sessions
                    .get_mut(&p.thread_id)
                    .ok_or(rpc::Fault::State("thread_not_attached"))?
                    .session
                    .request(C::TurnResult(p), input, &peer_connection, None)
            }
            C::ThreadHistory(p) => {
                self.attached_scope(peer, p.thread_id)?;
                if !caps.history {
                    return Err(rpc::Fault::State("capability_not_negotiated"));
                }
                let managed = self
                    .sessions
                    .get(&p.thread_id)
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                managed.session.idle()?;
                let chat = managed
                    .session
                    .chat
                    .as_ref()
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                let client = self
                    .peers
                    .get_mut(&peer)
                    .ok_or(rpc::Fault::State("connection_closed"))?;
                rpc::history_page(chat, &mut client.cursors, p, caps.history_version)
            }
            C::TurnStart(params) => {
                Self::require_control(self.attached_scope(peer, params.thread_id)?)?;
                if self.host.needs_approval
                    && self
                        .eligible_approver(params.thread_id, Some(peer))
                        .is_none()
                {
                    return Err(rpc::Fault::State("approval_not_negotiated"));
                }
                let managed = self
                    .sessions
                    .get_mut(&params.thread_id)
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                managed.session.idle()?;
                // A thread delegate can control a bounded foreground turn, not
                // transfer retained process ownership beyond its actor grant.
                let may_retain = role == Role::Owner && caps.supervised;
                if !may_retain {
                    let chat = managed
                        .session
                        .chat
                        .as_ref()
                        .ok_or(rpc::Fault::State("thread_not_attached"))?;
                    if !chat
                        .background_processes()
                        .map_err(|_| rpc::Fault::State("background_unavailable"))?
                        .is_empty()
                        || chat.background_cleanup_pending()
                    {
                        return Err(rpc::Fault::State("owner_background_active"));
                    }
                }
                let thread_id = params.thread_id;
                managed.turn_connection = self.lifetime.bind_turn(thread_id)?;
                managed.session.background = may_retain;
                let result = managed
                    .session
                    .request(
                        C::TurnStart(params),
                        input,
                        &managed.turn_connection,
                        Some(&peer_connection),
                    )
                    .inspect_err(|_| self.lifetime.settled(thread_id))?;
                managed.origin = Some(Origin {
                    peer,
                    actor,
                    detached: false,
                });
                Ok(result)
            }
            C::Interrupt(params) => {
                Self::require_control(self.attached_scope(peer, params.thread_id)?)?;
                let managed = self
                    .sessions
                    .get_mut(&params.thread_id)
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                managed
                    .session
                    .request(C::Interrupt(params), input, &managed.turn_connection, None)
            }
            C::Approval(params) => {
                Self::require_owner(self.attached_scope(peer, params.thread_id)?)?;
                if !caps.approval {
                    return Err(rpc::Fault::State("approval_not_negotiated"));
                }
                let managed = self
                    .sessions
                    .get_mut(&params.thread_id)
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                if managed.approver != Some(peer) || !peer_connection.live() {
                    return Err(rpc::Fault::State("approval_recipient_mismatch"));
                }
                let active = managed
                    .session
                    .active
                    .as_mut()
                    .filter(|a| a.id == params.invocation_id)
                    .ok_or(rpc::Fault::State("invocation_not_active"))?;
                active.respond(params.approval_id, params.approve, Some(peer_connection))?;
                managed.approver = None;
                Ok(json!({"accepted":true}))
            }
            C::EventRead(params) => {
                let role = self.attached_scope(peer, params.thread_id)?;
                if !caps.live {
                    return Err(rpc::Fault::State("capability_not_negotiated"));
                }
                let managed = self
                    .sessions
                    .get(&params.thread_id)
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                let mut page = managed.session.replay.page(
                    params.epoch,
                    params.after,
                    params.limit,
                    caps.live_version,
                )?;
                if role != Role::Owner {
                    if let Some(events) = page["events"].as_array_mut() {
                        let before = events.len();
                        events.retain_mut(metadata_event);
                        page["withheld"] = json!(before - events.len());
                    }
                }
                Ok(page)
            }
            C::BackgroundList(params) => {
                Self::require_owner(self.attached_scope(peer, params.thread_id)?)?;
                let managed = self
                    .sessions
                    .get(&params.thread_id)
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                managed.session.idle()?;
                let chat = managed
                    .session
                    .chat
                    .as_ref()
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                let processes = chat
                    .background_processes()
                    .map_err(|_| rpc::Fault::State("background_unavailable"))?;
                let rows:Vec<_>=processes.iter().map(|p|json!({"process_id":p.process_id,"run_id":p.run_id,
                    "origin_task_id":p.origin_task_id,"origin_turn_id":p.origin_turn_id,"profile":p.profile,
                    "exited":p.exited,"cleanup_confirmed":p.cleanup_confirmed,"interaction_allowed":p.interaction_allowed})).collect();
                Ok(json!({"processes":rows,"cleanup_pending":chat.background_cleanup_pending()}))
            }
            C::BackgroundClose(params) => {
                if params.process_id.is_some_and(|id| id <= 0) {
                    return Err(rpc::Fault::Invalid);
                }
                Self::require_owner(self.attached_scope(peer, params.thread_id)?)?;
                let managed = self
                    .sessions
                    .get_mut(&params.thread_id)
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                managed.session.idle()?;
                let chat = managed
                    .session
                    .chat
                    .as_mut()
                    .ok_or(rpc::Fault::State("thread_not_attached"))?;
                match chat.close_background_processes_metadata(params.process_id) {
                    Ok(settlements) => Ok(
                        json!({"settlements":settlements,"cleanup_pending":chat.background_cleanup_pending()}),
                    ),
                    Err(_) => Ok(
                        json!({"settlements":chat.take_background_settlement_metadata(),"fault":"background_close_failed","cleanup_pending":chat.background_cleanup_pending()}),
                    ),
                }
            }
            C::ServerShutdown => {
                Self::require_owner(role)?;
                self.stopping = true;
                Ok(json!({"requested":true}))
            }
        }
    }
    fn worker(&mut self, thread: Uuid, message: worker::Observation) -> io::Result<()> {
        let managed = self
            .sessions
            .get_mut(&thread)
            .ok_or_else(|| io::Error::other("unknown worker thread"))?;
        // Capture origin before authoritative settlement removes the worker.
        let origin = managed.origin;
        let was_settled = matches!(&message, worker::Observation::Settled { .. });
        let notification = managed.session.observe(message, &managed.turn_connection)?;
        if was_settled {
            self.lifetime.settled(thread);
            managed.origin = None;
            managed.approver = None;
            if let Some(origin) = origin.filter(|origin| !origin.detached) {
                if let Some(peer) = self.peers.get(&origin.peer) {
                    peer.connection.clear();
                }
            }
        }
        let Some(notification) = notification else {
            return Ok(());
        };
        match notification["method"].as_str() {
            Some("approval/request") => {
                let eligible = self.eligible_approver(thread, origin.map(|o| o.peer));
                if let Some(peer) = eligible {
                    if let Some(managed) = self.sessions.get_mut(&thread) {
                        managed.approver = Some(peer);
                    }
                    self.output(peer, notification);
                } else if let Some(managed) = self.sessions.get_mut(&thread) {
                    managed.deny_approval()
                }
            }
            _ => {
                let mut outgoing = Vec::new();
                let peers: Vec<_> = self
                    .peers
                    .iter()
                    .filter_map(|(id, p)| (p.attached == Some(thread)).then_some(*id))
                    .collect();
                for peer in peers {
                    let Some(p) = self.peers.get(&peer) else {
                        continue;
                    };
                    let Some(grant) = self.authority.get(p.actor) else {
                        continue;
                    };
                    if !grant.allows(thread) {
                        continue;
                    }
                    let value = match notification["method"].as_str() {
                        Some("event") => {
                            if !p.caps.live {
                                continue;
                            }
                            let Some(sequence) = notification["params"]["sequence"].as_u64() else {
                                return Err(io::Error::other("event replay sequence missing"));
                            };
                            let Some(event) =
                                managed.session.replay.value(sequence, p.caps.live_version)
                            else {
                                continue;
                            };
                            let mut value = rpc::notification("event", event);
                            if grant.role != Role::Owner && !metadata_event(&mut value["params"]) {
                                continue;
                            }
                            value
                        }
                        Some("turn/settled") => {
                            let mut value = notification.clone();
                            if grant.role != Role::Owner {
                                if let Some(params) = value["params"].as_object_mut() {
                                    params.remove("final_message");
                                }
                            }
                            value
                        }
                        _ => continue,
                    };
                    outgoing.push((peer, value));
                }
                for (peer, value) in outgoing {
                    self.output(peer, value);
                }
            }
        }
        Ok(())
    }
    fn begin_shutdown(&mut self) {
        self.stopping = true;
        for managed in self.sessions.values_mut() {
            managed.cancel()
        }
    }
    fn workers_running(&self) -> bool {
        self.sessions.values().any(|s| s.session.active.is_some())
    }
    fn finish(&mut self) -> io::Result<()> {
        let mut failed = false;
        for managed in self.sessions.values_mut() {
            if managed.recover().is_err() {
                failed = true
            }
        }
        if failed {
            Err(io::Error::other("unconfirmed retained process cleanup"))
        } else {
            Ok(())
        }
    }
}

/// Keep the delegated wire explicitly metadata-only, including on replay.
/// New event kinds and fields are withheld unless deliberately classified.
fn metadata_event(value: &mut Value) -> bool {
    let Some(event) = value.get_mut("event").and_then(Value::as_object_mut) else {
        return false;
    };
    let keys: &[&str] = match event.get("type").and_then(Value::as_str) {
        Some("task_tool_progress") => &[
            "session_id",
            "task_id",
            "turn_id",
            "invocation_id",
            "operation",
            "phase",
            "elapsed_ms",
            "run_id",
        ],
        Some("turn_started" | "turn_completed") => &["task_id", "turn_id", "status"],
        Some("task_phase_changed") => &["task_id", "turn_id", "decision", "phase"],
        Some("task_outcome") => &["task_id", "turn_id", "outcome"],
        Some("task_process_settled") => &[
            "task_id",
            "turn_id",
            "run_id",
            "cleanup_confirmed",
            "recovery_hold",
            "truncated",
        ],
        Some("activity_position_updated") => {
            &["task_id", "lifecycle_position", "activity_position"]
        }
        _ => return false,
    };
    event.retain(|k, _| {
        matches!(k.as_str(), "type" | "version" | "sequence") || keys.contains(&k.as_str())
    });
    true
}
