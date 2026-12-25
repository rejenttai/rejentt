//! Controlled App Server binary-unit-test adapter, not a registered production
//! capability. The linked Core qualification supplies its actual opaque request
//! to this existing pending map. Detached exact-source DTO cases remain solely
//! to exercise adversarial wire inputs that cannot be constructed through the
//! trusted linked frontend handle. No second policy evaluator or native grant.
#[cfg(test)]
#[path = "../../../contracts/network_approval.rs"]
mod contract;

use super::{PendingApproval, Server};
#[cfg(test)]
use contract::{NetworkApprovalIdentity, NetworkApprovalProtocol, PendingNetworkApproval};
#[cfg(not(test))]
use linked::{NetworkApprovalIdentity, NetworkApprovalProtocol};
use rejentt::frontend::network_approval as linked;
use serde::Deserialize;
use serde_json::json;
use std::io;
use uuid::Uuid;

const MAX_PENDING_NETWORK: usize = 64;

/// Trusted active host context (not constructed from client response data).
/// ChatSession.thread_id is the existing Core session ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TurnContext {
    pub(super) start_request_id: u32,
    pub(super) session_id: Uuid,
    pub(super) current_task: Uuid,
    pub(super) current_turn: Uuid,
}

impl TurnContext {
    fn matches(self, identity: NetworkApprovalIdentity) -> bool {
        self.session_id == identity.session_id
            && self.current_task == identity.current_task
            && self.current_turn == identity.current_turn
    }
}

// Detached source fixtures and real linked Core handles share one pending
// map and one wire discipline. No constructor for the linked handle exists
// here; the only linked producer is the fixed Core qualification.
pub(super) enum OwnedNetworkApproval {
    #[cfg(test)]
    Detached(PendingNetworkApproval),
    Linked(linked::PendingNetworkApproval),
}

struct ApprovalView<'a> {
    identity: NetworkApprovalIdentity,
    host: &'a str,
    protocol: NetworkApprovalProtocol,
    port: u16,
    execution_metadata_valid: bool,
}

fn from_linked_identity(identity: linked::NetworkApprovalIdentity) -> NetworkApprovalIdentity {
    NetworkApprovalIdentity {
        session_id: identity.session_id,
        current_task: identity.current_task,
        current_turn: identity.current_turn,
        origin_task: identity.origin_task,
        origin_turn: identity.origin_turn,
        run_id: identity.run_id,
        request_id: identity.request_id,
    }
}

fn to_linked_identity(identity: NetworkApprovalIdentity) -> linked::NetworkApprovalIdentity {
    linked::NetworkApprovalIdentity {
        session_id: identity.session_id,
        current_task: identity.current_task,
        current_turn: identity.current_turn,
        origin_task: identity.origin_task,
        origin_turn: identity.origin_turn,
        run_id: identity.run_id,
        request_id: identity.request_id,
    }
}

#[cfg(test)]
impl From<PendingNetworkApproval> for OwnedNetworkApproval {
    fn from(request: PendingNetworkApproval) -> Self {
        Self::Detached(request)
    }
}
impl From<linked::PendingNetworkApproval> for OwnedNetworkApproval {
    fn from(request: linked::PendingNetworkApproval) -> Self {
        Self::Linked(request)
    }
}

impl OwnedNetworkApproval {
    fn view(&self) -> ApprovalView<'_> {
        match self {
            #[cfg(test)]
            Self::Detached(request) => {
                let view = request.view();
                ApprovalView {
                    identity: view.identity,
                    host: &view.host,
                    protocol: view.protocol,
                    port: view.port,
                    execution_metadata_valid: !view.execution_id.is_empty()
                        && view.execution_id.len() <= 256
                        && !view.execution_id.chars().any(char::is_control),
                }
            }
            Self::Linked(request) => {
                let view = request.view();
                ApprovalView {
                    identity: from_linked_identity(view.identity),
                    host: &view.host,
                    protocol: match view.protocol {
                        linked::NetworkApprovalProtocol::Http => NetworkApprovalProtocol::Http,
                        linked::NetworkApprovalProtocol::HttpsConnect => {
                            NetworkApprovalProtocol::HttpsConnect
                        }
                        linked::NetworkApprovalProtocol::Socks5Tcp => {
                            NetworkApprovalProtocol::Socks5Tcp
                        }
                    },
                    port: view.port,
                    // Core checked the execution attribution before delivering
                    // the real request; it is deliberately not exposed here.
                    execution_metadata_valid: true,
                }
            }
        }
    }

    fn is_live(&self) -> bool {
        match self {
            #[cfg(test)]
            Self::Detached(request) => request.is_live(),
            Self::Linked(request) => request.is_live(),
        }
    }

    fn respond(self, identity: NetworkApprovalIdentity, approved: bool) -> Result<(), ()> {
        match self {
            #[cfg(test)]
            Self::Detached(request) => request.respond(identity, approved).map_err(|_| ()),
            Self::Linked(request) => request
                .respond(to_linked_identity(identity), approved)
                .map_err(|_| ()),
        }
    }
}

pub(super) struct Pending {
    context: TurnContext,
    request: OwnedNetworkApproval,
}

impl Pending {
    pub(super) fn deny(self) {
        let identity = self.request.view().identity;
        let _ = self.request.respond(identity, false);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RespondParams {
    approval_id: String,
    turn_request_id: u32,
    session_id: String,
    current_task_id: String,
    current_turn_id: String,
    origin_task_id: String,
    origin_turn_id: String,
    run_id: String,
    approved: bool,
}

impl RespondParams {
    fn identity(&self) -> Result<NetworkApprovalIdentity, uuid::Error> {
        Ok(NetworkApprovalIdentity {
            session_id: Uuid::parse_str(&self.session_id)?,
            current_task: Uuid::parse_str(&self.current_task_id)?,
            current_turn: Uuid::parse_str(&self.current_turn_id)?,
            origin_task: Uuid::parse_str(&self.origin_task_id)?,
            origin_turn: Uuid::parse_str(&self.origin_turn_id)?,
            run_id: Uuid::parse_str(&self.run_id)?,
            request_id: Uuid::parse_str(&self.approval_id)?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RespondRequest {
    request_id: u32,
    method: String,
    params: RespondParams,
}

impl Server<'_> {
    fn active_network_context(&self) -> Option<TurnContext> {
        if self.shutting_down
            || !self
                .protocol
                .is_some_and(|protocol| protocol.supports_task_execution())
        {
            return None;
        }
        let active = self.active.as_ref()?;
        let context = active.network_approval_context?;
        if active.thread_id != context.session_id || active.cancellation.requested() {
            return None;
        }
        #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
        if active.start_request_id != context.start_request_id {
            return None;
        }
        Some(context)
    }

    #[cfg(feature = "managed-network-runtime")]
    pub(super) fn bind_network_turn_started(
        &mut self,
        request_id: u32,
        thread_id: Uuid,
        task: &str,
        turn: &str,
    ) {
        let context = Uuid::parse_str(task)
            .ok()
            .zip(Uuid::parse_str(turn).ok())
            .map(|(task, turn)| TurnContext {
                start_request_id: request_id,
                session_id: thread_id,
                current_task: task,
                current_turn: turn,
            });
        let Some(active) = self.active.as_mut() else {
            return;
        };
        if active.start_request_id != request_id || active.thread_id != thread_id {
            return;
        }
        if active.network_approval_context != context {
            active.network_approval_context = context;
            self.discard_network_approvals();
        }
    }

    #[cfg(feature = "managed-network-runtime")]
    pub(super) fn accept_network_owner_event(
        &mut self,
        context: TurnContext,
        pending: linked::PendingNetworkApproval,
        accepted: std::sync::mpsc::SyncSender<bool>,
    ) -> io::Result<()> {
        let result = self.register_network_approval(context, pending);
        let _ = accepted.try_send(result.is_ok());
        result
    }

    /// Receive one item only after the existing bounded, host-owned queue.
    /// The actual event relay permits one outstanding event per host callback
    /// and waits for this registration acknowledgment before sending another.
    pub(super) fn register_network_approval(
        &mut self,
        context: TurnContext,
        request: impl Into<OwnedNetworkApproval>,
    ) -> io::Result<()> {
        let request = request.into();
        let active_context = self.active_network_context();
        self.pending_approvals.retain(|_, pending| match pending {
            PendingApproval::Workspace(_) => true,
            PendingApproval::Network(pending) => {
                Some(pending.context) == active_context && pending.request.is_live()
            }
        });
        let view = request.view();
        let identity = view.identity;
        let approval_id = identity.request_id.to_string();
        if active_context != Some(context)
            || !context.matches(identity)
            || !request.is_live()
            || view.host.is_empty()
            || view.host.len() > 253
            || view.host.chars().any(char::is_control)
            || view.port == 0
            || !view.execution_metadata_valid
            || self.pending_approvals.contains_key(&approval_id)
            || self
                .pending_approvals
                .values()
                .filter(|pending| matches!(pending, PendingApproval::Network(_)))
                .count()
                >= MAX_PENDING_NETWORK
        {
            Pending { context, request }.deny();
            return Ok(());
        }

        let protocol = match view.protocol {
            NetworkApprovalProtocol::Http => "http",
            NetworkApprovalProtocol::HttpsConnect => "https_connect",
            NetworkApprovalProtocol::Socks5Tcp => "socks5_tcp",
        };
        let message = json!({
            "method": "network_approval/requested",
            "params": {
                "approvalId": approval_id,
                "turnRequestId": context.start_request_id,
                "sessionId": identity.session_id.to_string(),
                "currentTaskId": identity.current_task.to_string(),
                "currentTurnId": identity.current_turn.to_string(),
                "originTaskId": identity.origin_task.to_string(),
                "originTurnId": identity.origin_turn.to_string(),
                "runId": identity.run_id.to_string(),
                "networkProtocol": protocol,
                // ASCII-only display, not authority or a raw terminal escape.
                "host": view.host.escape_default().to_string(),
                "port": view.port,
            }
        });
        self.pending_approvals.insert(
            approval_id.clone(),
            PendingApproval::Network(Pending { context, request }),
        );
        if let Err(error) = self.write_json(message) {
            if let Some(pending) = self.pending_approvals.remove(&approval_id) {
                pending.deny();
            }
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn respond_to_network_approval(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Ok(response) = serde_json::from_slice::<RespondRequest>(bytes) else {
            return self.write_error(None, "invalid_request");
        };
        if response.method != "network_approval/respond" {
            return self.write_error(Some(response.request_id), "invalid_request");
        }
        // No typed request can consume an ordinary WorkspaceAction approval.
        let key = &response.params.approval_id;
        if !matches!(
            self.pending_approvals.get(key),
            Some(PendingApproval::Network(_))
        ) {
            return self.write_error(Some(response.request_id), "approval_not_found");
        }
        let Some(PendingApproval::Network(pending)) = self.pending_approvals.remove(key) else {
            unreachable!("network approval checked above");
        };
        let identity = response.params.identity();
        if self.active_network_context() != Some(pending.context)
            || response.params.turn_request_id != pending.context.start_request_id
            || identity.as_ref().ok().copied() != Some(pending.request.view().identity)
            || !pending.request.is_live()
        {
            pending.deny();
            return self.write_error(Some(response.request_id), "approval_expired_or_mismatched");
        }
        // Acknowledge receipt of the exact host decision, not a network grant.
        // If the wire fails, never deliver an approval. If liveness changes
        // while writing, the shared one-shot rechecks and the failed delivery
        // closes the staged host connection; the Core must still recheck.
        if let Err(error) =
            self.write_json(json!({"request_id": response.request_id, "accepted": true}))
        {
            pending.deny();
            return Err(error);
        }
        if self.active_network_context() != Some(pending.context) {
            pending.deny();
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "network approval host turn ended",
            ));
        }
        pending
            .request
            .respond(
                identity.expect("identity checked above"),
                response.params.approved,
            )
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::Interrupted,
                    "network approval no longer deliverable",
                )
            })
    }

    pub(super) fn discard_network_approvals(&mut self) {
        // Dropping the actual typed request is fail-closed, without altering
        // existing ordinary approval behavior on turn completion.
        self.pending_approvals
            .retain(|_, pending| matches!(pending, PendingApproval::Workspace(_)));
    }
}

#[cfg(feature = "managed-network-runtime")]
pub(super) fn relay_owner_request(
    events: &std::sync::mpsc::Sender<super::ServerEvent>,
    request_id: u32,
    thread_id: Uuid,
    pending: linked::PendingNetworkApproval,
    cancelled: &std::sync::atomic::AtomicBool,
    host_cancelled: &rejentt::cli::LocalReadCancellation,
) -> io::Result<()> {
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::{sync_channel, RecvTimeoutError};
    use std::time::{Duration, Instant};
    let view = pending.view();
    if view.identity.session_id != thread_id
        || !pending.is_live()
        || cancelled.load(Ordering::SeqCst)
        || host_cancelled.requested()
    {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "network approval host turn inactive",
        ));
    }
    let context = TurnContext {
        start_request_id: request_id,
        session_id: thread_id,
        current_task: view.identity.current_task,
        current_turn: view.identity.current_turn,
    };
    let deadline = view.deadline;
    let (accepted, acknowledgement) = sync_channel(1);
    // At most one event per host callback can wait in the ordinary event
    // queue. No next request is forwarded until the existing server thread
    // acknowledges registration; the existing pending map caps live requests.
    events
        .send(super::ServerEvent::NetworkApproval {
            context,
            pending,
            accepted,
        })
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "network approval event channel closed",
            )
        })?;
    loop {
        if cancelled.load(Ordering::SeqCst)
            || host_cancelled.requested()
            || Instant::now() >= deadline
        {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "network approval relay expired or cancelled",
            ));
        }
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(10));
        match acknowledgement.recv_timeout(wait) {
            Ok(true) => return Ok(()),
            Ok(false) | Err(RecvTimeoutError::Disconnected) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "network approval registration failed",
                ));
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{ActiveTurn, HostAccess};
    use contract::{bounded_network_approval_channel, NetworkApprovalView};
    use rejentt::cli::{LocalReadCancellation, TuiApprovalMode, TuiNetworkScope, TuiSandboxScope};
    use rejentt::frontend::{
        session_model::SessionModelRoute, FrontendProtocol, FRONTEND_PROTOCOL_VERSION,
        TASK_EXECUTION_CAPABILITY,
    };
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::{Duration, Instant};
    use tokio::sync::oneshot;

    fn context() -> TurnContext {
        TurnContext {
            start_request_id: 17,
            session_id: Uuid::new_v4(),
            current_task: Uuid::new_v4(),
            current_turn: Uuid::new_v4(),
        }
    }

    fn server(output: &mut dyn io::Write, context: TurnContext) -> Server<'_> {
        let (events, _receiver) = mpsc::channel();
        Server {
            events,
            output,
            workspace: std::env::temp_dir(),
            access: HostAccess {
                sandbox: TuiSandboxScope::ReadOnly,
                network: TuiNetworkScope::Restricted,
                approval: TuiApprovalMode::Untrusted,
            },
            protocol: Some(
                FrontendProtocol::negotiate(
                    FRONTEND_PROTOCOL_VERSION,
                    &[TASK_EXECUTION_CAPABILITY],
                    &[],
                )
                .unwrap(),
            ),
            threads: HashMap::new(),
            active: Some(ActiveTurn {
                thread_id: context.session_id,
                #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
                start_request_id: context.start_request_id,
                route: SessionModelRoute {
                    provider: "fixture".into(),
                    model: "fixture".into(),
                    connection_binding: None,
                },
                cancellation: LocalReadCancellation::default(),
                worker: std::thread::spawn(|| {}),
                network_approval_context: Some(context),
            }),
            pending_approvals: HashMap::new(),
            shutting_down: false,
        }
    }

    // Detached held DTO from the exact shared contract. This is deliberately
    // not a native Core origin, model action, or simulated policy grant.
    fn detached(
        context: TurnContext,
        deadline: Instant,
        live: Arc<AtomicBool>,
        protocol: NetworkApprovalProtocol,
    ) -> (
        NetworkApprovalIdentity,
        PendingNetworkApproval,
        oneshot::Receiver<bool>,
    ) {
        let identity = NetworkApprovalIdentity {
            session_id: context.session_id,
            current_task: context.current_task,
            current_turn: context.current_turn,
            origin_task: Uuid::new_v4(),
            origin_turn: Uuid::new_v4(),
            run_id: Uuid::new_v4(),
            request_id: Uuid::new_v4(),
        };
        let (reply, decision) = oneshot::channel();
        let pending = PendingNetworkApproval::from_trusted_attempt(
            NetworkApprovalView {
                identity,
                execution_id: "private-execution-metadata".into(),
                host: "example.invalid\u{202e}".into(),
                protocol,
                port: 443,
                deadline,
            },
            reply,
            move || live.load(Ordering::SeqCst),
        );
        (identity, pending, decision)
    }

    fn pending(
        context: TurnContext,
    ) -> (
        NetworkApprovalIdentity,
        PendingNetworkApproval,
        oneshot::Receiver<bool>,
    ) {
        detached(
            context,
            Instant::now() + Duration::from_secs(10),
            Arc::new(AtomicBool::new(true)),
            NetworkApprovalProtocol::HttpsConnect,
        )
    }

    fn enqueue(
        server: &mut Server<'_>,
        context: TurnContext,
        pending: PendingNetworkApproval,
    ) -> io::Result<()> {
        let (sink, mut receiver) = bounded_network_approval_channel(MAX_PENDING_NETWORK);
        sink.try_send(pending).unwrap();
        server.register_network_approval(context, receiver.try_recv().unwrap())
    }

    fn response(
        context: TurnContext,
        id: NetworkApprovalIdentity,
        approved: bool,
    ) -> serde_json::Value {
        json!({
            "request_id": 41,
            "method": "network_approval/respond",
            "params": {
                "approvalId": id.request_id.to_string(),
                "turnRequestId": context.start_request_id,
                "sessionId": id.session_id.to_string(),
                "currentTaskId": id.current_task.to_string(),
                "currentTurnId": id.current_turn.to_string(),
                "originTaskId": id.origin_task.to_string(),
                "originTurnId": id.origin_turn.to_string(),
                "runId": id.run_id.to_string(),
                "approved": approved,
            }
        })
    }

    fn send(server: &mut Server<'_>, value: serde_json::Value) -> io::Result<()> {
        server.handle_request(&serde_json::to_vec(&value).unwrap())
    }

    fn assert_denied(mut decision: oneshot::Receiver<bool>) {
        assert!(matches!(
            decision.try_recv(),
            Ok(false) | Err(oneshot::error::TryRecvError::Closed)
        ));
    }

    #[cfg(feature = "explicit-proxy-host-fixture")]
    #[test]
    fn actual_linked_core_request_uses_the_same_app_server_pending_map() {
        for approved in [false, true] {
            let mut host =
                rejentt::frontend::network_approval_qualification::ControlledApprovalProbe::start()
                    .unwrap();
            let (session_id, current_task, current_turn) = host.context();
            let context = TurnContext {
                start_request_id: 17,
                session_id,
                current_task,
                current_turn,
            };
            let mut output = Vec::new();
            let mut server = server(&mut output, context);
            let request = host.take_pending().unwrap();
            let identity = from_linked_identity(request.view().identity);
            server.register_network_approval(context, request).unwrap();
            assert_eq!(server.pending_approvals.len(), 1);
            send(&mut server, response(context, identity, approved)).unwrap();
            assert_eq!(host.finish().unwrap(), approved);
            assert!(server.pending_approvals.is_empty());
            send(&mut server, response(context, identity, true)).unwrap();
            drop(server);
            let rows: Vec<serde_json::Value> = std::str::from_utf8(&output)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(rows[0]["method"], "network_approval/requested");
            assert_eq!(rows[0]["params"]["host"], "example.invalid");
            assert_eq!(rows[0]["params"]["sessionId"], session_id.to_string());
            assert_eq!(rows[1], json!({"request_id":41,"accepted":true}));
            assert_eq!(rows[2]["code"], "approval_not_found");
        }
    }

    #[cfg(feature = "linked-managed-runtime-qualification")]
    #[cfg(feature = "explicit-proxy-host-fixture")]
    #[test]
    fn actual_core_request_relay_waits_for_existing_server_event_ack_and_denies_stale_cancelled() {
        for mode in ["allow", "wrong", "stale", "disconnect", "cancel_no_ack"] {
            let mut host =
                rejentt::frontend::network_approval_qualification::ControlledApprovalProbe::start()
                    .unwrap();
            let (session_id, current_task, current_turn) = host.context();
            let context = TurnContext {
                start_request_id: 17,
                session_id,
                current_task,
                current_turn,
            };
            let mut output = Vec::new();
            let mut server = server(&mut output, context);
            server.active.as_mut().unwrap().network_approval_context = None;
            // Wrong request or thread cannot set trusted live context.
            server.bind_network_turn_started(
                18,
                session_id,
                &current_task.to_string(),
                &current_turn.to_string(),
            );
            assert!(server.active_network_context().is_none());
            server.bind_network_turn_started(
                17,
                session_id,
                &current_task.to_string(),
                &current_turn.to_string(),
            );
            assert_eq!(server.active_network_context(), Some(context));
            let request = host.take_pending().unwrap();
            let identity = from_linked_identity(request.view().identity);
            let (events, receiver) = mpsc::channel();
            let (finished, completion) = mpsc::channel();
            let cancelled = Arc::new(AtomicBool::new(false));
            let worker_flag = Arc::clone(&cancelled);
            let host_cancelled = LocalReadCancellation::default();
            let worker = std::thread::spawn(move || {
                finished
                    .send(relay_owner_request(
                        &events,
                        17,
                        session_id,
                        request,
                        &worker_flag,
                        &host_cancelled,
                    ))
                    .unwrap();
            });
            let event = receiver.recv_timeout(Duration::from_secs(2)).unwrap();
            // No second relay can start until the existing registering server
            // thread acknowledges the one held Core request.
            assert!(matches!(
                completion.try_recv(),
                Err(mpsc::TryRecvError::Empty)
            ));
            let super::super::ServerEvent::NetworkApproval {
                context: forwarded,
                pending,
                accepted,
            } = event
            else {
                panic!("expected typed owner request on existing event pump")
            };
            assert_eq!(forwarded, context);
            if mode == "cancel_no_ack" {
                cancelled.store(true, Ordering::SeqCst);
                assert!(completion
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap()
                    .is_err());
                drop(pending);
                drop(accepted);
            } else {
                if mode == "stale" {
                    server.bind_network_turn_started(
                        17,
                        session_id,
                        &current_task.to_string(),
                        &Uuid::new_v4().to_string(),
                    );
                } else if mode == "disconnect" {
                    server.disconnect();
                }
                server
                    .accept_network_owner_event(forwarded, pending, accepted)
                    .unwrap();
                completion
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap()
                    .unwrap();
                if mode == "allow" || mode == "wrong" {
                    let mut response_identity = identity;
                    if mode == "wrong" {
                        response_identity.run_id = Uuid::new_v4();
                    }
                    send(&mut server, response(context, response_identity, true)).unwrap();
                }
            }
            worker.join().unwrap();
            assert_eq!(host.finish().unwrap(), mode == "allow", "{mode}");
            assert!(server.pending_approvals.is_empty(), "{mode}");
        }
    }

    #[cfg(feature = "explicit-proxy-host-fixture")]
    #[test]
    fn actual_linked_core_request_wrong_identity_and_disconnect_are_denied() {
        for disconnect in [false, true] {
            let mut host =
                rejentt::frontend::network_approval_qualification::ControlledApprovalProbe::start()
                    .unwrap();
            let (session_id, current_task, current_turn) = host.context();
            let context = TurnContext {
                start_request_id: 17,
                session_id,
                current_task,
                current_turn,
            };
            let mut output = Vec::new();
            let mut server = server(&mut output, context);
            let request = host.take_pending().unwrap();
            let identity = from_linked_identity(request.view().identity);
            server.register_network_approval(context, request).unwrap();
            if disconnect {
                server.disconnect();
            } else {
                let mut wrong = identity;
                wrong.run_id = Uuid::new_v4();
                send(&mut server, response(context, wrong, true)).unwrap();
            }
            assert!(!host.finish().unwrap());
            assert!(server.pending_approvals.is_empty());
        }
    }

    #[test]
    fn detached_typed_request_uses_existing_pending_map_and_exact_wire_reply_once() {
        let mut output = Vec::new();
        let context = context();
        let mut server = server(&mut output, context);
        let (identity, request, mut decision) = pending(context);
        enqueue(&mut server, context, request).unwrap();
        assert!(matches!(
            decision.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(server.pending_approvals.len(), 1);
        // The ordinary workspace approval protocol cannot consume the typed ID.
        send(
            &mut server,
            json!({"request_id": 40, "method": "approval/respond", "params": {
                "approvalId": identity.request_id.to_string(), "approved": true
            }}),
        )
        .unwrap();
        assert_eq!(server.pending_approvals.len(), 1);
        send(&mut server, response(context, identity, true)).unwrap();
        assert!(decision.try_recv().unwrap());
        assert!(server.pending_approvals.is_empty());
        send(&mut server, response(context, identity, true)).unwrap();
        drop(server);
        let rows: Vec<serde_json::Value> = std::str::from_utf8(&output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let prompt = &rows[0];
        assert_eq!(prompt["method"], "network_approval/requested");
        assert_eq!(prompt["params"]["networkProtocol"], "https_connect");
        assert_eq!(prompt["params"]["host"], "example.invalid\\u{202e}");
        assert_eq!(prompt["params"]["port"], 443);
        assert_eq!(
            prompt["params"]["originTaskId"],
            identity.origin_task.to_string()
        );
        assert_eq!(prompt["params"]["runId"], identity.run_id.to_string());
        assert!(!std::str::from_utf8(&output)
            .unwrap()
            .contains("private-execution-metadata"));
        assert!(prompt["params"].get("action").is_none());
        assert_eq!(rows[1]["code"], "approval_not_found");
        assert_eq!(rows[2], json!({"request_id": 41, "accepted": true}));
        assert_eq!(rows[3]["code"], "approval_not_found");
    }

    #[test]
    fn detached_projection_distinguishes_all_protocols_and_expired_reply_denies() {
        let context = context();
        let mut output = Vec::new();
        let mut server = server(&mut output, context);
        for protocol in [
            NetworkApprovalProtocol::Http,
            NetworkApprovalProtocol::Socks5Tcp,
        ] {
            let (identity, request, decision) = detached(
                context,
                Instant::now() + Duration::from_secs(10),
                Arc::new(AtomicBool::new(true)),
                protocol,
            );
            enqueue(&mut server, context, request).unwrap();
            send(&mut server, response(context, identity, false)).unwrap();
            assert_denied(decision);
        }
        let (identity, request, decision) = detached(
            context,
            Instant::now() + Duration::from_secs(1),
            Arc::new(AtomicBool::new(true)),
            NetworkApprovalProtocol::HttpsConnect,
        );
        enqueue(&mut server, context, request).unwrap();
        std::thread::sleep(Duration::from_millis(1_100));
        send(&mut server, response(context, identity, true)).unwrap();
        assert_denied(decision);
        assert!(server.pending_approvals.is_empty());
        drop(server);
        let rows: Vec<serde_json::Value> = std::str::from_utf8(&output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows[0]["params"]["networkProtocol"], "http");
        assert_eq!(rows[2]["params"]["networkProtocol"], "socks5_tcp");
        assert_eq!(rows[4]["params"]["networkProtocol"], "https_connect");
        assert_eq!(rows[5]["code"], "approval_expired_or_mismatched");
    }

    #[test]
    fn all_wrong_current_origin_run_and_turn_request_bindings_deny_one_shot() {
        let mut output = Vec::new();
        let context = context();
        let mut server = server(&mut output, context);
        for wrong_field in [
            "sessionId",
            "currentTaskId",
            "currentTurnId",
            "originTaskId",
            "originTurnId",
            "runId",
            "turnRequestId",
        ] {
            let (identity, request, decision) = pending(context);
            enqueue(&mut server, context, request).unwrap();
            let mut wrong = response(context, identity, true);
            wrong["params"][wrong_field] = if wrong_field == "turnRequestId" {
                json!(99)
            } else {
                json!(Uuid::new_v4().to_string())
            };
            send(&mut server, wrong).unwrap();
            assert_denied(decision);
            assert!(server.pending_approvals.is_empty());
            send(&mut server, response(context, identity, true)).unwrap();
        }
        // Unknown request IDs cannot consume the correct pending item.
        let (identity, request, mut decision) = pending(context);
        enqueue(&mut server, context, request).unwrap();
        let mut wrong = response(context, identity, true);
        wrong["params"]["approvalId"] = json!(Uuid::new_v4().to_string());
        send(&mut server, wrong).unwrap();
        assert!(matches!(
            decision.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        send(&mut server, response(context, identity, false)).unwrap();
        assert!(!decision.try_recv().unwrap());
    }

    #[test]
    fn wrong_context_expiry_revocation_interrupt_disconnect_and_completion_fail_closed() {
        let mut output = Vec::new();
        let context = context();
        let mut server = server(&mut output, context);
        let (_, request, decision) = pending(context);
        enqueue(
            &mut server,
            TurnContext {
                start_request_id: 18,
                ..context
            },
            request,
        )
        .unwrap();
        assert_denied(decision);
        assert!(server.pending_approvals.is_empty());

        let (_, request, decision) = detached(
            context,
            Instant::now() - Duration::from_secs(1),
            Arc::new(AtomicBool::new(true)),
            NetworkApprovalProtocol::HttpsConnect,
        );
        enqueue(&mut server, context, request).unwrap();
        assert_denied(decision);

        let live = Arc::new(AtomicBool::new(true));
        let (identity, request, decision) = detached(
            context,
            Instant::now() + Duration::from_secs(10),
            live.clone(),
            NetworkApprovalProtocol::HttpsConnect,
        );
        enqueue(&mut server, context, request).unwrap();
        live.store(false, Ordering::SeqCst);
        send(&mut server, response(context, identity, true)).unwrap();
        assert_denied(decision);

        let (identity, request, decision) = pending(context);
        enqueue(&mut server, context, request).unwrap();
        let new_context = TurnContext {
            current_turn: Uuid::new_v4(),
            ..context
        };
        server.active.as_mut().unwrap().network_approval_context = Some(new_context);
        send(&mut server, response(context, identity, true)).unwrap();
        assert_denied(decision);
        server.active.as_mut().unwrap().network_approval_context = Some(context);

        let (_, request, decision) = pending(context);
        enqueue(&mut server, context, request).unwrap();
        server.discard_network_approvals();
        assert_denied(decision);

        let (_, request, decision) = pending(context);
        enqueue(&mut server, context, request).unwrap();
        send(&mut server, json!({"request_id": 42, "method": "turn/interrupt", "params": {"threadId":context.session_id.to_string()}})).unwrap();
        assert_denied(decision);
        let (_, request, decision) = pending(context);
        enqueue(&mut server, context, request).unwrap();
        assert_denied(decision);
        assert!(server.pending_approvals.is_empty());

        // A new independent active host context has its own cancellation.
        drop(server);
        let mut server = self::server(&mut output, context);
        let (_, request, decision) = pending(context);
        enqueue(&mut server, context, request).unwrap();
        server.disconnect();
        assert_denied(decision);
        let (_, request, decision) = pending(context);
        enqueue(&mut server, context, request).unwrap();
        assert_denied(decision);
        assert!(server.pending_approvals.is_empty());
    }

    struct FailOutput {
        fail: Arc<AtomicBool>,
    }

    impl io::Write for FailOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn publication_or_response_wire_failure_does_not_deliver_approval() {
        let fail = Arc::new(AtomicBool::new(true));
        let mut output = FailOutput { fail: fail.clone() };
        let context = context();
        let mut server = server(&mut output, context);
        let (_, request, decision) = pending(context);
        assert!(enqueue(&mut server, context, request).is_err());
        assert_denied(decision);
        assert!(server.pending_approvals.is_empty());
        fail.store(false, Ordering::SeqCst);
        let (identity, request, decision) = pending(context);
        enqueue(&mut server, context, request).unwrap();
        fail.store(true, Ordering::SeqCst);
        assert!(send(&mut server, response(context, identity, true)).is_err());
        assert_denied(decision);
        assert!(server.pending_approvals.is_empty());
        fail.store(false, Ordering::SeqCst);
        let (identity, request, decision) = pending(context);
        enqueue(&mut server, context, request).unwrap();
        drop(decision);
        assert!(send(&mut server, response(context, identity, true)).is_err());
        assert!(server.pending_approvals.is_empty());
    }

    #[test]
    fn typed_pending_map_saturation_denies_and_never_consumes_ordinary_approval() {
        let mut output = Vec::new();
        let context = context();
        let mut server = server(&mut output, context);
        let (identity, request, decision) = pending(context);
        let (reply, ordinary) = mpsc::channel();
        server.pending_approvals.insert(
            identity.request_id.to_string(),
            PendingApproval::Workspace(reply),
        );
        enqueue(&mut server, context, request).unwrap();
        assert_denied(decision);
        send(&mut server, response(context, identity, true)).unwrap();
        assert!(ordinary.try_recv().is_err());
        assert_eq!(server.pending_approvals.len(), 1);
        let held = (0..MAX_PENDING_NETWORK)
            .map(|_| {
                let (_, request, decision) = pending(context);
                enqueue(&mut server, context, request).unwrap();
                decision
            })
            .collect::<Vec<_>>();
        let (_, request, denied) = pending(context);
        enqueue(&mut server, context, request).unwrap();
        assert_denied(denied);
        assert_eq!(server.pending_approvals.len(), MAX_PENDING_NETWORK + 1);
        server.discard_network_approvals();
        for decision in held {
            assert_denied(decision);
        }
        assert_eq!(server.pending_approvals.len(), 1);
        send(&mut server, json!({"request_id": 51, "method": "approval/respond", "params": {"approvalId":identity.request_id.to_string(),"approved":true}})).unwrap();
        assert!(ordinary.recv().unwrap());
    }
}
