//! Host-owned approval contract for existing native
//! network approval attempts. It does not register a model action, grant
//! network policy, or restore an approval from serialized data.

use std::time::Instant;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkApprovalProtocol {
    Http,
    HttpsConnect,
    Socks5Tcp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkApprovalIdentity {
    pub session_id: Uuid,
    pub current_task: Uuid,
    pub current_turn: Uuid,
    pub origin_task: Uuid,
    pub origin_turn: Uuid,
    pub run_id: Uuid,
    pub request_id: Uuid,
}

pub struct NetworkApprovalView {
    pub identity: NetworkApprovalIdentity,
    pub(crate) execution_id: String,
    pub host: String,
    pub protocol: NetworkApprovalProtocol,
    pub port: u16,
    pub deadline: Instant,
}

impl std::fmt::Debug for NetworkApprovalView {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NetworkApprovalView")
            .field("identity", &self.identity)
            .field("host", &self.host)
            .field("protocol", &self.protocol)
            .field("port", &self.port)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkApprovalResponseError {
    WrongRequest,
    ExpiredOrRevoked,
    Disconnected,
}

/// One actual held request. Only the trusted internal evaluator adapter can
/// supply the reply channel. The view contains no command, model action,
/// arbitrary header, token, client identity secret, or serialized authority.
pub struct PendingNetworkApproval {
    view: NetworkApprovalView,
    reply: oneshot::Sender<bool>,
    live: Box<dyn Fn() -> bool + Send + Sync>,
}

impl PendingNetworkApproval {
    pub(crate) fn from_trusted_attempt(
        view: NetworkApprovalView,
        reply: oneshot::Sender<bool>,
        live: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            view,
            reply,
            live: Box::new(live),
        }
    }

    pub fn view(&self) -> &NetworkApprovalView {
        &self.view
    }

    pub fn is_live(&self) -> bool {
        !self.view.execution_id.is_empty()
            && self.view.execution_id.len() <= 256
            && !self.view.execution_id.chars().any(char::is_control)
            && Instant::now() < self.view.deadline
            && (self.live)()
    }

    /// Consume this one-shot response even on an error. Dropping the sender
    /// without an answer denies the abandoned attempt; the actual policy
    /// evaluator independently rechecks authority after receiving the result.
    pub fn respond(
        self,
        identity: NetworkApprovalIdentity,
        approved: bool,
    ) -> Result<(), NetworkApprovalResponseError> {
        if identity != self.view.identity {
            return Err(NetworkApprovalResponseError::WrongRequest);
        }
        if !self.is_live() {
            return Err(NetworkApprovalResponseError::ExpiredOrRevoked);
        }
        self.reply
            .send(approved)
            .map_err(|_| NetworkApprovalResponseError::Disconnected)
    }
}

/// Keep the existing bounded host queue. No secondary grant, unbounded
/// response registry, or blocking send on a proxy worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NetworkApprovalEnqueueError {
    Full,
    Disconnected,
}

pub(crate) struct NetworkApprovalSink {
    sender: mpsc::Sender<PendingNetworkApproval>,
}

impl std::fmt::Debug for NetworkApprovalSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkApprovalSink")
            .finish_non_exhaustive()
    }
}

impl NetworkApprovalSink {
    pub(crate) fn try_send(
        &self,
        pending: PendingNetworkApproval,
    ) -> Result<(), NetworkApprovalEnqueueError> {
        self.sender.try_send(pending).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => NetworkApprovalEnqueueError::Full,
            mpsc::error::TrySendError::Closed(_) => NetworkApprovalEnqueueError::Disconnected,
        })
    }
}

pub(crate) fn bounded_network_approval_channel(
    capacity: usize,
) -> (NetworkApprovalSink, mpsc::Receiver<PendingNetworkApproval>) {
    let (sender, receiver) = mpsc::channel(capacity);
    (NetworkApprovalSink { sender }, receiver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use std::time::Duration;

    fn pending(
        deadline: Instant,
        active: Arc<AtomicBool>,
    ) -> (PendingNetworkApproval, oneshot::Receiver<bool>) {
        let view = NetworkApprovalView {
            identity: NetworkApprovalIdentity {
                session_id: Uuid::new_v4(),
                current_task: Uuid::new_v4(),
                current_turn: Uuid::new_v4(),
                origin_task: Uuid::new_v4(),
                origin_turn: Uuid::new_v4(),
                run_id: Uuid::new_v4(),
                request_id: Uuid::new_v4(),
            },
            execution_id: "owned-execution".into(),
            host: "example.invalid".into(),
            protocol: NetworkApprovalProtocol::HttpsConnect,
            port: 443,
            deadline,
        };
        let (reply, receiver) = oneshot::channel();
        (
            PendingNetworkApproval::from_trusted_attempt(view, reply, move || {
                active.load(Ordering::Acquire)
            }),
            receiver,
        )
    }

    #[tokio::test]
    async fn exact_identity_responds_once_and_wrong_identity_denies() {
        let active = Arc::new(AtomicBool::new(true));
        let expiry = Instant::now() + Duration::from_secs(10);
        let (request, reply) = pending(expiry, Arc::clone(&active));
        let identity = request.view().identity;
        assert_eq!(request.respond(identity, true), Ok(()));
        assert_eq!(reply.await, Ok(true));
        for field in 0..7 {
            let (request, reply) = pending(expiry, Arc::clone(&active));
            let mut wrong = request.view().identity;
            match field {
                0 => wrong.session_id = Uuid::new_v4(),
                1 => wrong.current_task = Uuid::new_v4(),
                2 => wrong.current_turn = Uuid::new_v4(),
                3 => wrong.origin_task = Uuid::new_v4(),
                4 => wrong.origin_turn = Uuid::new_v4(),
                5 => wrong.run_id = Uuid::new_v4(),
                6 => wrong.request_id = Uuid::new_v4(),
                _ => unreachable!(),
            }
            assert_eq!(
                request.respond(wrong, true),
                Err(NetworkApprovalResponseError::WrongRequest)
            );
            assert!(reply.await.is_err());
        }
    }

    #[tokio::test]
    async fn expiry_cancellation_disconnect_and_drop_are_fail_closed() {
        let active = Arc::new(AtomicBool::new(true));
        let (request, reply) = pending(Instant::now(), Arc::clone(&active));
        let identity = request.view().identity;
        assert_eq!(
            request.respond(identity, true),
            Err(NetworkApprovalResponseError::ExpiredOrRevoked)
        );
        assert!(reply.await.is_err());
        let expiry = Instant::now() + Duration::from_secs(10);
        let (request, reply) = pending(expiry, Arc::clone(&active));
        let identity = request.view().identity;
        active.store(false, Ordering::Release);
        assert_eq!(
            request.respond(identity, true),
            Err(NetworkApprovalResponseError::ExpiredOrRevoked)
        );
        assert!(reply.await.is_err());
        active.store(true, Ordering::Release);
        let (request, reply) = pending(expiry, Arc::clone(&active));
        let identity = request.view().identity;
        drop(reply);
        assert_eq!(
            request.respond(identity, true),
            Err(NetworkApprovalResponseError::Disconnected)
        );
        let (request, reply) = pending(expiry, active);
        drop(request);
        assert!(reply.await.is_err());
    }

    #[tokio::test]
    async fn bounded_sink_never_waits_or_grants_when_full_or_disconnected() {
        let active = Arc::new(AtomicBool::new(true));
        let expiry = Instant::now() + Duration::from_secs(10);
        let (sink, mut receiver) = bounded_network_approval_channel(1);
        let (request, held) = pending(expiry, Arc::clone(&active));
        assert_eq!(sink.try_send(request), Ok(()));
        let (request, overflow) = pending(expiry, Arc::clone(&active));
        assert_eq!(
            sink.try_send(request),
            Err(NetworkApprovalEnqueueError::Full)
        );
        assert!(overflow.await.is_err());
        let accepted = receiver.recv().await.unwrap();
        let identity = accepted.view().identity;
        accepted.respond(identity, false).unwrap();
        assert_eq!(held.await, Ok(false));
        drop(receiver);
        let (request, disconnected) = pending(expiry, active);
        assert_eq!(
            sink.try_send(request),
            Err(NetworkApprovalEnqueueError::Disconnected)
        );
        assert!(disconnected.await.is_err());
    }
}
