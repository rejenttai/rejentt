//! Revocation is observable at admission and approval consumption even when
//! an inherited pipe closes while the controller is servicing another peer.
use super::*;

#[derive(Clone)]
pub(super) struct HostLifetime {
    stop: Arc<AtomicBool>,
    turns: Arc<Mutex<HashMap<Uuid, Connection>>>,
}
impl HostLifetime {
    pub(super) fn new(stop: Arc<AtomicBool>) -> Self {
        Self {
            stop,
            turns: Default::default(),
        }
    }
    pub(super) fn connection(&self) -> Connection {
        Connection {
            host_closed: Some(self.stop.clone()),
            ..Default::default()
        }
    }
    pub(super) fn bind_turn(&self, thread: Uuid) -> Result<Connection, rpc::Fault> {
        let mut turns = self
            .turns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.stop.load(Ordering::Acquire) {
            return Err(rpc::Fault::State("connection_closed"));
        }
        let guard = self.connection();
        turns.insert(thread, guard.clone());
        Ok(guard)
    }
    pub(super) fn settled(&self, thread: Uuid) {
        self.turns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&thread);
    }
    pub(super) fn revoke(&self) {
        self.stop.store(true, Ordering::Release);
        for guard in self
            .turns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
        {
            guard.revoke();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn origin_eof_and_explicit_detach_have_one_linearized_outcome() {
        use rejentt::cli::LocalReadCancellation;
        let first = Connection::default();
        let bound = LocalReadCancellation::default();
        first.install(bound.clone());
        first.revoke();
        assert!(!first.detach_if_live() && bound.requested());
        let other = Connection::default();
        let detached = LocalReadCancellation::default();
        other.install(detached.clone());
        assert!(other.detach_if_live());
        other.revoke();
        assert!(!detached.requested());
        let host = HostLifetime::new(Default::default());
        let peer = host.connection();
        let supervised = host.bind_turn(Uuid::new_v4()).ok().unwrap();
        let still_owned = LocalReadCancellation::default();
        peer.install(still_owned.clone());
        supervised.install(still_owned.clone());
        assert!(peer.detach_if_live());
        host.revoke();
        assert!(still_owned.requested());
    }
    #[test]
    fn host_eof_revokes_peer_approval_and_turn_without_dispatching_another_message() {
        let host = HostLifetime::new(Default::default());
        let peer = host.connection();
        let turn = host.bind_turn(Uuid::new_v4()).ok().unwrap();
        let cancel = rejentt::cli::LocalReadCancellation::default();
        turn.install(cancel.clone());
        host.revoke();
        assert!(!peer.live() && !turn.live() && cancel.requested());
        assert!(host.bind_turn(Uuid::new_v4()).is_err());
        let later = rejentt::cli::LocalReadCancellation::default();
        turn.install(later.clone());
        assert!(later.requested());
    }
}
