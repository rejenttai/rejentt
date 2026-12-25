//! Explicit Linux qualification-only linked frontend boundary. No production
//! capability negotiation, arbitrary destination, process grant, provider action
//! or public pending-approval constructor is exposed here. The additional
//! linked-native qualification build permits only its fixed disposable fixture.
use crate::task_lifecycle::CoreApprovalProbe;
use std::io;
use uuid::Uuid;

pub use crate::contracts::network_approval::{
    NetworkApprovalIdentity, NetworkApprovalProtocol, NetworkApprovalResponseError,
    NetworkApprovalView, PendingNetworkApproval,
};

/// Owns a controlled live TaskSession approval registration and its exact
/// one-attempt evaluator. This is not a native command or proxy transport.
#[doc(hidden)]
pub struct ControlledApprovalProbe(CoreApprovalProbe);

impl ControlledApprovalProbe {
    /// Construct only the fixed disposable Core qualification (no caller
    /// supplied identity, command, policy, path or network destination).
    pub fn start() -> io::Result<Self> {
        CoreApprovalProbe::start().map(Self)
    }

    /// Existing trusted active session/task/turn, not a serialized grant.
    pub fn context(&self) -> (Uuid, Uuid, Uuid) {
        self.0.context()
    }

    /// Receive the one actual held Core attempt from its bounded host queue.
    pub fn take_pending(&mut self) -> io::Result<PendingNetworkApproval> {
        self.0.take_pending()
    }

    /// Observe the real Core evaluator's terminal decision. No socket was
    /// opened and no native execution authority was created or consumed.
    pub fn finish(self) -> io::Result<bool> {
        self.0.finish()
    }
}

/// Run the same fixed native owner-rule/cleanup qualification through a linked library.
/// Never accepts model input, an arbitrary request, owner path or destination.
#[doc(hidden)]
#[cfg(feature = "linked-managed-runtime-qualification")]
pub fn run_controlled_native_managed_route(retain_for_next_turn: bool) {
    crate::harness::execution::run_native_managed_tasksession_route(retain_for_next_turn);
}

/// Fixed native proxy denial qualification through the exact live host queue.
/// No arbitrary destination, caller policy, or affirmative authority exposed.
#[doc(hidden)]
#[cfg(feature = "linked-managed-runtime-qualification")]
pub fn run_controlled_native_managed_approval_denials() {
    crate::harness::execution::run_native_managed_tasksession_approval_denials();
}
