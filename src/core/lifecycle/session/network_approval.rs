//! Qualification-only host approval ownership, adapted from pinned Codex
//! 68d847b07bcc38a7ca8cbf623f74bb0abefcf962
//! core/src/tools/network_approval.rs (Apache-2.0).
//! The existing task permission snapshot remains the authority; this module
//! carries only a pending, one-attempt response to the actual proxy evaluator.

use super::{QualifiedExecAuthority, TaskPermissionSnapshot, TaskSession};
use crate::contracts::network_approval::{
    bounded_network_approval_channel, NetworkApprovalIdentity, NetworkApprovalProtocol,
    NetworkApprovalSink, NetworkApprovalView, PendingNetworkApproval,
};
use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};
use crate::tools::process::{ManagedApprovalFactory, ProcessSessionOwner};
use rejentt_network_proxy::{
    NetworkDecision, NetworkPolicyDecider, NetworkPolicyRequest, NetworkProtocol,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

const APPROVAL_LIFETIME: Duration = Duration::from_secs(60);
const MAX_PENDING: usize = 64;

type PermissionSnapshots = Mutex<HashMap<Uuid, TaskPermissionSnapshot>>;
pub(in crate::core::lifecycle) type CurrentApprovalTurn = Arc<Mutex<Option<Weak<ApprovalTurn>>>>;

#[derive(Debug)]
pub(in crate::core::lifecycle) struct ApprovalTurn {
    id: Uuid,
    authority: QualifiedExecAuthority,
    policy: TaskExecutionPolicy,
    active: AtomicBool,
    retained: Vec<(ProcessSessionOwner, Uuid)>,
    requests: NetworkApprovalSink,
}

pub(crate) struct ApprovalRegistration {
    turn: Arc<ApprovalTurn>,
    pub(super) requests: mpsc::Receiver<PendingNetworkApproval>,
}

impl ApprovalRegistration {
    /// A same-thread host event pump can take one actual pending attempt
    /// without blocking a process poll or receiving model-supplied authority.
    /// Does not re-enter TaskSession or acquire workspace revision locks.
    #[cfg(any(test, feature = "managed-network-runtime"))]
    pub(crate) fn try_recv(&mut self) -> Result<PendingNetworkApproval, mpsc::error::TryRecvError> {
        self.requests.try_recv()
    }
}

impl Drop for ApprovalRegistration {
    fn drop(&mut self) {
        self.turn.active.store(false, Ordering::Release);
    }
}

impl TaskSession {
    /// The host must already have established a live qualified task/turn.
    /// No provider call can register a reviewer or inject its replies.
    pub(crate) fn register_qualified_network_approval(
        &self,
        authority: &QualifiedExecAuthority,
    ) -> Result<ApprovalRegistration, &'static str> {
        let (current, _) = self
            .task_qualified_network_rules(authority.task_id, authority.turn_id)
            .ok_or("managed network approval has no active turn")?;
        if &current != authority {
            return Err("managed network approval authority changed");
        }
        let snapshots = self
            .permission_modes
            .lock()
            .map_err(|_| "task policy unavailable")?;
        let policy = snapshots
            .get(&authority.task_id)
            .ok_or("task policy unavailable")?
            .policy;
        if policy.approval == ApprovalPolicy::Never {
            return Err("network approval disabled by current policy");
        }
        if !authority_is_live(&snapshots, authority, policy) {
            return Err("managed network approval authority revoked");
        }
        drop(snapshots);
        let retained = self
            .retained_background_entries()?
            .into_iter()
            .filter(|entry| !entry.exited)
            .map(|entry| (entry.owner, entry.run_id))
            .collect();
        let (requests, receiver) = bounded_network_approval_channel(MAX_PENDING);
        let turn = Arc::new(ApprovalTurn {
            id: Uuid::new_v4(),
            authority: current,
            policy,
            active: AtomicBool::new(true),
            retained,
            requests,
        });
        let mut slot = self
            .network_approval_turn
            .lock()
            .map_err(|_| "network approval unavailable")?;
        if slot
            .as_ref()
            .and_then(Weak::upgrade)
            .is_some_and(|prior| prior.active.load(Ordering::Acquire))
        {
            return Err("another host approval turn is active");
        }
        *slot = Some(Arc::downgrade(&turn));
        Ok(ApprovalRegistration {
            turn,
            requests: receiver,
        })
    }

    pub(super) fn close_qualified_network_approval(&self, task: Uuid, turn: Uuid) {
        if let Ok(mut slot) = self.network_approval_turn.lock() {
            if let Some(active) = slot.as_ref().and_then(Weak::upgrade) {
                if active.authority.task_id == task && active.authority.turn_id == turn {
                    active.active.store(false, Ordering::Release);
                    slot.take();
                }
            }
        }
    }

    // Called only after consuming the same one-shot process grant that supplies
    // the existing final native spawn gate; a worker cannot mint an authority.
    pub(super) fn qualified_network_approval_factory(
        &self,
        origin: QualifiedExecAuthority,
        policy: TaskExecutionPolicy,
    ) -> ManagedApprovalFactory {
        let snapshots = Arc::downgrade(&self.permission_modes);
        let current = Arc::downgrade(&self.network_approval_turn);
        Box::new(
            move |environment, execution, run_id, stop, route_deadline| {
                let scope = Arc::new(ApprovalScope {
                    origin,
                    origin_policy: policy,
                    environment,
                    execution,
                    run_id,
                    stop,
                    route_deadline,
                    snapshots,
                    current,
                    pending: Mutex::default(),
                });
                let decide: Arc<dyn NetworkPolicyDecider> = Arc::new(move |request| {
                    let scope = Arc::clone(&scope);
                    async move { scope.decide(request).await }
                });
                decide
            },
        )
    }
}

fn authority_is_live(
    snapshots: &HashMap<Uuid, TaskPermissionSnapshot>,
    authority: &QualifiedExecAuthority,
    policy: TaskExecutionPolicy,
) -> bool {
    snapshots.get(&authority.task_id).is_some_and(|snapshot| {
        snapshot.generation == authority.generation
            && snapshot.policy == policy
            && !snapshot.host_process_recovery_hold
            && !snapshot.task_cancellation.load(Ordering::SeqCst)
            && snapshot
                .managed_network
                .as_ref()
                .is_some_and(|controller| Arc::ptr_eq(controller, &authority.managed_network))
    })
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct PendingKey {
    turn: Uuid,
    host: String,
    protocol: &'static str,
    port: u16,
}
type PendingMap = Mutex<HashMap<PendingKey, Arc<watch::Sender<Option<bool>>>>>;

struct ApprovalScope {
    origin: QualifiedExecAuthority,
    origin_policy: TaskExecutionPolicy,
    environment: String,
    execution: String,
    run_id: Uuid,
    stop: watch::Receiver<bool>,
    route_deadline: Option<Instant>,
    snapshots: Weak<PermissionSnapshots>,
    current: Weak<Mutex<Option<Weak<ApprovalTurn>>>>,
    pending: PendingMap,
}

struct PendingOwner<'a> {
    pending: &'a PendingMap,
    key: PendingKey,
    result: Arc<watch::Sender<Option<bool>>>,
    allowed: bool,
}
impl Drop for PendingOwner<'_> {
    fn drop(&mut self) {
        // Resolve waiters even when the originating request was disconnected
        // or the policy future was dropped by transport revocation.
        // Remove before publishing: a *later* attempt must not observe
        // an already-authorized response through the pending map.
        if let Ok(mut map) = self.pending.lock() {
            if map
                .get(&self.key)
                .is_some_and(|value| Arc::ptr_eq(value, &self.result))
            {
                map.remove(&self.key);
            }
        }
        self.result.send_replace(Some(self.allowed));
    }
}

impl ApprovalScope {
    fn active_turn(&self) -> Option<Arc<ApprovalTurn>> {
        let current = self.current.upgrade()?;
        let turn = current.lock().ok()?.as_ref()?.upgrade()?;
        if !self.valid(&turn) {
            return None;
        }
        Some(turn)
    }

    fn valid(&self, turn: &ApprovalTurn) -> bool {
        if *self.stop.borrow()
            || self
                .route_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
            || !turn.active.load(Ordering::Acquire)
            || turn.policy.approval == ApprovalPolicy::Never
            || turn.policy != self.origin_policy
            || turn.authority.session_id != self.origin.session_id
            || !Arc::ptr_eq(
                &turn.authority.managed_network,
                &self.origin.managed_network,
            )
            || (turn.authority != self.origin
                && !turn.retained.iter().any(|(owner, run_id)| {
                    *run_id == self.run_id
                        && owner.task_id == self.origin.task_id
                        && owner.turn_id == self.origin.turn_id
                        && owner.generation == self.origin.generation
                }))
        {
            return false;
        }
        let Some(snapshots) = self.snapshots.upgrade() else {
            return false;
        };
        snapshots.lock().is_ok_and(|snapshots| {
            authority_is_live(&snapshots, &self.origin, self.origin_policy)
                && authority_is_live(&snapshots, &turn.authority, turn.policy)
        })
    }

    fn request_live(
        &self,
        request: &NetworkPolicyRequest,
        turn: &ApprovalTurn,
        deadline: Instant,
    ) -> bool {
        Instant::now() < deadline
            && request
                .disconnect
                .as_ref()
                .is_none_or(|d| d.elapsed().is_none())
            && request
                .cancellation
                .as_ref()
                .is_none_or(|c| c.reason().is_none())
            && self.valid(turn)
    }

    async fn decide(self: Arc<Self>, request: NetworkPolicyRequest) -> NetworkDecision {
        let denied = || NetworkDecision::deny("not_allowed");
        if request.environment_id.as_deref() != Some(self.environment.as_str())
            || request.execution_id.as_deref() != Some(self.execution.as_str())
            || request.protocol == NetworkProtocol::Socks5Udp
            || self.execution.is_empty()
            || self.execution.len() > 256
            || self.execution.chars().any(char::is_control)
            || request.port == 0
        {
            return denied();
        }
        let Some(turn) = self.active_turn() else {
            return denied();
        };
        let host = rejentt_network_proxy::normalize_host(&request.host);
        if host.is_empty() || host.len() > 253 || host.chars().any(char::is_control) {
            return denied();
        }
        let key = PendingKey {
            turn: turn.id,
            host: host.clone(),
            protocol: request.protocol.as_policy_protocol(),
            port: request.port,
        };
        let deadline = self
            .route_deadline
            .map_or(Instant::now() + APPROVAL_LIFETIME, |limit| {
                limit.min(Instant::now() + APPROVAL_LIFETIME)
            });
        let (pending, leader) = {
            let Ok(mut pending) = self.pending.lock() else {
                return denied();
            };
            if let Some(existing) = pending.get(&key) {
                (Arc::clone(existing), false)
            } else {
                if pending.len() >= MAX_PENDING {
                    return denied();
                }
                let (result, _) = watch::channel(None);
                let result = Arc::new(result);
                pending.insert(key.clone(), Arc::clone(&result));
                (result, true)
            }
        };
        if leader {
            let mut owner = PendingOwner {
                pending: &self.pending,
                key,
                result: pending,
                allowed: false,
            };
            let (reply, mut response) = oneshot::channel();
            let protocol = match request.protocol {
                NetworkProtocol::Http => NetworkApprovalProtocol::Http,
                NetworkProtocol::HttpsConnect => NetworkApprovalProtocol::HttpsConnect,
                NetworkProtocol::Socks5Tcp => NetworkApprovalProtocol::Socks5Tcp,
                NetworkProtocol::Socks5Udp => return denied(),
            };
            let live_scope = Arc::downgrade(&self);
            let live_turn = Arc::downgrade(&turn);
            let live_request = request.clone();
            let pending =
                PendingNetworkApproval::from_trusted_attempt(
                    NetworkApprovalView {
                        identity: NetworkApprovalIdentity {
                            session_id: turn.authority.session_id,
                            current_task: turn.authority.task_id,
                            current_turn: turn.authority.turn_id,
                            origin_task: self.origin.task_id,
                            origin_turn: self.origin.turn_id,
                            run_id: self.run_id,
                            request_id: Uuid::new_v4(),
                        },
                        execution_id: self.execution.clone(),
                        host,
                        protocol,
                        port: request.port,
                        deadline,
                    },
                    reply,
                    move || {
                        live_scope.upgrade().zip(live_turn.upgrade()).is_some_and(
                            |(scope, turn)| scope.request_live(&live_request, &turn, deadline),
                        )
                    },
                );
            if !self.request_live(&request, &turn, deadline)
                || turn.requests.try_send(pending).is_err()
            {
                return denied();
            }
            loop {
                if !self.request_live(&request, &turn, deadline) {
                    return denied();
                }
                tokio::select! {
                    result = &mut response => {
                        owner.allowed = matches!(result, Ok(true)) && self.request_live(&request, &turn, deadline);
                        return if owner.allowed { NetworkDecision::Allow } else { denied() };
                    }
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        } else {
            let mut result = pending.subscribe();
            loop {
                if !self.request_live(&request, &turn, deadline) {
                    return denied();
                }
                let decision = *result.borrow_and_update();
                if let Some(allowed) = decision {
                    return if allowed {
                        NetworkDecision::Allow
                    } else {
                        denied()
                    };
                }
                tokio::select! {
                    changed = result.changed() => if changed.is_err() { return denied(); },
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        }
    }
}

// The only linked cross-binary qualification producer. It exercises the real
// TaskSession owner policy, registration, scope and bounded one-shot without
// consuming a process authorization or opening any proxy/native socket.
#[cfg(feature = "explicit-proxy-host-fixture")]
pub(crate) struct CoreApprovalProbe {
    context: (Uuid, Uuid, Uuid),
    run_id: Uuid,
    execution: String,
    registration: Option<ApprovalRegistration>,
    stop: watch::Sender<bool>,
    worker: Option<std::thread::JoinHandle<std::io::Result<bool>>>,
    _session: TaskSession,
    _workspace: tempfile::TempDir,
    _owner: tempfile::TempDir,
}

#[cfg(feature = "explicit-proxy-host-fixture")]
impl CoreApprovalProbe {
    pub(crate) fn start() -> std::io::Result<Self> {
        use crate::core::task::{TaskState, TurnState};
        use std::io::{self, Write};
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let workspace = tempfile::Builder::new()
            .prefix("rejentt-linked-approval-workspace-")
            .tempdir()?;
        let owner = tempfile::Builder::new()
            .prefix("rejentt-linked-approval-owner-")
            .tempdir()?;
        std::fs::set_permissions(owner.path(), std::fs::Permissions::from_mode(0o700))?;
        let config = owner.path().join("config.toml");
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&config)?
            .write_all(b"[features.network_proxy]\nenabled = true\ndomains = { 'blocked.invalid' = 'deny' }\n")?;
        let mut session =
            TaskSession::new_in_workspace(workspace.path()).map_err(io::Error::other)?;
        let task_id = session
            .create_task("controlled linked approval qualification")
            .id();
        let task = session
            .get_task_mut(task_id)
            .ok_or_else(|| io::Error::other("controlled task unavailable"))?;
        task.transition(TaskState::Running)
            .map_err(|_| io::Error::other("controlled task not running"))?;
        let turn_id = task
            .create_turn()
            .map_err(|_| io::Error::other("controlled turn unavailable"))?;
        task.transition_turn(turn_id, TurnState::Running)
            .map_err(|_| io::Error::other("controlled turn not running"))?;
        let policy = TaskExecutionPolicy::default();
        session
            .set_task_qualified_network_policy_from_owner_settings(task_id, policy, &config)
            .map_err(io::Error::other)?;
        let (authority, _) = session
            .task_qualified_network_rules(task_id, turn_id)
            .ok_or_else(|| io::Error::other("controlled authority unavailable"))?;
        let context = (authority.session_id, authority.task_id, authority.turn_id);

        // Prove the linked qualification cannot use the ordinary native
        // authorization path. Even the denial probe names a nonexistent file;
        // it cannot execute a program if a separate guard were to regress.
        let inert = crate::tools::process::HostProcessRequest::new_direct_argv(
            workspace
                .path()
                .join("never-created-executable")
                .display()
                .to_string(),
            Vec::new(),
            Some(workspace.path().display().to_string()),
        )
        .map_err(io::Error::other)?;
        if session.authorize_exec_command_once(
            task_id,
            turn_id,
            inert.clone(),
            false,
            Duration::from_secs(5),
        ) != Err("managed network authorization is stale, missing, or attempts a bypass")
        {
            return Err(io::Error::other(
                "ordinary authorization did not reject managed metadata exactly",
            ));
        }
        let denied = session
            .run_exec_command(task_id, turn_id, &inert)
            .map_err(io::Error::other)?;
        if denied.outcome != crate::ProcessOutcome::Denied
            || denied.session_id.is_some()
            || denied.sandbox_evidence.is_some()
            || !denied.cleanup_confirmed
            || denied.recovery_hold
            || session.process_sessions.has_unsettled()
        {
            return Err(io::Error::other(
                "controlled managed execution was not denied before native effects",
            ));
        }

        let registration = session
            .register_qualified_network_approval(&authority)
            .map_err(io::Error::other)?;
        let run_id = Uuid::new_v4();
        let execution = format!("{task_id}:{turn_id}:{}:{run_id}", authority.generation);
        let (stop, receiver) = watch::channel(false);
        let decider = session.qualified_network_approval_factory(authority, policy)(
            task_id.to_string(),
            execution.clone(),
            run_id,
            receiver,
            Some(Instant::now() + Duration::from_secs(10)),
        );
        let mut request =
            NetworkPolicyRequest::new(rejentt_network_proxy::NetworkPolicyRequestArgs {
                protocol: NetworkProtocol::HttpsConnect,
                host: "example.invalid".into(),
                port: 443,
                environment_id: Some(task_id.to_string()),
                client_addr: None,
                method: Some("CONNECT".into()),
                command: None,
                exec_policy_hint: None,
            });
        request.execution_id = Some(execution.clone());
        let worker = std::thread::Builder::new()
            .name("rejentt-linked-approval-probe".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()?;
                Ok(matches!(
                    runtime.block_on(decider.decide(request)),
                    NetworkDecision::Allow
                ))
            })?;
        Ok(Self {
            context,
            run_id,
            execution,
            registration: Some(registration),
            stop,
            worker: Some(worker),
            _session: session,
            _workspace: workspace,
            _owner: owner,
        })
    }

    pub(crate) fn context(&self) -> (Uuid, Uuid, Uuid) {
        self.context
    }

    pub(crate) fn take_pending(&mut self) -> std::io::Result<PendingNetworkApproval> {
        use std::io;
        let deadline = Instant::now() + Duration::from_secs(5);
        let registration = self
            .registration
            .as_mut()
            .ok_or_else(|| io::Error::other("controlled registration closed"))?;
        loop {
            match registration.requests.try_recv() {
                Ok(pending) => {
                    let view = pending.view();
                    let id = view.identity;
                    if (id.session_id, id.current_task, id.current_turn) != self.context
                        || (id.origin_task, id.origin_turn) != (self.context.1, self.context.2)
                        || id.run_id != self.run_id
                        || view.execution_id != self.execution
                    {
                        return Err(io::Error::other("controlled Core attribution mismatch"));
                    }
                    return Ok(pending);
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "controlled request queue closed",
                    ))
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    if Instant::now() >= deadline
                        || self
                            .worker
                            .as_ref()
                            .is_none_or(|worker| worker.is_finished())
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "controlled Core request unavailable",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }

    pub(crate) fn finish(mut self) -> std::io::Result<bool> {
        self.worker
            .take()
            .ok_or_else(|| std::io::Error::other("controlled evaluator already finished"))?
            .join()
            .map_err(|_| std::io::Error::other("controlled evaluator failed"))?
    }
}

#[cfg(feature = "explicit-proxy-host-fixture")]
impl Drop for CoreApprovalProbe {
    fn drop(&mut self) {
        self.stop.send_replace(true);
        self.registration.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::task::{TaskState, TurnOutcome, TurnState};
    use rejentt_network_proxy::{
        NetworkPolicyRequestArgs, NetworkRequestCancellation, NetworkRequestCancellationReason,
    };
    use std::future::Future;
    use std::os::unix::fs::PermissionsExt;

    fn fixture() -> (
        TaskSession,
        QualifiedExecAuthority,
        TaskExecutionPolicy,
        crate::test_support::TempDir,
        crate::test_support::TempDir,
    ) {
        let workspace = crate::test_support::TempDir::with_prefix("managed-attempt-workspace-");
        let owner = crate::test_support::TempDir::with_prefix("managed-attempt-owner-");
        std::fs::set_permissions(owner.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = owner.path().join("config.toml");
        std::fs::write(
            &config,
            "[features.network_proxy]\nenabled = true\ndomains = { 'blocked.invalid' = 'deny' }\n",
        )
        .unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
        let task_id = session.create_task("managed request approval").id();
        let task = session.get_task_mut(task_id).unwrap();
        task.transition(TaskState::Running).unwrap();
        let turn_id = task.create_turn().unwrap();
        task.transition_turn(turn_id, TurnState::Running).unwrap();
        let policy = TaskExecutionPolicy::default();
        session
            .set_task_qualified_network_policy_from_owner_settings(task_id, policy, &config)
            .unwrap();
        let (authority, _) = session
            .task_qualified_network_rules(task_id, turn_id)
            .unwrap();
        (session, authority, policy, workspace, owner)
    }

    fn request(
        authority: &QualifiedExecAuthority,
        execution: &str,
        host: &str,
        port: u16,
    ) -> NetworkPolicyRequest {
        let mut request = NetworkPolicyRequest::new(NetworkPolicyRequestArgs {
            protocol: NetworkProtocol::HttpsConnect,
            host: host.to_owned(),
            port,
            environment_id: Some(authority.task_id.to_string()),
            client_addr: None,
            method: None,
            command: None,
            exec_policy_hint: None,
        });
        request.execution_id = Some(execution.to_owned());
        request
    }

    fn decider(
        session: &TaskSession,
        authority: &QualifiedExecAuthority,
        policy: TaskExecutionPolicy,
        execution: &str,
        stop: watch::Receiver<bool>,
        deadline: Option<Instant>,
    ) -> Arc<dyn NetworkPolicyDecider> {
        session.qualified_network_approval_factory(authority.clone(), policy)(
            authority.task_id.to_string(),
            execution.to_owned(),
            Uuid::new_v4(),
            stop,
            deadline,
        )
    }

    async fn attempt(registration: &mut ApprovalRegistration) -> PendingNetworkApproval {
        tokio::time::timeout(Duration::from_secs(2), registration.requests.recv())
            .await
            .unwrap()
            .unwrap()
    }

    fn respond(
        prompt: PendingNetworkApproval,
        approved: bool,
    ) -> Result<(), crate::contracts::network_approval::NetworkApprovalResponseError> {
        let identity = prompt.view().identity;
        prompt.respond(identity, approved)
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum TerminalAnswer {
        Approve,
        DenyAfterPretypedYes,
        WrongRequestChallenge,
        Cancel,
        Disconnect,
        Expire,
        WrongTurn,
        RawTerminal,
    }

    /// Actual private PTY and bounded terminal I/O. No connected/user terminal
    /// or network endpoint is touched by this controlled qualification.
    fn approval_terminal() -> (std::fs::File, std::fs::File) {
        use std::os::fd::FromRawFd;
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: descriptor outputs point to valid integers; default PTY
        // termios and window size are chosen by the kernel.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        for fd in [master, slave] {
            // SAFETY: these are freshly allocated, fixture-owned descriptors.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            assert!(flags >= 0);
            // SAFETY: set nonblocking only on this disposable PTY description.
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) },
                0
            );
        }
        // SAFETY: successful openpty returned two individually owned FDs.
        unsafe {
            (
                std::fs::File::from_raw_fd(master),
                std::fs::File::from_raw_fd(slave),
            )
        }
    }

    fn terminal_settings(terminal: &std::fs::File) -> libc::termios {
        use std::os::fd::AsRawFd;
        let mut settings = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: tcgetattr initializes the output structure on success.
        assert_eq!(
            unsafe { libc::tcgetattr(terminal.as_raw_fd(), settings.as_mut_ptr()) },
            0
        );
        // SAFETY: the successful call above initialized every required field.
        unsafe { settings.assume_init() }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn qualified_attempt_uses_the_cli_terminal_owner_and_exact_one_shot_reply() {
        use crate::cli::{NetworkApprovalHostTurn, OfflinePermissionPrompter};
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;

        for answer in [
            TerminalAnswer::Approve,
            TerminalAnswer::DenyAfterPretypedYes,
            TerminalAnswer::WrongRequestChallenge,
            TerminalAnswer::Cancel,
            TerminalAnswer::Disconnect,
            TerminalAnswer::Expire,
            TerminalAnswer::WrongTurn,
            TerminalAnswer::RawTerminal,
        ] {
            let (session, authority, policy, _workspace, _owner) = fixture();
            let (_stop, stop_rx) = watch::channel(false);
            let deadline =
                (answer == TerminalAnswer::Expire).then(|| Instant::now() + Duration::from_secs(2));
            let evaluator = decider(
                &session,
                &authority,
                policy,
                "terminal-fixture",
                stop_rx,
                deadline,
            );
            let mut registration = session
                .register_qualified_network_approval(&authority)
                .unwrap();
            let future = evaluator.decide(request(
                &authority,
                "terminal-fixture",
                "example.invalid",
                443,
            ));
            tokio::pin!(future);
            assert!(
                std::future::poll_fn(|cx| std::task::Poll::Ready(
                    future.as_mut().poll(cx).is_pending()
                ))
                .await
            );
            let pending = attempt(&mut registration).await;
            let identity = pending.view().identity;
            let expected = NetworkApprovalHostTurn {
                session_id: session.id(),
                task_id: authority.task_id,
                turn_id: if answer == TerminalAnswer::WrongTurn {
                    Uuid::new_v4()
                } else {
                    authority.turn_id
                },
            };
            let cancellation = session.task_cancellation_flag(authority.task_id).unwrap();
            let (mut master, mut terminal) = approval_terminal();
            if answer == TerminalAnswer::RawTerminal {
                let mut settings = terminal_settings(&terminal);
                settings.c_lflag &= !libc::ICANON;
                // SAFETY: change only the disposable test slave, never the host tty.
                assert_eq!(
                    unsafe { libc::tcsetattr(terminal.as_raw_fd(), libc::TCSANOW, &settings) },
                    0
                );
            }
            let before = terminal_settings(&terminal);
            if answer == TerminalAnswer::DenyAfterPretypedYes {
                // An already queued answer must not approve a future prompt.
                master
                    .write_all(format!("yes {}\n", identity.request_id).as_bytes())
                    .unwrap();
            }
            let mut prompter = OfflinePermissionPrompter::new(true);
            if matches!(
                answer,
                TerminalAnswer::WrongTurn | TerminalAnswer::RawTerminal
            ) {
                let result = prompter.confirm_qualified_network_with_terminal(
                    &mut terminal,
                    expected,
                    pending,
                    &cancellation,
                );
                assert!(result.is_err(), "{answer:?}");
                let mut unexpected = [0_u8; 256];
                assert!(
                    matches!(master.read(&mut unexpected), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
                );
                assert_eq!(terminal_settings(&terminal).c_lflag, before.c_lflag);
            } else {
                let host_cancel = Arc::clone(&cancellation);
                let worker = std::thread::spawn(move || {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let mut transcript = Vec::new();
                    let mut bytes = [0_u8; 1024];
                    let prompt = format!(
                        "Type yes {} to approve this attempt only: ",
                        identity.request_id
                    );
                    while !String::from_utf8_lossy(&transcript).contains(&prompt) {
                        assert!(
                            Instant::now() < deadline,
                            "terminal did not display the typed prompt"
                        );
                        match master.read(&mut bytes) {
                            Ok(0) => panic!("terminal disconnected before prompt"),
                            Ok(count) => transcript.extend_from_slice(&bytes[..count]),
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(5))
                            }
                            Err(error) => panic!("read terminal prompt: {error}"),
                        }
                    }
                    match answer {
                        TerminalAnswer::Approve => master
                            .write_all(format!("yes {}\n", identity.request_id).as_bytes())
                            .unwrap(),
                        TerminalAnswer::DenyAfterPretypedYes => master.write_all(b"no\n").unwrap(),
                        TerminalAnswer::WrongRequestChallenge => master
                            .write_all(format!("yes {}\n", Uuid::new_v4()).as_bytes())
                            .unwrap(),
                        TerminalAnswer::Cancel => {
                            host_cancel.store(true, Ordering::SeqCst);
                            master
                                .write_all(format!("yes {}\n", identity.request_id).as_bytes())
                                .unwrap();
                        }
                        TerminalAnswer::Expire => std::thread::sleep(Duration::from_millis(2200)),
                        TerminalAnswer::Disconnect => {
                            drop(master);
                            return (transcript, None);
                        }
                        _ => unreachable!("worker only owns displayed prompts"),
                    }
                    (transcript, Some(master))
                });
                let response = prompter.confirm_qualified_network_with_terminal(
                    &mut terminal,
                    expected,
                    pending,
                    &cancellation,
                );
                let (transcript, master) = worker.join().unwrap();
                let text = String::from_utf8_lossy(&transcript);
                assert!(
                    text.contains("HTTPS CONNECT example.invalid:443"),
                    "missing exact destination"
                );
                assert!(
                    text.contains(&identity.session_id.to_string()),
                    "missing exact session identity"
                );
                assert!(
                    text.contains(&identity.current_task.to_string()),
                    "missing exact current task identity"
                );
                assert!(
                    text.contains(&identity.current_turn.to_string()),
                    "missing exact current turn identity"
                );
                assert!(
                    text.contains(&identity.origin_task.to_string()),
                    "missing exact origin task identity"
                );
                assert!(
                    text.contains(&identity.origin_turn.to_string()),
                    "missing exact origin turn identity"
                );
                assert!(
                    text.contains(&identity.run_id.to_string()),
                    "missing exact run identity"
                );
                assert!(
                    text.contains(&identity.request_id.to_string()),
                    "missing exact request identity"
                );
                assert!(text.contains("does not change the network policy"));
                match answer {
                    TerminalAnswer::Approve => assert!(response.unwrap()),
                    TerminalAnswer::DenyAfterPretypedYes
                    | TerminalAnswer::WrongRequestChallenge => assert!(!response.unwrap()),
                    TerminalAnswer::Cancel => {
                        assert!(response.is_err(), "cancelled reply cannot approve")
                    }
                    TerminalAnswer::Disconnect => {
                        assert!(response.is_err(), "disconnected terminal cannot approve")
                    }
                    TerminalAnswer::Expire => {
                        assert_eq!(response.unwrap_err().kind(), std::io::ErrorKind::TimedOut)
                    }
                    _ => unreachable!(),
                }
                if master.is_some() {
                    let after = terminal_settings(&terminal);
                    assert_eq!(
                        (after.c_iflag, after.c_oflag, after.c_cflag, after.c_lflag),
                        (
                            before.c_iflag,
                            before.c_oflag,
                            before.c_cflag,
                            before.c_lflag
                        )
                    );
                    // SAFETY: inspect descriptor flags; the adapter never mutates them.
                    assert_ne!(
                        unsafe { libc::fcntl(terminal.as_raw_fd(), libc::F_GETFL) }
                            & libc::O_NONBLOCK,
                        0
                    );
                }
            }
            let result = future.await;
            assert_eq!(
                matches!(result, NetworkDecision::Allow),
                answer == TerminalAnswer::Approve,
                "{answer:?}: {result:?}"
            );
            assert!(
                registration.requests.try_recv().is_err(),
                "no replayed approval"
            );
        }
    }

    #[cfg(feature = "linked-managed-runtime-qualification")]
    #[tokio::test(flavor = "current_thread")]
    async fn common_owner_pump_denies_wrong_cancelled_disconnected_and_stale_attempts() {
        use crate::cli::NetworkApprovalOwnerPump;
        use std::cell::Cell;
        use std::ops::ControlFlow;

        for mode in ["allow", "wrong", "disconnect", "cancel", "stale"] {
            let (session, authority, policy, _workspace, _owner) = fixture();
            let (_stop, stop_rx) = watch::channel(false);
            let evaluator = decider(&session, &authority, policy, "owner-pump", stop_rx, None);
            let caller = std::thread::current().id();
            let calls = Cell::new(0);
            let mut handler =
                |_,
                 pending: crate::contracts::network_approval::PendingNetworkApproval,
                 _: &AtomicBool| {
                    assert_eq!(std::thread::current().id(), caller);
                    calls.set(calls.get() + 1);
                    let identity = pending.view().identity;
                    assert_eq!(
                        (identity.current_task, identity.current_turn),
                        (authority.task_id, authority.turn_id)
                    );
                    match mode {
                        "allow" => pending
                            .respond(identity, true)
                            .map_err(|_| std::io::Error::other("reply failed")),
                        "wrong" => {
                            let mut wrong = identity;
                            wrong.request_id = Uuid::new_v4();
                            pending
                                .respond(wrong, true)
                                .map_err(|_| std::io::Error::other("wrong reply"))
                        }
                        "disconnect" => Err(std::io::Error::other("host disconnected")),
                        _ => panic!("revoked or cancelled host must not be called"),
                    }
                };
            let pump = NetworkApprovalOwnerPump::new(&mut handler);
            let mut guard = Some(
                pump.begin_turn(&session, authority.task_id, authority.turn_id)
                    .unwrap(),
            );
            assert!(pump
                .begin_turn(&session, authority.task_id, authority.turn_id)
                .is_err());
            let future =
                evaluator.decide(request(&authority, "owner-pump", "example.invalid", 443));
            tokio::pin!(future);
            assert!(
                std::future::poll_fn(|cx| std::task::Poll::Ready(
                    future.as_mut().poll(cx).is_pending()
                ))
                .await
            );
            if mode == "cancel" {
                session
                    .task_cancellation_flag(authority.task_id)
                    .unwrap()
                    .store(true, Ordering::SeqCst);
                assert_eq!(pump.poll(), ControlFlow::Break(()));
                guard.take();
            } else if mode == "stale" {
                guard.take();
                assert_eq!(pump.poll(), ControlFlow::Continue(()));
            } else {
                assert_eq!(
                    pump.poll(),
                    if mode == "allow" {
                        ControlFlow::Continue(())
                    } else {
                        ControlFlow::Break(())
                    }
                );
            }
            let result = tokio::time::timeout(Duration::from_secs(2), future)
                .await
                .unwrap();
            // Keep approval registration live until the evaluator actually observes the reply.
            assert_eq!(
                matches!(result, NetworkDecision::Allow),
                mode == "allow",
                "{mode}: {result:?}"
            );
            drop(guard);
            assert_eq!(
                calls.get(),
                usize::from(matches!(mode, "allow" | "wrong" | "disconnect"))
            );
        }
    }

    #[cfg(feature = "linked-managed-runtime-qualification")]
    #[tokio::test(flavor = "current_thread")]
    async fn common_owner_pump_uses_actual_cli_pty_and_exact_typed_reply() {
        use crate::cli::{NetworkApprovalOwnerPump, OfflinePermissionPrompter};
        use std::io::{Read, Write};
        use std::ops::ControlFlow;

        for mode in ["allow", "wrong", "cancel", "disconnect"] {
            let (session, authority, policy, _workspace, _owner) = fixture();
            let (_stop, stop_rx) = watch::channel(false);
            let evaluator = decider(&session, &authority, policy, "owner-pty", stop_rx, None);
            let (master, mut terminal) = approval_terminal();
            let mut master = Some(master);
            let cancellation = session.task_cancellation_flag(authority.task_id).unwrap();
            let before = terminal_settings(&terminal);
            let caller = std::thread::current().id();
            let mut prompter = OfflinePermissionPrompter::new(true);
            let mut handler = |context, pending: PendingNetworkApproval, cancelled: &AtomicBool| {
                assert_eq!(std::thread::current().id(), caller);
                let identity = pending.view().identity;
                let mut input_master = master.take().unwrap();
                let host_cancel = Arc::clone(&cancellation);
                let input = std::thread::spawn(move || {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let mut transcript = Vec::new();
                    let mut bytes = [0_u8; 1024];
                    let prompt = format!(
                        "Type yes {} to approve this attempt only: ",
                        identity.request_id
                    );
                    while !String::from_utf8_lossy(&transcript).contains(&prompt) {
                        assert!(
                            Instant::now() < deadline,
                            "PTY did not display the exact typed request"
                        );
                        match input_master.read(&mut bytes) {
                            Ok(0) => panic!("PTY closed before prompt"),
                            Ok(count) => transcript.extend_from_slice(&bytes[..count]),
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(5))
                            }
                            Err(error) => panic!("PTY read failed: {error}"),
                        }
                    }
                    assert!(String::from_utf8_lossy(&transcript).contains("example.invalid"));
                    match mode {
                        "allow" => input_master
                            .write_all(format!("yes {}\n", identity.request_id).as_bytes())
                            .unwrap(),
                        "wrong" => input_master
                            .write_all(format!("yes {}\n", Uuid::new_v4()).as_bytes())
                            .unwrap(),
                        "cancel" => {
                            host_cancel.store(true, Ordering::SeqCst);
                            input_master
                                .write_all(format!("yes {}\n", identity.request_id).as_bytes())
                                .unwrap();
                        }
                        "disconnect" => return None,
                        _ => unreachable!(),
                    }
                    // Preserve the disposable PTY master until the actual
                    // terminal handler has finished reading/validating.
                    Some(input_master)
                });
                let response = prompter.confirm_qualified_network_with_terminal(
                    &mut terminal,
                    context,
                    pending,
                    cancelled,
                );
                master = input.join().unwrap();
                if mode != "disconnect" {
                    let after = terminal_settings(&terminal);
                    assert_eq!(
                        (
                            before.c_iflag,
                            before.c_oflag,
                            before.c_cflag,
                            before.c_lflag
                        ),
                        (after.c_iflag, after.c_oflag, after.c_cflag, after.c_lflag)
                    );
                }
                response.map(|_| ())
            };
            let pump = NetworkApprovalOwnerPump::new(&mut handler);
            let guard = pump
                .begin_turn(&session, authority.task_id, authority.turn_id)
                .unwrap();
            let future = evaluator.decide(request(&authority, "owner-pty", "example.invalid", 443));
            tokio::pin!(future);
            assert!(
                std::future::poll_fn(|cx| std::task::Poll::Ready(
                    future.as_mut().poll(cx).is_pending()
                ))
                .await
            );
            let flow = pump.poll();
            assert_eq!(
                flow,
                if matches!(mode, "allow" | "wrong") {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(())
                },
                "{mode}"
            );
            let result = tokio::time::timeout(Duration::from_secs(2), future)
                .await
                .unwrap();
            assert_eq!(
                matches!(result, NetworkDecision::Allow),
                mode == "allow",
                "{mode}: {result:?}"
            );
            drop(guard);
        }
    }

    #[tokio::test]
    async fn qualified_attempt_approval_deduplicates_only_inflight_exact_execution() {
        let (session, authority, policy, _workspace, _owner) = fixture();
        let (_stop, stop_rx) = watch::channel(false);
        let first = decider(&session, &authority, policy, "first", stop_rx.clone(), None);
        let second = decider(&session, &authority, policy, "second", stop_rx, None);
        let req = request(&authority, "first", "example.invalid", 443);
        // No active host turn is not an implied approval.
        assert!(!matches!(
            first.decide(req.clone()).await,
            NetworkDecision::Allow
        ));
        let mut registration = session
            .register_qualified_network_approval(&authority)
            .unwrap();
        assert!(session
            .register_qualified_network_approval(&authority)
            .is_err());
        let first_future = first.decide(req.clone());
        let duplicate = first.decide(req.clone());
        tokio::pin!(first_future, duplicate);
        // Deterministically poll both requests pending before replying; no
        // sleeps or scheduler-dependent inference of coalescing.
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(
                first_future.as_mut().poll(cx).is_pending()
                    && duplicate.as_mut().poll(cx).is_pending()
            ))
            .await
        );
        let prompt = attempt(&mut registration).await;
        assert_eq!(
            (
                prompt.view().identity.current_task,
                prompt.view().identity.current_turn
            ),
            (authority.task_id, authority.turn_id)
        );
        assert_eq!(
            (
                prompt.view().identity.origin_task,
                prompt.view().identity.origin_turn
            ),
            (authority.task_id, authority.turn_id)
        );
        assert_eq!(
            (
                prompt.view().execution_id.as_str(),
                prompt.view().host.as_str(),
                prompt.view().protocol,
                prompt.view().port
            ),
            (
                "first",
                "example.invalid",
                NetworkApprovalProtocol::HttpsConnect,
                443
            )
        );
        assert!(prompt.view().deadline > Instant::now());
        assert!(registration.requests.try_recv().is_err());
        respond(prompt, true).unwrap();
        assert_eq!(first_future.await, NetworkDecision::Allow);
        assert_eq!(duplicate.await, NetworkDecision::Allow);
        // A subsequent same-destination attempt, different execution or
        // port has no reusable result. Only an exact fresh response applies.
        for (owner, request) in [
            (&first, req.clone()),
            (
                &second,
                request(&authority, "second", "example.invalid", 443),
            ),
            (
                &first,
                request(&authority, "first", "example.invalid", 8443),
            ),
        ] {
            let future = owner.decide(request);
            tokio::pin!(future);
            assert!(
                std::future::poll_fn(|cx| std::task::Poll::Ready(
                    future.as_mut().poll(cx).is_pending()
                ))
                .await
            );
            let prompt = attempt(&mut registration).await;
            respond(prompt, false).unwrap();
            assert!(!matches!(future.await, NetworkDecision::Allow));
        }
        let wrong = request(&authority, "foreign", "example.invalid", 443);
        assert!(!matches!(first.decide(wrong).await, NetworkDecision::Allow));
        assert!(registration.requests.try_recv().is_err());
    }

    #[tokio::test]
    async fn typed_response_cannot_replay_a_prior_attempt_for_same_destination() {
        let (session, authority, policy, _workspace, _owner) = fixture();
        let (_stop, stop_rx) = watch::channel(false);
        let endpoint = decider(&session, &authority, policy, "owned", stop_rx, None);
        let mut registration = session
            .register_qualified_network_approval(&authority)
            .unwrap();
        let req = request(&authority, "owned", "example.invalid", 443);
        let first = endpoint.decide(req.clone());
        tokio::pin!(first);
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(first.as_mut().poll(cx).is_pending()))
                .await
        );
        let first_prompt = attempt(&mut registration).await;
        let old_identity = first_prompt.view().identity;
        assert_eq!(old_identity.session_id, authority.session_id);
        first_prompt.respond(old_identity, true).unwrap();
        assert_eq!(first.await, NetworkDecision::Allow);

        let later = endpoint.decide(req);
        tokio::pin!(later);
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(later.as_mut().poll(cx).is_pending()))
                .await
        );
        let later_prompt = attempt(&mut registration).await;
        assert_ne!(
            later_prompt.view().identity.request_id,
            old_identity.request_id
        );
        assert_eq!(
            later_prompt.respond(old_identity, true),
            Err(crate::contracts::network_approval::NetworkApprovalResponseError::WrongRequest)
        );
        assert!(!matches!(later.await, NetworkDecision::Allow));
    }

    #[tokio::test]
    async fn typed_host_queue_saturation_denies_and_does_not_block_proxy_worker() {
        let (session, authority, policy, _workspace, _owner) = fixture();
        let (_stop, stop_rx) = watch::channel(false);
        let endpoint = decider(&session, &authority, policy, "owned", stop_rx.clone(), None);
        let overflow = decider(&session, &authority, policy, "overflow", stop_rx, None);
        let registration = session
            .register_qualified_network_approval(&authority)
            .unwrap();
        let mut pending = Vec::new();
        for index in 0..MAX_PENDING {
            let mut future = Box::pin(endpoint.decide(request(
                &authority,
                "owned",
                &format!("fixture-{index}.invalid"),
                443,
            )));
            assert!(
                std::future::poll_fn(|cx| std::task::Poll::Ready(
                    future.as_mut().poll(cx).is_pending()
                ))
                .await
            );
            pending.push(future);
        }
        // Distinct execution has a fresh local pending map; only the shared
        // host queue is full. It must deny immediately, not await capacity.
        let result = tokio::time::timeout(
            Duration::from_millis(100),
            overflow.decide(request(&authority, "overflow", "overflow.invalid", 443)),
        )
        .await
        .unwrap();
        assert!(!matches!(result, NetworkDecision::Allow));
        drop(registration);
        for attempt in pending {
            assert!(!matches!(attempt.await, NetworkDecision::Allow));
        }
    }

    #[tokio::test]
    async fn qualified_attempt_approval_revokes_on_turn_close_and_route_stop() {
        let (mut session, authority, policy, _workspace, _owner) = fixture();
        let (stop, stop_rx) = watch::channel(false);
        let endpoint = decider(&session, &authority, policy, "owned", stop_rx.clone(), None);
        let mut registration = session
            .register_qualified_network_approval(&authority)
            .unwrap();
        let request = request(&authority, "owned", "example.invalid", 443);
        let first = endpoint.decide(request.clone());
        tokio::pin!(first);
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(first.as_mut().poll(cx).is_pending()))
                .await
        );
        let prompt = attempt(&mut registration).await;
        stop.send_replace(true);
        let _ = respond(prompt, true);
        assert!(!matches!(first.await, NetworkDecision::Allow));
        let (_stop, stop_rx) = watch::channel(false);
        let endpoint = decider(&session, &authority, policy, "owned", stop_rx, None);
        let second = endpoint.decide(request.clone());
        tokio::pin!(second);
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(
                second.as_mut().poll(cx).is_pending()
            ))
            .await
        );
        let prompt = attempt(&mut registration).await;
        // Actual TaskSession lifecycle completion expires the host review
        // endpoint and late replies cannot authorize another request.
        session
            .complete_turn(
                authority.task_id,
                authority.turn_id,
                TurnOutcome::Success {
                    result: "completed".into(),
                },
            )
            .unwrap();
        let _ = respond(prompt, true);
        assert!(!matches!(second.await, NetworkDecision::Allow));
        assert!(!matches!(
            endpoint.decide(request).await,
            NetworkDecision::Allow
        ));
    }
    #[tokio::test]
    async fn qualified_attempt_approval_withdrawal_and_policy_generation_fail_closed() {
        let (session, authority, policy, _workspace, owner) = fixture();
        let (_stop, stop_rx) = watch::channel(false);
        let endpoint = decider(&session, &authority, policy, "owned", stop_rx.clone(), None);
        let mut registration = session
            .register_qualified_network_approval(&authority)
            .unwrap();
        let mut req = request(&authority, "owned", "example.invalid", 443);
        let cancellation = NetworkRequestCancellation::default();
        req.cancellation = Some(cancellation.clone());
        let future = endpoint.decide(req);
        tokio::pin!(future);
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(
                future.as_mut().poll(cx).is_pending()
            ))
            .await
        );
        let prompt = attempt(&mut registration).await;
        cancellation.record(NetworkRequestCancellationReason::ConnectionClosed);
        let _ = respond(prompt, true);
        assert!(!matches!(future.await, NetworkDecision::Allow));
        let expired = decider(
            &session,
            &authority,
            policy,
            "expired",
            stop_rx,
            Some(Instant::now()),
        );
        assert!(!matches!(
            expired
                .decide(request(&authority, "expired", "example.invalid", 443))
                .await,
            NetworkDecision::Allow
        ));
        assert!(registration.requests.try_recv().is_err());
        let future = endpoint.decide(request(&authority, "owned", "example.invalid", 443));
        tokio::pin!(future);
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(
                future.as_mut().poll(cx).is_pending()
            ))
            .await
        );
        let prompt = attempt(&mut registration).await;
        let never = TaskExecutionPolicy {
            approval: ApprovalPolicy::Never,
            ..policy
        };
        session
            .set_task_qualified_network_policy_from_owner_settings(
                authority.task_id,
                never,
                &owner.path().join("config.toml"),
            )
            .unwrap();
        let _ = respond(prompt, true);
        assert!(!matches!(future.await, NetworkDecision::Allow));
        drop(registration);
        let (current, _) = session
            .task_qualified_network_rules(authority.task_id, authority.turn_id)
            .unwrap();
        assert!(session
            .register_qualified_network_approval(&current)
            .is_err());
    }
    #[tokio::test]
    async fn qualified_attempt_approval_abandoned_owner_denies_all_pending_duplicates() {
        let (session, authority, policy, _workspace, _owner) = fixture();
        let (_stop, stop_rx) = watch::channel(false);
        let endpoint = decider(&session, &authority, policy, "owned", stop_rx, None);
        let mut registration = session
            .register_qualified_network_approval(&authority)
            .unwrap();
        let req = request(&authority, "owned", "example.invalid", 443);
        let mut leader = Box::pin(endpoint.decide(req.clone()));
        let mut duplicate = Box::pin(endpoint.decide(req));
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(
                leader.as_mut().poll(cx).is_pending() && duplicate.as_mut().poll(cx).is_pending()
            ))
            .await
        );
        let prompt = attempt(&mut registration).await;
        drop(leader);
        assert!(respond(prompt, true).is_err());
        assert!(!matches!(duplicate.await, NetworkDecision::Allow));
    }

    #[test]
    #[ignore = "strict actual native Linux per-attempt approval; unavailable hosts must fail"]
    fn real_linux_managed_tasksession_routes_attempt_approval_to_exact_owner() {
        let (session, authority, _policy, workspace, _owner) = fixture();
        let mut registration = session
            .register_qualified_network_approval(&authority)
            .unwrap();
        let task_id = authority.task_id;
        let turn_id = authority.turn_id;
        let done = Arc::new(AtomicBool::new(false));
        let worker_done = Arc::clone(&done);
        let reviewer = std::thread::spawn(move || {
            let mut attempts = 0;
            let deadline = Instant::now() + Duration::from_secs(12);
            while Instant::now() < deadline && !worker_done.load(Ordering::SeqCst) {
                match registration.requests.try_recv() {
                    Ok(prompt) => {
                        assert_eq!(
                            (
                                prompt.view().identity.current_task,
                                prompt.view().identity.current_turn
                            ),
                            (task_id, turn_id)
                        );
                        assert_eq!(
                            (
                                prompt.view().identity.origin_task,
                                prompt.view().identity.origin_turn
                            ),
                            (task_id, turn_id)
                        );
                        assert_eq!(prompt.view().host, "example.invalid");
                        assert_eq!(prompt.view().protocol, NetworkApprovalProtocol::Http);
                        assert_eq!(prompt.view().port, 80);
                        assert!(prompt.view().execution_id.starts_with(&task_id.to_string()));
                        respond(prompt, false).unwrap();
                        attempts += 1;
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
            attempts
        });
        let payload = r#"
import os,socket,urllib.parse
proxy=urllib.parse.urlsplit(os.environ["HTTP_PROXY"])
def status(host):
    with socket.create_connection((proxy.hostname,proxy.port),timeout=3) as conn:
        conn.sendall(f"GET http://{host}:80/ HTTP/1.1\r\nHost: {host}:80\r\nConnection: close\r\n\r\n".encode())
        data=b""
        while True:
            part=conn.recv(4096)
            if not part: break
            data+=part
        return data.split()[1]
assert status("127.0.0.2")==b"403"
assert status("blocked.invalid")==b"403"
assert status("example.invalid")==b"403"
assert status("example.invalid")==b"403"
print("MANAGED_ATTEMPT_DENIAL_OK")
"#;
        let request = crate::tools::process::HostProcessRequest::new_direct_argv(
            "/usr/bin/python3".into(),
            vec!["-c".into(), format!("exec({payload:?})")],
            Some(workspace.path().display().to_string()),
        )
        .unwrap()
        .with_yield_time_ms(10_000);
        session
            .authorize_qualified_exec_command_once(
                task_id,
                turn_id,
                request.clone(),
                Duration::from_secs(30),
                &authority,
            )
            .unwrap();
        let result = session
            .run_exec_command(task_id, turn_id, &request)
            .unwrap();
        done.store(true, Ordering::SeqCst);
        let attempts = reviewer.join().unwrap();
        assert_eq!(
            result.outcome,
            crate::ProcessOutcome::Exited(0),
            "{result:?}"
        );
        assert!(result.stdout.contains("MANAGED_ATTEMPT_DENIAL_OK"));
        assert!(result.cleanup_confirmed && !result.recovery_hold);
        assert_eq!(
            attempts, 2,
            "private destination never prompts; sequential exact attempts require separate reviews"
        );
        assert!(!session.process_sessions.has_unsettled());
    }
    // Separate from the deterministic native denial test. This exact opt-in
    // qualification requires direct public GitHub source access on the native
    // runner. No static allow, alternate host, resolver/dial substitution, TLS
    // bypass, or successful skip on unavailable egress.
    #[test]
    #[ignore = "strict actual native Linux positive owner approval to pinned public source; unavailable egress must fail"]
    fn real_linux_managed_tasksession_approved_pinned_public_source_is_one_shot() {
        let (session, authority, _policy, workspace, _owner) = fixture();
        let mut registration = session
            .register_qualified_network_approval(&authority)
            .unwrap();
        let session_id = authority.session_id;
        let task_id = authority.task_id;
        let turn_id = authority.turn_id;
        let generation = authority.generation;
        let done = Arc::new(AtomicBool::new(false));
        let worker_done = Arc::clone(&done);
        let reviewer = std::thread::spawn(move || {
            let mut requests = std::collections::HashSet::new();
            let mut run_id = None;
            let mut attempts = 0;
            let deadline = Instant::now() + Duration::from_secs(40);
            while Instant::now() < deadline && !worker_done.load(Ordering::SeqCst) {
                match registration.requests.try_recv() {
                    Ok(prompt) => {
                        let view = prompt.view();
                        let identity = view.identity;
                        assert_eq!(identity.session_id, session_id);
                        assert_eq!(
                            (identity.current_task, identity.current_turn),
                            (task_id, turn_id)
                        );
                        assert_eq!(
                            (identity.origin_task, identity.origin_turn),
                            (task_id, turn_id)
                        );
                        assert_eq!(view.host, "raw.githubusercontent.com");
                        assert_eq!(view.protocol, NetworkApprovalProtocol::HttpsConnect);
                        assert_eq!(view.port, 443);
                        assert!(requests.insert(identity.request_id), "duplicate request ID");
                        assert_eq!(
                            view.execution_id,
                            format!("{task_id}:{turn_id}:{generation}:{}", identity.run_id)
                        );
                        assert_eq!(*run_id.get_or_insert(identity.run_id), identity.run_id);
                        assert!(attempts < 3, "unexpected additional network approval");
                        // Only the second exact CONNECT is authorized; no
                        // persisted grant, wider domain access or replay.
                        respond(prompt, attempts == 1).unwrap();
                        attempts += 1;
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
            (attempts, run_id)
        });

        // Pinned Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962,
        // codex-rs/network-proxy/src/reasons.rs, Git blob
        // 67f570f128144c3963331d635202e81a812523c2. Verify the actual
        // public bytes, never print them or send workspace/user/provider data.
        // Native full-platform qualification uses Ubuntu system trust roots.
        let payload = r#"
import hashlib,http.client,os,socket,ssl,urllib.parse

HOST="raw.githubusercontent.com"
PATH="/openai/codex/68d847b07bcc38a7ca8cbf623f74bb0abefcf962/codex-rs/network-proxy/src/reasons.rs"
EXPECTED_SIZE=595
EXPECTED_SHA256="b0d802dac728ae99ac87f9f98b27a69473d1ad6b2599be4638c73a7ba5c1931a"
proxy=urllib.parse.urlsplit(os.environ["HTTP_PROXY"])
assert proxy.scheme=="http" and proxy.hostname=="127.0.0.1" and proxy.port is not None
assert proxy.username is None and proxy.password is None

def first_header(stream):
    data=bytearray()
    while not data.endswith(b"\r\n\r\n"):
        assert len(data)<8192, "oversized CONNECT response"
        part=stream.recv(1)
        assert part, "missing CONNECT response"
        data.extend(part)
    return data.split(b"\r\n",1)[0].split()[1]

def fetch_once(approved):
    with socket.create_connection((proxy.hostname,proxy.port),timeout=5) as stream:
        stream.sendall(f"CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n".encode("ascii"))
        status=first_header(stream)
        if not approved:
            assert status==b"403", f"unapproved CONNECT unexpectedly returned {status!r}"
            return
        assert status==b"200", f"approved CONNECT failed: {status!r}"
        # Explicit stock trust roots and hostname verification. Do not consume
        # caller proxy settings, client credentials, or SSL key-log settings.
        tls_context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls_context.load_verify_locations(cafile="/etc/ssl/certs/ca-certificates.crt")
        assert tls_context.check_hostname and tls_context.verify_mode==ssl.CERT_REQUIRED
        with tls_context.wrap_socket(stream,server_hostname=HOST) as tls:
            tls.sendall(f"GET {PATH} HTTP/1.1\r\nHost: {HOST}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n".encode("ascii"))
            response=http.client.HTTPResponse(tls)
            response.begin()
            assert response.status==200, f"pinned source GET returned {response.status}; no redirect/fallback"
            content=response.read(EXPECTED_SIZE+1)
            assert len(content)==EXPECTED_SIZE, "pinned source size mismatch"
            assert hashlib.sha256(content).hexdigest()==EXPECTED_SHA256, "pinned source digest mismatch"
            response.close()

fetch_once(False)
fetch_once(True)
fetch_once(False)
print("MANAGED_PINNED_SOURCE_ONE_SHOT_OK")
"#;
        let request = crate::tools::process::HostProcessRequest::new_direct_argv(
            "/usr/bin/python3".into(),
            vec!["-c".into(), format!("exec({payload:?})")],
            Some(workspace.path().display().to_string()),
        )
        .unwrap()
        .with_timeout_ms(Some(25_000))
        .with_yield_time_ms(30_000);
        session
            .authorize_qualified_exec_command_once(
                task_id,
                turn_id,
                request.clone(),
                Duration::from_secs(40),
                &authority,
            )
            .unwrap();
        let result = session.run_exec_command(task_id, turn_id, &request);
        done.store(true, Ordering::SeqCst);
        let (attempts, reviewed_run) = reviewer.join().unwrap();
        let result = result.unwrap();
        assert_eq!(
            result.outcome,
            crate::ProcessOutcome::Exited(0),
            "{result:?}"
        );
        assert!(result.stdout.contains("MANAGED_PINNED_SOURCE_ONE_SHOT_OK"));
        assert_eq!(
            attempts, 3,
            "denial, approval and denial must be separate exact host reviews"
        );
        assert_eq!(reviewed_run, Some(result.run_id));
        assert!(result.cleanup_confirmed && !result.recovery_hold);
        assert!(!session.process_sessions.has_unsettled());
    }

    #[tokio::test]
    async fn qualified_attempt_approval_retained_origin_requires_exact_current_host_turn() {
        let (mut session, first, initial_policy, _workspace, owner) = fixture();
        let config = owner.path().join("config.toml");
        let policy = TaskExecutionPolicy {
            sandbox: crate::tools::permission_policy::SandboxMode::WorkspaceWrite,
            ..initial_policy
        };
        session.close_processes_on_retained_turn_end();
        let controller = session
            .load_qualified_background_controller(policy, &config)
            .unwrap();
        assert!(session
            .prepare_qualified_retained_background_access(policy, true, controller)
            .unwrap()
            .is_empty());
        session
            .set_task_qualified_network_policy_from_owner_settings(first.task_id, policy, &config)
            .unwrap();
        let (origin, _) = session
            .task_qualified_network_rules(first.task_id, first.turn_id)
            .unwrap();
        let id = session.insert_controlled_managed_background_process(
            origin.task_id,
            origin.turn_id,
            Arc::new(AtomicBool::new(true)),
        );
        let (_stop, stop_rx) = watch::channel(false);
        let first_registration = session
            .register_qualified_network_approval(&origin)
            .unwrap();
        assert!(session
            .retain_completed_turn_processes(origin.task_id, origin.turn_id)
            .unwrap());
        let run_id = session
            .retained_background_entries()
            .unwrap()
            .into_iter()
            .find(|entry| entry.process_id == id)
            .unwrap()
            .run_id;
        let endpoint = session.qualified_network_approval_factory(origin.clone(), policy)(
            origin.task_id.to_string(),
            "retained".into(),
            run_id,
            stop_rx.clone(),
            None,
        );
        let sibling_endpoint = session.qualified_network_approval_factory(origin.clone(), policy)(
            origin.task_id.to_string(),
            "different-run".into(),
            Uuid::new_v4(),
            stop_rx,
            None,
        );
        session
            .complete_turn(
                origin.task_id,
                origin.turn_id,
                TurnOutcome::Success {
                    result: "retained".into(),
                },
            )
            .unwrap();
        session
            .get_task_mut(origin.task_id)
            .unwrap()
            .transition(TaskState::Succeeded)
            .unwrap();
        let req = request(&origin, "retained", "example.invalid", 443);
        assert!(!matches!(
            endpoint.decide(req.clone()).await,
            NetworkDecision::Allow
        ));
        drop(first_registration);
        let controller = session
            .load_qualified_background_controller(policy, &config)
            .unwrap();
        assert!(session
            .prepare_qualified_retained_background_access(policy, true, controller)
            .unwrap()
            .is_empty());
        let current_task = session.create_task("current managed request").id();
        let task = session.get_task_mut(current_task).unwrap();
        task.transition(TaskState::Running).unwrap();
        let current_turn = task.create_turn().unwrap();
        task.transition_turn(current_turn, TurnState::Running)
            .unwrap();
        session
            .set_task_qualified_network_policy_from_owner_settings(current_task, policy, &config)
            .unwrap();
        let (current, _) = session
            .task_qualified_network_rules(current_task, current_turn)
            .unwrap();
        let mut current_registration = session
            .register_qualified_network_approval(&current)
            .unwrap();
        assert!(!matches!(
            sibling_endpoint
                .decide(request(&origin, "different-run", "example.invalid", 443))
                .await,
            NetworkDecision::Allow
        ));
        assert!(current_registration.requests.try_recv().is_err());
        let attempt_future = endpoint.decide(req);
        tokio::pin!(attempt_future);
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(
                attempt_future.as_mut().poll(cx).is_pending()
            ))
            .await
        );
        let prompt = attempt(&mut current_registration).await;
        assert_eq!(
            (
                prompt.view().identity.current_task,
                prompt.view().identity.current_turn
            ),
            (current_task, current_turn)
        );
        assert_eq!(
            (
                prompt.view().identity.origin_task,
                prompt.view().identity.origin_turn
            ),
            (origin.task_id, origin.turn_id)
        );
        assert_eq!(prompt.view().identity.run_id, run_id);
        // Changing the trusted owner policy revokes both current and retained
        // origin generations, cancels the real child, and preserves settlement.
        std::fs::write(&config, "[features.network_proxy]\nenabled = true\ndomains = { 'different.invalid' = 'deny' }\n").unwrap();
        assert!(session
            .set_task_qualified_network_policy_from_owner_settings(current_task, policy, &config)
            .is_err());
        let _ = respond(prompt, true);
        assert!(!matches!(attempt_future.await, NetworkDecision::Allow));
        let results = session.close_retained_background(Some(id)).unwrap();
        assert_eq!(results.len(), 1);
        assert!(
            results[0].cleanup_confirmed && !results[0].recovery_hold,
            "{results:?}"
        );
        assert!(!session.process_sessions.has_unsettled());
    }
}
