//! Task session state, its snapshots and the workspace operations it performs.
//!
//! `TaskSession` owns task creation order, the captured workspace root and per-task process
//! grants. Snapshots are immutable views used by readers and checkpoints.

use super::errors::{TaskSessionWorkspaceError, WorkspaceReadError};
use super::process_authorization::{
    launch_command_matches_intent, start_if_authorized, DirectExecIntent, GrantExpiry, GrantMode,
    GrantScope, ProcessGrant, ProcessGrantState, ProcessIntent, ProcessStartError,
};
use crate::core::task::{
    CorrelatedTurnActivity, Task, TaskState, TransitionError, TurnActivitySummary,
    TurnCompletionError, TurnOutcome, TurnState, WorkspaceRevisionFence,
};
use crate::tools::{capture_workspace_root, capture_workspace_root_at_with_error, WorkspaceRoot};
use rejentt_sandbox::{SpawnAuthorizationGate, SpawnGateError};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

mod background;
mod history_view;
mod process_grant_installation;
mod snapshot;
mod workspace;

pub use history_view::{TaskHistoryRecord, TaskHistoryView};
pub use snapshot::{TaskSessionSnapshot, TaskSnapshot, TurnSnapshot};

/// A creation-ordered collection of tasks with a stable session identifier.
#[derive(Debug)]
pub struct TaskSession {
    pub(super) id: Uuid,
    /// Ephemeral identity for history readers; restored sessions mint a new epoch.
    pub(super) history_epoch: Uuid,
    pub(super) workspace_root: Option<Arc<WorkspaceRoot>>,
    pub(super) tasks: Vec<Task>,
    /// Activity already present at restore is historical, not current workspace evidence.
    pub(super) restored_activity_positions: std::collections::HashMap<Uuid, u64>,
    pub(super) process_grants:
        Mutex<std::collections::HashMap<Uuid, Arc<Mutex<ProcessGrantState>>>>,
    /// Ephemeral host-selected mode snapshots. They are never checkpointed or restored.
    pub(super) permission_modes:
        Arc<Mutex<std::collections::HashMap<Uuid, TaskPermissionSnapshot>>>,
    /// Persistent subprocesses remain owned by the shared runtime until exit and cleanup.
    pub(super) process_sessions: crate::tools::process::ProcessSessionRegistry,
    /// A persistent chat cannot reuse prior task/turn-bound process grants.
    pub(super) close_processes_on_turn_end: bool,
    /// Historical uncertainty only. A restored record never restores a
    /// process handle, approval, or ability to claim native cleanup.
    pub(super) recovered_process_cleanup_pending: bool,
    /// Host-selected live session background policy, never serialized.
    pub(super) background_lifetime: Option<Duration>,
    pub(super) background_policy: Option<crate::tools::permission_policy::TaskExecutionPolicy>,
    pub(super) background_interaction: Mutex<Option<background::BackgroundInteractionGrant>>,
    #[cfg(test)]
    pub(super) test_process_results: std::cell::RefCell<
        std::collections::HashMap<Uuid, std::collections::VecDeque<crate::ProcessResult>>,
    >,
    #[cfg(test)]
    pub(super) test_process_filters:
        std::cell::RefCell<std::collections::HashMap<Uuid, Vec<Option<String>>>>,
}

/// Preserve the owner-authority refusal at host admission without conflating
/// policy/state failures with an authorization denial.
#[derive(Debug, Clone, Copy)]
enum TaskPolicyInstallError {
    Other(&'static str),
    AuthorityDenied(&'static str),
}

impl From<&'static str> for TaskPolicyInstallError {
    fn from(message: &'static str) -> Self {
        Self::Other(message)
    }
}

impl TaskPolicyInstallError {
    #[cfg(test)]
    fn message(self) -> &'static str {
        match self {
            Self::Other(message) | Self::AuthorityDenied(message) => message,
        }
    }

    fn into_host_error(self) -> std::io::Error {
        match self {
            Self::Other(message) => std::io::Error::other(message),
            Self::AuthorityDenied(message) => {
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, message)
            }
        }
    }
}

#[derive(Debug)]
pub(super) struct TaskPermissionSnapshot {
    policy: crate::tools::permission_policy::TaskExecutionPolicy,
    generation: u64,
    /// Serializes task policy updates with process authorization effects.
    authorization_gate: Arc<Mutex<()>>,
    /// Serializes cancellation and policy revocation with quick process-start effects.
    start_gate: Arc<Mutex<()>>,
    task_cancellation: Arc<AtomicBool>,
    /// Async signal handlers set this notification flag; authorized starts inspect it under the
    /// task gate before committing a process effect.
    signal_pending: Arc<AtomicBool>,
    exec_command_grant: Option<ExecCommandGrant>,
    active_host_cancellation: Option<Arc<AtomicBool>>,
    host_process_recovery_hold: bool,
}

pub(crate) type TaskCancellationAction = dyn Fn() + Send + Sync + 'static;

#[derive(Clone)]
pub(crate) struct TaskCancellationBinding {
    pub(crate) flag: Arc<AtomicBool>,
    pub(crate) signal_pending: Arc<AtomicBool>,
    pub(crate) request: Arc<TaskCancellationAction>,
}

impl TaskCancellationBinding {
    pub(crate) fn request(&self) {
        (self.request)();
    }
}

#[derive(Clone, Debug)]
struct ExecCommandGrant {
    turn_id: Uuid,
    request: crate::tools::process::HostProcessRequest,
    workspace_identity: crate::tools::FileIdentity,
    workspace_revision: u64,
    generation: u64,
    expires_at: std::time::Instant,
    consumed: bool,
}

impl TaskPermissionSnapshot {
    /// A revoked in-flight host operation remains unsettled even during the
    /// interval between the final spawn gate and registry insertion.
    fn host_cleanup_pending(&self) -> bool {
        self.host_process_recovery_hold
            || self
                .active_host_cancellation
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
    }
}

struct ConsumedExecAuthorization {
    effective_policy: crate::tools::permission_policy::TaskExecutionPolicy,
    policy: crate::tools::permission_policy::TaskExecutionPolicy,
    generation: u64,
    authorization_gate: Arc<Mutex<()>>,
    start_gate: Arc<Mutex<()>>,
    signal_pending: Arc<AtomicBool>,
    cancellation: Arc<AtomicBool>,
}

struct ProcessGrantSpec {
    mode: GrantMode,
    scope: GrantScope,
    exact_filter: Option<String>,
    expiry: Option<GrantExpiry>,
    direct_exec: Option<DirectExecIntent>,
    source_grant_id: Option<Uuid>,
}

impl TaskSession {
    /// Returns totals for instrumented model decisions and the number of older
    /// turns whose coverage is unknown. Pending turns have incurred no decisions.
    pub fn decision_usage(&self) -> (crate::core::usage::DecisionUsage, usize) {
        let mut usage = crate::core::usage::DecisionUsage::default();
        let mut unknown = 0;
        for turn in self.tasks.iter().flat_map(|t| t.turns()) {
            if let Some(record) = turn.decision_usage() {
                usage.include(record);
            } else if !matches!(turn.state(), TurnState::Pending | TurnState::Running) {
                unknown += 1;
            }
        }
        (usage, unknown)
    }

    pub(crate) fn settle_decision_usage(
        &mut self,
        task: Uuid,
        turn: Uuid,
        usage: crate::core::usage::DecisionUsage,
    ) {
        if let Some(turn) = self.get_task_mut(task).and_then(|t| {
            Arc::make_mut(&mut t.turns)
                .iter_mut()
                .find(|t| t.id() == turn)
        }) {
            turn.decision_usage = Some(usage);
        }
    }

    /// Creates an empty task session.
    pub fn new() -> Self {
        Self {
            id: Uuid::new_v4(),
            history_epoch: Uuid::new_v4(),
            workspace_root: None,
            tasks: Vec::new(),
            restored_activity_positions: Default::default(),
            process_grants: Default::default(),
            permission_modes: Arc::new(Mutex::default()),
            process_sessions: Default::default(),
            close_processes_on_turn_end: false,
            recovered_process_cleanup_pending: false,
            background_lifetime: None,
            background_policy: None,
            background_interaction: Mutex::new(None),
            #[cfg(test)]
            test_process_results: Default::default(),
            #[cfg(test)]
            test_process_filters: Default::default(),
        }
    }

    /// Creates an empty task session bound to an explicitly selected workspace directory.
    ///
    /// The directory is canonicalized and captured with the same filesystem identity and path
    /// containment protections used by task workspace actions. Tasks created by this session keep
    /// using that captured directory even if the process current directory later changes. This
    /// opt-in constructor does not change the process current directory. [`Self::new`] retains its
    /// existing behavior of capturing the current directory when each task is created.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureFailed`](crate::task_lifecycle::TaskSessionWorkspaceErrorKind::CaptureFailed)
    /// if the path cannot be resolved, opened, or verified as a directory, and
    /// [`PlatformUnavailable`](crate::task_lifecycle::TaskSessionWorkspaceErrorKind::PlatformUnavailable)
    /// when native workspace containment is not implemented on the current platform.
    ///
    /// # Example
    ///
    /// ```
    /// use rejentt::task_lifecycle::TaskSession;
    ///
    /// fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     let mut session = TaskSession::new_in_workspace(".")?;
    ///     let task_id = session.create_task("Summarize the selected workspace").id();
    ///     assert!(session.get_task(task_id).is_some());
    ///     Ok(())
    /// }
    /// ```
    pub fn new_in_workspace(
        workspace_path: impl AsRef<Path>,
    ) -> Result<Self, TaskSessionWorkspaceError> {
        let workspace_root = capture_workspace_root_at_with_error(workspace_path.as_ref())
            .map_err(TaskSessionWorkspaceError::from)?;
        Ok(Self::with_workspace_root(Arc::new(workspace_root)))
    }

    pub(crate) fn with_workspace_root(workspace_root: Arc<WorkspaceRoot>) -> Self {
        let mut session = Self::new();
        session.workspace_root = Some(workspace_root);
        session
    }

    pub(crate) fn restored_activity_position(&self, task_id: Uuid) -> Option<u64> {
        self.restored_activity_positions.get(&task_id).copied()
    }

    pub(crate) fn history_epoch(&self) -> Uuid {
        self.history_epoch
    }

    /// Enable the retained host lifecycle contract. This is not a permission
    /// grant and is never serialized into a checkpoint.
    pub(crate) fn close_processes_on_retained_turn_end(&mut self) {
        self.close_processes_on_turn_end = true;
    }

    pub(crate) fn retained_process_cleanup_pending(&self) -> bool {
        self.recovered_process_cleanup_pending
            || (self.close_processes_on_turn_end
                && (self.process_sessions.has_unsettled_nonbackground()
                    || self.permission_modes.lock().map_or(true, |snapshots| {
                        snapshots
                            .values()
                            .any(TaskPermissionSnapshot::host_cleanup_pending)
                    })))
    }

    /// Historical marker only: a saved chat may have live retained processes
    /// or unconfirmed cleanup. No native process capability is serialized.
    pub(crate) fn unresolved_retained_process_lifetime(&self) -> bool {
        self.recovered_process_cleanup_pending
            || (self.close_processes_on_turn_end
                && (self.process_sessions.has_unsettled()
                    || self.permission_modes.lock().map_or(true, |snapshots| {
                        snapshots
                            .values()
                            .any(TaskPermissionSnapshot::host_cleanup_pending)
                    })))
    }

    pub(crate) fn mark_recovered_process_cleanup_pending(&mut self) {
        self.recovered_process_cleanup_pending = true;
    }

    pub(crate) fn settle_retained_turn_processes(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
    ) -> Result<Vec<crate::ProcessResult>, &'static str> {
        if !self.close_processes_on_turn_end {
            return Ok(Vec::new());
        }
        let mut results = self.process_sessions.settle_turn(task_id, turn_id)?;
        if results.is_empty() {
            return Ok(results);
        }
        let task = self
            .get_task(task_id)
            .ok_or("task missing during process cleanup")?;
        for result in &mut results {
            if process_may_have_changed_workspace(&result.outcome)
                && (!result.cleanup_confirmed
                    || task
                        .workspace_revision
                        .record_terminal_process_effect()
                        .is_err())
            {
                result.outcome = crate::ProcessOutcome::OutcomeUnknown;
                result.recovery_hold = true;
                result.diagnostic = Some("closing retained turn could not advance workspace revision; session held for recovery".into());
            }
        }
        let mut snapshots = self
            .permission_modes
            .lock()
            .map_err(|_| "task permission state unavailable")?;
        if let Some(snapshot) = snapshots.get_mut(&task_id) {
            snapshot.exec_command_grant = None;
            snapshot.active_host_cancellation = None;
            if results
                .iter()
                .any(|result| result.recovery_hold || !result.cleanup_confirmed)
            {
                snapshot.host_process_recovery_hold = true;
            }
        }
        Ok(results)
    }

    /// Returns the stable session identifier.
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// Installs the host-selected, task-local permission snapshot.
    ///
    /// Legacy approval presets do not configure sandbox access. Restored checkpoints have no
    /// task policy snapshot and must be configured again by the host.
    #[cfg(test)]
    pub(crate) fn set_task_permission_mode(
        &self,
        task_id: Uuid,
        mode: crate::tools::permission_policy::PermissionMode,
    ) -> Result<(), &'static str> {
        self.set_task_execution_policy(
            task_id,
            crate::tools::permission_policy::TaskExecutionPolicy::from_legacy_mode(mode),
        )
    }

    /// Installs the shared task policy chosen by trusted host code. Sandbox, approval, network,
    /// and resource controls stay independent; model actions cannot change this snapshot.
    #[cfg(test)]
    pub(crate) fn set_task_execution_policy(
        &self,
        task_id: Uuid,
        policy: crate::tools::permission_policy::TaskExecutionPolicy,
    ) -> Result<(), &'static str> {
        self.install_task_execution_policy(task_id, policy)
            .map_err(TaskPolicyInstallError::message)
    }

    /// Host admission preserves explicit authority refusal as a typed I/O error.
    pub(crate) fn set_task_execution_policy_for_host(
        &self,
        task_id: Uuid,
        policy: crate::tools::permission_policy::TaskExecutionPolicy,
    ) -> std::io::Result<()> {
        self.install_task_execution_policy(task_id, policy)
            .map_err(TaskPolicyInstallError::into_host_error)
    }

    fn install_task_execution_policy(
        &self,
        task_id: Uuid,
        policy: crate::tools::permission_policy::TaskExecutionPolicy,
    ) -> Result<(), TaskPolicyInstallError> {
        if self.get_task(task_id).is_none() {
            return Err("task not found".into());
        }
        policy.validate()?;
        if matches!(
            policy.sandbox,
            crate::tools::permission_policy::SandboxMode::WorkspaceWrite
                | crate::tools::permission_policy::SandboxMode::ExternalSandbox
        ) {
            let workspace = self.task_workspace_root(task_id)?;
            crate::tools::owner_settings::authority::verify_writable_workspace_owner_authority(
                workspace,
            )
            .map_err(TaskPolicyInstallError::AuthorityDenied)?;
        }
        if self
            .background_policy
            .clone()
            .is_some_and(|selected| selected != policy)
        {
            return Err(
                "close incompatible retained background processes before selecting this policy"
                    .into(),
            );
        }
        let changed = loop {
            let existing = {
                let snapshots = self
                    .permission_modes
                    .lock()
                    .map_err(|_| "task permission state is unavailable")?;
                snapshots.get(&task_id).map(|snapshot| {
                    (
                        Arc::clone(&snapshot.authorization_gate),
                        Arc::clone(&snapshot.start_gate),
                        snapshot.policy != policy,
                        Arc::clone(&snapshot.task_cancellation),
                        snapshot.active_host_cancellation.as_ref().map(Arc::clone),
                    )
                })
            };

            if let Some((
                authorization_gate,
                start_gate,
                policy_changed,
                task_cancel,
                host_cancel,
            )) = existing
            {
                if policy_changed {
                    // Interrupt slow waits promptly, while serializing the signal with the
                    // short process-start/ACK critical section.
                    signal_task_cancellation(&start_gate, &task_cancel, host_cancel.as_deref());
                }
                // Slow scoped DNS authorization holds only this task's gate. Other tasks can
                // still update their policy while this task's broker resolves its finite scope.
                let _task_gate = authorization_gate
                    .lock()
                    .map_err(|_| "task permission state is unavailable")?;
                let _start_gate = start_gate
                    .lock()
                    .map_err(|_| "task permission state is unavailable")?;
                let mut snapshots = self
                    .permission_modes
                    .lock()
                    .map_err(|_| "task permission state is unavailable")?;
                let Some(snapshot) = snapshots.get_mut(&task_id) else {
                    continue;
                };
                if !Arc::ptr_eq(&snapshot.authorization_gate, &authorization_gate)
                    || !Arc::ptr_eq(&snapshot.start_gate, &start_gate)
                {
                    continue;
                }
                let changed = snapshot.policy != policy;
                if changed {
                    snapshot.task_cancellation.store(true, Ordering::SeqCst);
                    if let Some(cancellation) = snapshot.active_host_cancellation.as_ref() {
                        cancellation.store(true, Ordering::SeqCst);
                    }
                    snapshot.generation = snapshot.generation.wrapping_add(1).max(1);
                    snapshot.policy = policy.clone();
                    snapshot.task_cancellation = Arc::new(AtomicBool::new(false));
                    snapshot.exec_command_grant = None;
                }
                break changed;
            }

            let mut snapshots = self
                .permission_modes
                .lock()
                .map_err(|_| "task permission state is unavailable")?;
            if snapshots.contains_key(&task_id) {
                continue;
            }
            // A retained host may not install a new task while the preceding lifetime is
            // unsettled. Match the existing retained chat admission contract.
            if self.close_processes_on_turn_end
                && (self.recovered_process_cleanup_pending
                    || self.process_sessions.has_unsettled_nonbackground()
                    || snapshots
                        .values()
                        .any(TaskPermissionSnapshot::host_cleanup_pending))
            {
                return Err("previous retained process cleanup is pending".into());
            }
            snapshots.insert(
                task_id,
                TaskPermissionSnapshot {
                    policy: policy.clone(),
                    generation: 1,
                    authorization_gate: Arc::new(Mutex::new(())),
                    start_gate: Arc::new(Mutex::new(())),
                    task_cancellation: Arc::new(AtomicBool::new(false)),
                    signal_pending: Arc::new(AtomicBool::new(false)),
                    exec_command_grant: None,
                    active_host_cancellation: None,
                    host_process_recovery_hold: false,
                },
            );
            break true;
        };
        if changed {
            // Revocation is not evidence of termination. All backends retain
            // the original process owner, output and cleanup lease until the
            // existing host settlement path confirms the actual lifetime.
            self.process_sessions
                .cancel_task_preserving_results(task_id)?;
            self.revoke_offline_cargo_tests(task_id)?;
        }
        Ok(())
    }

    /// Returns the task-scoped cancellation flag used by the CLI signal handler and host runner.
    pub(crate) fn task_cancellation_flag(&self, task_id: Uuid) -> Option<Arc<AtomicBool>> {
        self.permission_modes
            .lock()
            .ok()?
            .get(&task_id)
            .map(|snapshot| Arc::clone(&snapshot.task_cancellation))
    }

    /// Return a cancellation binding whose request serializes its write with process-start
    /// effects. The request resolves the current snapshot when called, so policy replacement
    /// cannot leave an external signal bound to an obsolete token.
    pub(crate) fn task_cancellation_binding(
        &self,
        task_id: Uuid,
    ) -> Option<TaskCancellationBinding> {
        let (flag, signal_pending) =
            self.permission_modes
                .lock()
                .ok()?
                .get(&task_id)
                .map(|snapshot| {
                    (
                        Arc::clone(&snapshot.task_cancellation),
                        Arc::clone(&snapshot.signal_pending),
                    )
                })?;
        let permission_modes = Arc::clone(&self.permission_modes);
        let request: Arc<TaskCancellationAction> = Arc::new(move || {
            let cancellation = permission_modes.lock().ok().and_then(|snapshots| {
                snapshots.get(&task_id).map(|snapshot| {
                    (
                        Arc::clone(&snapshot.start_gate),
                        Arc::clone(&snapshot.task_cancellation),
                        snapshot.active_host_cancellation.as_ref().map(Arc::clone),
                    )
                })
            });
            if let Some((start_gate, task_cancellation, host_cancellation)) = cancellation {
                signal_task_cancellation(
                    &start_gate,
                    &task_cancellation,
                    host_cancellation.as_deref(),
                );
            }
        });
        Some(TaskCancellationBinding {
            flag,
            signal_pending,
            request,
        })
    }

    /// Return a cancellation binding for a particular token, serialized with this task's
    /// process-start effects. Used for grant-scoped interrupt tokens as well as task tokens.
    pub(crate) fn cancellation_binding_for_flag(
        &self,
        task_id: Uuid,
        cancellation: Arc<AtomicBool>,
    ) -> Option<TaskCancellationBinding> {
        let (start_gate, signal_pending) =
            self.permission_modes
                .lock()
                .ok()?
                .get(&task_id)
                .map(|snapshot| {
                    (
                        Arc::clone(&snapshot.start_gate),
                        Arc::clone(&snapshot.signal_pending),
                    )
                })?;
        let flag = Arc::clone(&cancellation);
        let request: Arc<TaskCancellationAction> = Arc::new(move || {
            signal_task_cancellation(&start_gate, &cancellation, None);
        });
        Some(TaskCancellationBinding {
            flag,
            signal_pending,
            request,
        })
    }

    /// Returns the cancellation flag for the current, valid process grant.
    ///
    /// The CLI uses this only to attach its scoped interrupt handler to the exact one-shot grant
    /// that is about to be dispatched. Replaced, expired, consumed, or cancelled grants cannot
    /// acquire a new handler.
    pub(crate) fn offline_process_grant_cancellation(
        &self,
        task_id: Uuid,
    ) -> Option<Arc<AtomicBool>> {
        let state = self.process_grants.lock().ok()?.get(&task_id).cloned()?;
        let state = state.lock().ok()?;
        let grant = state.current.as_ref().filter(|grant| {
            grant.task_id == task_id
                && grant.epoch == state.epoch
                && !grant.expired()
                && !grant.consumed
                && !grant
                    .policy
                    .cancellation()
                    .load(std::sync::atomic::Ordering::SeqCst)
        })?;
        Some(grant.policy.cancellation())
    }

    /// Reports whether the host has requested cancellation for this task.
    pub(crate) fn task_cancellation_requested(&self, task_id: Uuid) -> bool {
        self.permission_modes
            .lock()
            .ok()
            .and_then(|snapshots| {
                snapshots.get(&task_id).map(|snapshot| {
                    snapshot.task_cancellation.load(Ordering::SeqCst)
                        || snapshot.signal_pending.load(Ordering::SeqCst)
                })
            })
            .unwrap_or(false)
    }

    pub(crate) fn task_sandbox_mode(
        &self,
        task_id: Uuid,
    ) -> Option<crate::tools::permission_policy::SandboxMode> {
        self.permission_modes
            .lock()
            .ok()?
            .get(&task_id)
            .map(|snapshot| snapshot.policy.sandbox)
    }

    pub(crate) fn task_execution_policy(
        &self,
        task_id: Uuid,
    ) -> Option<crate::tools::permission_policy::TaskExecutionPolicy> {
        self.permission_modes
            .lock()
            .ok()?
            .get(&task_id)
            .map(|snapshot| snapshot.policy.clone())
    }

    pub(crate) fn process_session_is_authorized(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        process_id: i32,
    ) -> bool {
        let Ok(snapshots) = self.permission_modes.lock() else {
            return false;
        };
        let Some(snapshot) = snapshots.get(&task_id) else {
            return false;
        };
        let Some(cancellation) = snapshot.active_host_cancellation.as_ref() else {
            return false;
        };
        if cancellation.load(Ordering::SeqCst) || snapshot.host_process_recovery_hold {
            return false;
        }
        self.process_sessions.contains(
            process_id,
            crate::tools::process::ProcessSessionOwner {
                task_id,
                turn_id,
                generation: snapshot.generation,
            },
        )
    }

    /// Bind one shell request to the current task, turn, workspace identity and revision.
    pub(crate) fn authorize_exec_command_once(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        request: crate::tools::process::HostProcessRequest,
        lifetime: Duration,
    ) -> Result<(), &'static str> {
        self.authorize_exec_command_once_inner(task_id, turn_id, request, lifetime)
    }

    fn authorize_exec_command_once_inner(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        request: crate::tools::process::HostProcessRequest,
        lifetime: Duration,
    ) -> Result<(), &'static str> {
        if lifetime.is_zero() || lifetime > Duration::from_secs(60) {
            return Err("exec command grant lifetime is outside the supported range");
        }
        let task = self
            .running_workspace_task(task_id, turn_id)
            .map_err(|_| "task turn is not available")?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|_| "task workspace is unavailable")?;
        if !workspace_revision_fence_is_registered_for_root(&task.workspace_revision, root) {
            return Err("workspace revision state is unavailable");
        }
        let (_revision_guard, workspace_revision) = task
            .workspace_revision
            .begin_read()
            .map_err(|_| "workspace revision state is unavailable")?;
        let workspace_identity = root
            .identity()
            .map_err(|_| "workspace identity is unavailable")?;
        let expires_at = std::time::Instant::now()
            .checked_add(lifetime)
            .ok_or("exec command grant expiry is out of range")?;
        let mut snapshots = self
            .permission_modes
            .lock()
            .map_err(|_| "task permission state is unavailable")?;
        let snapshot = snapshots
            .get_mut(&task_id)
            .ok_or("task permission state is unavailable")?;
        if snapshot.policy.sandbox == crate::tools::permission_policy::SandboxMode::DangerFullAccess
            || snapshot.task_cancellation.load(Ordering::SeqCst)
            || snapshot.signal_pending.load(Ordering::SeqCst)
            || snapshot.active_host_cancellation.is_some()
            || snapshot.host_process_recovery_hold
        {
            return Err("exec command authorization is unavailable for this task state");
        }
        // Some host-owned requests require a narrower native boundary than the task's.
        // Do not leave a pending grant if this request cannot use the installed policy.
        effective_exec_request_policy(&request, snapshot.policy.clone())
            .ok_or("the task policy cannot authorize this execution contract")?;
        snapshot.exec_command_grant = Some(ExecCommandGrant {
            turn_id,
            request,
            workspace_identity,
            workspace_revision,
            generation: snapshot.generation,
            expires_at,
            consumed: false,
        });
        Ok(())
    }

    /// Consume the exact shell request after validating its task, turn, workspace identity and
    /// workspace revision. The caller holds a workspace read lease across process lifetime.
    #[cfg(test)]
    pub(crate) fn consume_exec_command_once(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        request: &crate::tools::process::HostProcessRequest,
        workspace_identity: crate::tools::FileIdentity,
        workspace_revision: u64,
    ) -> Result<(u64, Arc<AtomicBool>), &'static str> {
        self.consume_exec_command_authorization(
            task_id,
            turn_id,
            request,
            workspace_identity,
            workspace_revision,
        )
        .map(|grant| (grant.generation, grant.cancellation))
    }

    fn consume_exec_command_authorization(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        request: &crate::tools::process::HostProcessRequest,
        workspace_identity: crate::tools::FileIdentity,
        workspace_revision: u64,
    ) -> Result<ConsumedExecAuthorization, &'static str> {
        let task = self
            .running_workspace_task(task_id, turn_id)
            .map_err(|_| "task turn is not available")?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|_| "task workspace is unavailable")?;
        let current_identity = root
            .identity()
            .map_err(|_| "workspace identity is unavailable")?;
        if current_identity != workspace_identity
            || !workspace_revision_fence_is_registered_for_root(&task.workspace_revision, root)
            || task.workspace_revision.current_revision() != workspace_revision
        {
            return Err("workspace identity or revision changed after approval");
        }

        let mut snapshots = self
            .permission_modes
            .lock()
            .map_err(|_| "task permission state is unavailable")?;
        let snapshot = snapshots
            .get_mut(&task_id)
            .ok_or("task permission state is unavailable")?;
        let now = std::time::Instant::now();
        let generation = snapshot.generation;
        if snapshot.policy.sandbox == crate::tools::permission_policy::SandboxMode::DangerFullAccess
            || snapshot.task_cancellation.load(Ordering::SeqCst)
            || snapshot.active_host_cancellation.is_some()
            || snapshot.host_process_recovery_hold
        {
            return Err("exec command authorization is unavailable for this task state");
        }
        // Select the actual launch policy under the same lock as the exact grant.
        // A prior routing observation is not authorization to use its resource or filesystem limits.
        let effective_policy = effective_exec_request_policy(request, snapshot.policy.clone())
            .ok_or("the task policy cannot authorize this execution contract")?;
        let grant = snapshot
            .exec_command_grant
            .as_mut()
            .ok_or("exec command authorization is unavailable")?;
        if grant.turn_id != turn_id
            || grant.request != *request
            || grant.workspace_identity != workspace_identity
            || grant.workspace_revision != workspace_revision
            || grant.generation != generation
            || grant.consumed
            || now >= grant.expires_at
        {
            return Err("exec command authorization is stale, mismatched, or expired");
        }
        if matches!(
            snapshot.policy.sandbox,
            crate::tools::permission_policy::SandboxMode::WorkspaceWrite
                | crate::tools::permission_policy::SandboxMode::ExternalSandbox
        ) {
            crate::tools::owner_settings::authority::verify_writable_workspace_owner_authority(
                root,
            )?;
        }
        grant.consumed = true;
        let cancellation = Arc::clone(&snapshot.task_cancellation);
        snapshot.active_host_cancellation = Some(Arc::clone(&cancellation));
        Ok(ConsumedExecAuthorization {
            effective_policy,
            policy: snapshot.policy.clone(),
            generation,
            authorization_gate: Arc::clone(&snapshot.authorization_gate),
            start_gate: Arc::clone(&snapshot.start_gate),
            signal_pending: Arc::clone(&snapshot.signal_pending),
            cancellation,
        })
    }

    /// Return the task cancellation token only for the current unconsumed exec command grant.
    pub(crate) fn exec_command_grant_cancellation(&self, task_id: Uuid) -> Option<Arc<AtomicBool>> {
        let snapshots = self.permission_modes.lock().ok()?;
        let snapshot = snapshots.get(&task_id)?;
        let grant = snapshot.exec_command_grant.as_ref()?;
        (snapshot.generation == grant.generation
            && snapshot.policy.sandbox
                != crate::tools::permission_policy::SandboxMode::DangerFullAccess
            && !snapshot.task_cancellation.load(Ordering::SeqCst)
            && !snapshot.host_process_recovery_hold
            && snapshot.active_host_cancellation.is_none()
            && !grant.consumed
            && std::time::Instant::now() < grant.expires_at)
            .then(|| Arc::clone(&snapshot.task_cancellation))
    }

    /// Revoke an unconsumed sandboxed shell grant after interrupt registration fails.
    pub(crate) fn revoke_exec_command_grant(&self, task_id: Uuid) {
        loop {
            let authorization_gate = self.permission_modes.lock().ok().and_then(|snapshots| {
                snapshots
                    .get(&task_id)
                    .map(|snapshot| Arc::clone(&snapshot.authorization_gate))
            });
            let Some(authorization_gate) = authorization_gate else {
                return;
            };
            let Ok(_task_gate) = authorization_gate.lock() else {
                return;
            };
            let Ok(mut snapshots) = self.permission_modes.lock() else {
                return;
            };
            let Some(snapshot) = snapshots.get_mut(&task_id) else {
                return;
            };
            if !Arc::ptr_eq(&snapshot.authorization_gate, &authorization_gate) {
                continue;
            }
            snapshot.exec_command_grant = None;
            return;
        }
    }

    /// Creates and stores a pending task, returning it for immediate use.
    pub fn create_task(&mut self, description: impl Into<String>) -> &mut Task {
        let workspace_root = match &self.workspace_root {
            Some(root) => Ok(Arc::clone(root)),
            None => capture_workspace_root().map(Arc::new),
        };
        let workspace_revision = match &workspace_root {
            Ok(root) => match root.identity() {
                Ok(identity) => WorkspaceRevisionFence::for_identity(identity),
                Err(_) => Arc::new(WorkspaceRevisionFence::default()),
            },
            Err(_) => Arc::new(WorkspaceRevisionFence::default()),
        };
        self.tasks.push(Task::new_with_workspace_root(
            description,
            workspace_root,
            workspace_revision,
        ));
        self.tasks
            .last_mut()
            .expect("invariant: a task was just appended")
    }

    /// Returns a task in this session by identifier.
    pub fn get_task(&self, task_id: Uuid) -> Option<&Task> {
        self.tasks.iter().find(|task| task.id == task_id)
    }

    /// Returns a mutable task in this session by identifier.
    pub fn get_task_mut(&mut self, task_id: Uuid) -> Option<&mut Task> {
        self.tasks.iter_mut().find(|task| task.id == task_id)
    }

    /// Completes a running turn owned by the requested task in this session.
    ///
    /// Returns a typed error without changing any task, turn, lifecycle history, or existing
    /// outcome when the task or turn cannot be completed.
    pub fn complete_turn(
        &mut self,
        task_id: Uuid,
        turn_id: Uuid,
        outcome: TurnOutcome,
    ) -> Result<(), TurnCompletionError> {
        self.complete_turn_with_activity(task_id, turn_id, outcome, &[])
    }

    pub(crate) fn complete_turn_with_activity(
        &mut self,
        task_id: Uuid,
        turn_id: Uuid,
        outcome: TurnOutcome,
        activity: &[TurnActivitySummary],
    ) -> Result<(), TurnCompletionError> {
        let activity: Vec<_> = activity
            .iter()
            .copied()
            .map(CorrelatedTurnActivity::from)
            .collect();
        self.complete_turn_with_correlated_activity(task_id, turn_id, outcome, &activity)
    }

    pub(crate) fn complete_turn_with_correlated_activity(
        &mut self,
        task_id: Uuid,
        turn_id: Uuid,
        outcome: TurnOutcome,
        activity: &[CorrelatedTurnActivity],
    ) -> Result<(), TurnCompletionError> {
        let task = self
            .get_task(task_id)
            .ok_or(TurnCompletionError::TaskNotFound { task_id })?;
        if task.get_turn(turn_id).is_none() {
            let owner_task_id = self
                .tasks
                .iter()
                .find(|candidate| candidate.get_turn(turn_id).is_some())
                .map(Task::id);
            return match owner_task_id {
                Some(owner_task_id) => Err(TurnCompletionError::ForeignTurn {
                    task_id,
                    turn_id,
                    owner_task_id,
                }),
                None => Err(TurnCompletionError::TurnNotFound { task_id, turn_id }),
            };
        }

        self.get_task_mut(task_id)
            .ok_or(TurnCompletionError::TaskNotFound { task_id })?
            .complete_turn_with_correlated_activity(turn_id, outcome, activity)?;
        Ok(())
    }

    /// Records metadata-only activity and cancels a running task-owned turn and its task.
    ///
    /// Activity summaries are appended in order before the existing lifecycle cancellation
    /// transitions. Cancellation does not create a success or failure outcome.
    pub fn cancel_turn_with_activity(
        &mut self,
        task_id: Uuid,
        turn_id: Uuid,
        activity: &[TurnActivitySummary],
    ) -> Result<(), TurnCompletionError> {
        let activity: Vec<_> = activity
            .iter()
            .copied()
            .map(CorrelatedTurnActivity::from)
            .collect();
        self.cancel_turn_with_correlated_activity(task_id, turn_id, &activity)
    }

    pub(crate) fn cancel_turn_with_correlated_activity(
        &mut self,
        task_id: Uuid,
        turn_id: Uuid,
        activity: &[CorrelatedTurnActivity],
    ) -> Result<(), TurnCompletionError> {
        let Some(task_index) = self.tasks.iter().position(|task| task.id == task_id) else {
            return Err(TurnCompletionError::TaskNotFound { task_id });
        };

        let Some(turn_index) = self.tasks[task_index]
            .turns
            .iter()
            .position(|turn| turn.id == turn_id)
        else {
            let owner_task_id = self
                .tasks
                .iter()
                .find(|task| task.get_turn(turn_id).is_some())
                .map(Task::id);
            return match owner_task_id {
                Some(owner_task_id) => Err(TurnCompletionError::ForeignTurn {
                    task_id,
                    turn_id,
                    owner_task_id,
                }),
                None => Err(TurnCompletionError::TurnNotFound { task_id, turn_id }),
            };
        };

        let task = &self.tasks[task_index];
        let turn_state = task.turns[turn_index].state;
        if turn_state != TurnState::Running {
            return Err(TurnCompletionError::TurnNotRunning {
                turn_id,
                state: turn_state,
            });
        }
        if !task.state.can_transition_to(TaskState::Cancelled) {
            return Err(TurnCompletionError::TaskTransition(TransitionError {
                from: task.state,
                to: TaskState::Cancelled,
                blocking_turn: None,
            }));
        }

        let task = &mut self.tasks[task_index];
        let cancellation = self.permission_modes.lock().ok().and_then(|snapshots| {
            snapshots.get(&task_id).map(|snapshot| {
                (
                    Arc::clone(&snapshot.start_gate),
                    Arc::clone(&snapshot.task_cancellation),
                    snapshot.active_host_cancellation.as_ref().map(Arc::clone),
                )
            })
        });
        if let Some((start_gate, task_cancellation, host_cancellation)) = cancellation {
            signal_task_cancellation(
                &start_gate,
                &task_cancellation,
                host_cancellation.as_deref(),
            );
        }
        task.record_activity(turn_index, activity);
        task.cancel().map_err(TurnCompletionError::TaskTransition)?;
        Ok(())
    }

    /// Grants this task the fixed offline Cargo profile for the TaskSession lifetime.
    /// Only trusted embedding code may grant it; model arguments and restored checkpoints
    /// never grant process authority. This preserves the original unbounded session grant.
    pub fn authorize_offline_cargo_tests(
        &self,
        task_id: Uuid,
        policy: crate::OfflineCargoPolicy,
    ) -> Result<(), &'static str> {
        self.install_process_grant(
            task_id,
            Arc::new(policy),
            ProcessGrantSpec {
                mode: GrantMode::Standing,
                scope: GrantScope::Session,
                exact_filter: None,
                expiry: None,
                direct_exec: None,
                source_grant_id: None,
            },
        )
    }

    /// Grants a fixed-profile standing run for exactly one optional Cargo test filter.
    /// `None` means the no-filter operation. The grant expires after at most 24 hours.
    pub fn authorize_offline_cargo_tests_scoped(
        &self,
        task_id: Uuid,
        policy: crate::OfflineCargoPolicy,
        exact_filter: Option<&str>,
        lifetime: Duration,
    ) -> Result<(), &'static str> {
        let expiry = GrantExpiry::from_lifetime(lifetime)?;
        self.install_process_grant(
            task_id,
            Arc::new(policy),
            ProcessGrantSpec {
                mode: GrantMode::Standing,
                scope: GrantScope::ExactFilter,
                exact_filter: exact_filter.map(str::to_owned),
                expiry: Some(expiry),
                direct_exec: None,
                source_grant_id: None,
            },
        )
    }

    /// Grants one exact fixed-profile operation. Approval is bound to the current workspace
    /// revision and expires after at most 24 hours; a workspace mutation invalidates it.
    pub fn authorize_offline_cargo_test_once(
        &self,
        task_id: Uuid,
        policy: crate::OfflineCargoPolicy,
        exact_filter: Option<&str>,
        lifetime: Duration,
    ) -> Result<(), &'static str> {
        let expiry = GrantExpiry::from_lifetime(lifetime)?;
        self.install_process_grant(
            task_id,
            Arc::new(policy),
            ProcessGrantSpec {
                mode: GrantMode::OneShot,
                scope: GrantScope::ExactFilter,
                exact_filter: exact_filter.map(str::to_owned),
                expiry: Some(expiry),
                direct_exec: None,
                source_grant_id: None,
            },
        )
    }

    /// Grants one exact direct-argv request after the trusted host obtains approval.
    /// The grant is one-shot, bound to the current workspace revision, and expires within 24 hours.
    pub fn authorize_offline_read_only_exec_once(
        &self,
        task_id: Uuid,
        policy: crate::OfflineCargoPolicy,
        request: crate::tools::process::OfflineReadOnlyExecRequest,
        lifetime: Duration,
    ) -> Result<(), &'static str> {
        let expiry = GrantExpiry::from_lifetime(lifetime)?;
        self.install_process_grant(
            task_id,
            Arc::new(policy),
            ProcessGrantSpec {
                mode: GrantMode::OneShot,
                scope: GrantScope::ExactIntent,
                exact_filter: None,
                expiry: Some(expiry),
                direct_exec: Some(DirectExecIntent::ReadOnly(request)),
                source_grant_id: None,
            },
        )
    }

    /// Converts a current host-installed process policy into one exact direct-argv grant after
    /// approval. The source grant must remain current and nonexpired through the replacement.
    pub fn authorize_offline_read_only_exec_once_from_current_policy(
        &self,
        task_id: Uuid,
        request: crate::tools::process::OfflineReadOnlyExecRequest,
        lifetime: Duration,
    ) -> Result<(), &'static str> {
        self.authorize_direct_exec_once_from_current_policy(
            task_id,
            DirectExecIntent::ReadOnly(request),
            lifetime,
        )
    }

    /// Bind one explicitly approved disposable workspace action to a trusted host policy.
    pub fn authorize_offline_bounded_workspace_exec_once(
        &self,
        task_id: Uuid,
        policy: crate::OfflineCargoPolicy,
        request: crate::OfflineBoundedWorkspaceExecRequest,
        lifetime: Duration,
    ) -> Result<(), &'static str> {
        let expiry = GrantExpiry::from_lifetime(lifetime)?;
        self.install_process_grant(
            task_id,
            Arc::new(policy),
            ProcessGrantSpec {
                mode: GrantMode::OneShot,
                scope: GrantScope::ExactIntent,
                exact_filter: None,
                expiry: Some(expiry),
                direct_exec: Some(DirectExecIntent::BoundedWorkspace(request)),
                source_grant_id: None,
            },
        )
    }

    /// After explicit approval, bind one specific temporary-workspace action to the task's
    /// pinned policy and workspace revision. A read-only approval never selects this mode.
    pub fn authorize_offline_bounded_workspace_exec_once_from_current_policy(
        &self,
        task_id: Uuid,
        request: crate::OfflineBoundedWorkspaceExecRequest,
        lifetime: Duration,
    ) -> Result<(), &'static str> {
        self.authorize_direct_exec_once_from_current_policy(
            task_id,
            DirectExecIntent::BoundedWorkspace(request),
            lifetime,
        )
    }

    fn authorize_direct_exec_once_from_current_policy(
        &self,
        task_id: Uuid,
        request: DirectExecIntent,
        lifetime: Duration,
    ) -> Result<(), &'static str> {
        let expiry = GrantExpiry::from_lifetime(lifetime)?;
        let grants = self
            .process_grants
            .lock()
            .map_err(|_| "process grant state is unavailable")?;
        let state = grants
            .get(&task_id)
            .cloned()
            .ok_or("trusted process policy is unavailable")?;
        drop(grants);
        let (policy, source_grant_id) = {
            let state = state
                .lock()
                .map_err(|_| "process grant state is unavailable")?;
            let grant = state
                .current
                .as_ref()
                .filter(|grant| {
                    grant.task_id == task_id
                        && !grant.expired()
                        && !grant.consumed
                        && !grant
                            .policy
                            .cancellation()
                            .load(std::sync::atomic::Ordering::SeqCst)
                })
                .ok_or("trusted process policy is unavailable")?;
            (grant.policy.fork_for_new_grant()?, grant.grant_id)
        };
        self.install_process_grant(
            task_id,
            Arc::new(policy),
            ProcessGrantSpec {
                mode: GrantMode::OneShot,
                scope: GrantScope::ExactIntent,
                exact_filter: None,
                expiry: Some(expiry),
                direct_exec: Some(request),
                source_grant_id: Some(source_grant_id),
            },
        )
    }

    /// Revokes the active process grant and signals cancellation to its current policy.
    /// A replacement grant or a fresh authorization is required before another run.
    pub fn revoke_offline_cargo_tests(&self, task_id: Uuid) -> Result<(), &'static str> {
        if self.get_task(task_id).is_none() {
            return Err("task not found");
        }
        let grants = self
            .process_grants
            .lock()
            .map_err(|_| "process grant state is unavailable")?;
        let Some(state) = grants.get(&task_id) else {
            return Ok(());
        };
        let mut state = state
            .lock()
            .map_err(|_| "process grant state is unavailable")?;
        if let Some(grant) = state.current.take() {
            grant
                .policy
                .cancellation()
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        state.next_epoch()?;
        Ok(())
    }

    /// Executes the one fixed profile after task ownership and running-turn checks.
    pub fn run_offline_cargo_tests(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        test_filter: Option<&str>,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        self.run_offline_cargo_tests_with_output_observer(
            task_id,
            turn_id,
            test_filter,
            &mut crate::tools::process::discard_process_output,
        )
    }

    /// Reads the current workspace Git status through the shared, exact-request process grant.
    ///
    /// The application host must install the task's permission snapshot. A standalone
    /// session created by an embedder has no such snapshot and receives a denied result.
    pub fn run_git_status(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        use crate::contracts::process_execution::{ProcessExecutionProfile, ProcessOutcome};

        let request = crate::tools::process::HostProcessRequest::bounded_git_status();
        if self.task_cancellation_requested(task_id) {
            return Ok(crate::ProcessResult::empty_for_profile(
                ProcessOutcome::Cancelled,
                ProcessExecutionProfile::GitStatusV1,
            ));
        }
        if self
            .authorize_exec_command_once(task_id, turn_id, request.clone(), Duration::from_secs(60))
            .is_err()
        {
            let outcome = if self.task_cancellation_requested(task_id) {
                ProcessOutcome::Cancelled
            } else {
                ProcessOutcome::Denied
            };
            return Ok(crate::ProcessResult::empty_for_profile(
                outcome,
                ProcessExecutionProfile::GitStatusV1,
            ));
        }
        self.run_exec_command(task_id, turn_id, &request)
    }

    /// Executes the fixed process profile and synchronously forwards bounded output chunks.
    pub fn run_offline_cargo_tests_with_output_observer(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        test_filter: Option<&str>,
        observer: &mut dyn crate::ProcessOutputObserver,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        let task = self.running_workspace_task(task_id, turn_id)?;
        if crate::tools::process::validate_test_filter(test_filter).is_err() {
            return Ok(crate::ProcessResult::invalid_test_filter());
        }
        let state = self
            .process_grants
            .lock()
            .ok()
            .and_then(|grants| grants.get(&task_id).cloned());
        let Some(state) = state else {
            return Ok(crate::ProcessResult::denied(test_filter));
        };
        let grant = state.lock().ok().and_then(|state| {
            state
                .current
                .as_ref()
                .filter(|grant| grant.epoch == state.epoch)
                .cloned()
        });
        let Some(grant) = grant else {
            return Ok(crate::ProcessResult::denied(test_filter));
        };
        if grant.task_id != task_id
            || grant.direct_exec.is_some()
            || !grant.allows_filter(test_filter)
            || grant.expired()
            || grant.consumed
            || grant.epoch == 0
        {
            return Ok(crate::ProcessResult::denied(test_filter));
        }
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|error| WorkspaceReadError::File {
                message: error.message().to_owned(),
            })?;
        if !workspace_revision_fence_is_registered_for_root(&task.workspace_revision, root) {
            return Ok(crate::ProcessResult::denied(test_filter));
        }
        let (revision_guard, revision) =
            task.workspace_revision
                .begin_read()
                .map_err(|_| WorkspaceReadError::File {
                    message: "workspace revision state is unavailable".into(),
                })?;
        let _revision_guard = revision_guard;
        let intent = process_intent(&grant, self.id, test_filter, root, revision);
        let Ok(intent) = intent else {
            return Ok(crate::ProcessResult::denied(test_filter));
        };
        let Ok(expected_digest) = intent.digest() else {
            return Ok(crate::ProcessResult::denied(test_filter));
        };
        if grant.mode == GrantMode::OneShot && grant.approved_digest != Some(expected_digest) {
            return Ok(crate::ProcessResult::denied(test_filter));
        }
        #[cfg(test)]
        if self.test_process_results.borrow().contains_key(&task_id) {
            let authorized = state.lock().ok().is_some_and(|mut state| {
                matches!(
                    start_if_authorized(
                        &mut state,
                        &grant,
                        expected_digest,
                        Some(expected_digest),
                        || Ok::<(), ()>(()),
                    ),
                    Ok(())
                )
            });
            if !authorized {
                return Ok(crate::ProcessResult::denied_read_only_exec());
            }
            let mut process_results = self.test_process_results.borrow_mut();
            let Some(results) = process_results.get_mut(&task_id) else {
                return Ok(crate::ProcessResult::denied_read_only_exec());
            };
            self.test_process_filters
                .borrow_mut()
                .entry(task_id)
                .or_default()
                .push(test_filter.map(str::to_owned));
            return Ok(results
                .pop_front()
                .unwrap_or_else(|| crate::ProcessResult::denied(test_filter)));
        }
        let policy = Arc::clone(&grant.policy);
        let spawn_gate = process_spawn_gate(ProcessSpawnGateContext {
            permission_modes: Arc::clone(&self.permission_modes),
            state,
            expected: grant,
            expected_intent: intent,
            expected_digest,
            revision: Arc::clone(&task.workspace_revision),
            root: Arc::clone(root),
            session_id: self.id,
            test_filter: test_filter.map(str::to_owned),
        });
        Ok(crate::tools::process::run_observed(
            root,
            &policy,
            test_filter,
            spawn_gate,
            observer,
        ))
    }

    /// Executes one exactly approved direct-argv request through the existing process grant.
    pub fn run_offline_read_only_exec(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        request: &crate::tools::process::OfflineReadOnlyExecRequest,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        self.run_offline_read_only_exec_with_output_observer(
            task_id,
            turn_id,
            request,
            &mut crate::tools::process::discard_process_output,
        )
    }

    /// Executes one approved direct-argv request and synchronously forwards bounded output.
    pub fn run_offline_read_only_exec_with_output_observer(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        request: &crate::tools::process::OfflineReadOnlyExecRequest,
        observer: &mut dyn crate::ProcessOutputObserver,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        self.run_direct_sandbox_exec(
            task_id,
            turn_id,
            DirectExecIntent::ReadOnly(request.clone()),
            observer,
        )
    }

    /// Run one exactly approved offline action in a disposable workspace only.
    pub fn run_offline_bounded_workspace_exec(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        request: &crate::OfflineBoundedWorkspaceExecRequest,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        self.run_offline_bounded_workspace_exec_with_output_observer(
            task_id,
            turn_id,
            request,
            &mut crate::tools::process::discard_process_output,
        )
    }

    pub(crate) fn run_offline_bounded_workspace_exec_with_output_observer(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        request: &crate::OfflineBoundedWorkspaceExecRequest,
        observer: &mut dyn crate::ProcessOutputObserver,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        self.run_direct_sandbox_exec(
            task_id,
            turn_id,
            DirectExecIntent::BoundedWorkspace(request.clone()),
            observer,
        )
    }

    fn run_direct_sandbox_exec(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        request: DirectExecIntent,
        observer: &mut dyn crate::ProcessOutputObserver,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        let requirements = request.requirements();
        let profile = crate::contracts::process_execution::direct_exec_profile(&requirements);
        let denied =
            || crate::ProcessResult::empty_for_profile(crate::ProcessOutcome::Denied, profile);
        let task = self.running_workspace_task(task_id, turn_id)?;
        let state = self
            .process_grants
            .lock()
            .ok()
            .and_then(|grants| grants.get(&task_id).cloned());
        let Some(state) = state else {
            return Ok(denied());
        };
        let grant = state.lock().ok().and_then(|state| {
            state
                .current
                .as_ref()
                .filter(|grant| grant.epoch == state.epoch)
                .cloned()
        });
        let Some(grant) = grant else {
            return Ok(denied());
        };
        if grant.task_id != task_id
            || grant.scope != GrantScope::ExactIntent
            || grant.direct_exec.as_ref() != Some(&request)
            || grant.exact_filter.is_some()
            || grant.expired()
            || grant.consumed
            || grant.epoch == 0
        {
            return Ok(denied());
        }
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|error| WorkspaceReadError::File {
                message: error.message().to_owned(),
            })?;
        if !workspace_revision_fence_is_registered_for_root(&task.workspace_revision, root) {
            return Ok(denied());
        }
        let (revision_guard, revision) =
            task.workspace_revision
                .begin_read()
                .map_err(|_| WorkspaceReadError::File {
                    message: "workspace revision state is unavailable".into(),
                })?;
        let _revision_guard = revision_guard;
        let intent = process_intent(&grant, self.id, None, root, revision);
        let Ok(intent) = intent else {
            return Ok(denied());
        };
        let Ok(expected_digest) = intent.digest() else {
            return Ok(denied());
        };
        if grant.approved_digest != Some(expected_digest) {
            return Ok(denied());
        }
        #[cfg(test)]
        if self.test_process_results.borrow().contains_key(&task_id) {
            let authorized = state.lock().ok().is_some_and(|mut state| {
                matches!(
                    start_if_authorized(
                        &mut state,
                        &grant,
                        expected_digest,
                        Some(expected_digest),
                        || Ok::<(), ()>(()),
                    ),
                    Ok(())
                )
            });
            if !authorized {
                return Ok(denied());
            }
            let mut process_results = self.test_process_results.borrow_mut();
            let Some(results) = process_results.get_mut(&task_id) else {
                return Ok(denied());
            };
            self.test_process_filters
                .borrow_mut()
                .entry(task_id)
                .or_default()
                .push(None);
            let mut result = results.pop_front().unwrap_or_else(denied);
            result.profile = profile;
            return Ok(result);
        }
        let spawn_gate = process_spawn_gate(ProcessSpawnGateContext {
            permission_modes: Arc::clone(&self.permission_modes),
            state,
            expected: grant.clone(),
            expected_intent: intent,
            expected_digest,
            revision: Arc::clone(&task.workspace_revision),
            root: Arc::clone(root),
            session_id: self.id,
            test_filter: None,
        });
        Ok(crate::tools::process::run_sandbox_direct_exec_observed(
            root,
            &grant.policy,
            requirements,
            spawn_gate,
            observer,
        ))
    }

    /// Runs one danger-full-access `exec_command` and synchronously forwards bounded output.
    /// Host consent and task generation are checked before the runner and again at spawn.
    fn run_danger_full_access_exec_command_with_output_observer(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        request: &crate::tools::process::HostProcessRequest,
        observer: &mut dyn crate::ProcessOutputObserver,
        owner_wait: Option<&mut dyn FnMut() -> std::ops::ControlFlow<()>>,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        let task = self.running_workspace_task(task_id, turn_id)?;
        let workspace = task
            .workspace_root
            .as_ref()
            .map_err(|error| WorkspaceReadError::File {
                message: format!("task workspace could not be resolved: {}", error.message()),
            })?;
        let request = request.resolve_working_directory(workspace.path());
        let lease = match task.workspace_revision.begin_process_session() {
            Ok(lease) => lease,
            Err(()) => return Ok(crate::ProcessResult::denied_host_process()),
        };
        let (generation, cancellation, resources) = {
            let Ok(mut snapshots) = self.permission_modes.lock() else {
                return Ok(crate::ProcessResult::denied_host_process());
            };
            let Some(snapshot) = snapshots.get_mut(&task_id) else {
                return Ok(crate::ProcessResult::denied_host_process());
            };
            if snapshot.host_process_recovery_hold {
                return Ok(crate::ProcessResult::host_process_recovery_hold());
            }
            if !full_access_host_start_available(snapshot) {
                return Ok(crate::ProcessResult::denied_host_process());
            }
            let cancellation = Arc::clone(&snapshot.task_cancellation);
            snapshot.active_host_cancellation = Some(Arc::clone(&cancellation));
            (snapshot.generation, cancellation, snapshot.policy.resources)
        };

        let spawn_gate = full_access_host_spawn_gate(
            Arc::clone(&self.permission_modes),
            task_id,
            generation,
            Arc::clone(&cancellation),
        );

        let session = crate::tools::process::ProcessSessionLaunch {
            #[cfg(target_os = "linux")]
            network_acknowledgement: None,
            #[cfg(target_os = "linux")]
            network_dns_authorization: None,
            owner_wait,
            registry: &self.process_sessions,
            owner: crate::tools::process::ProcessSessionOwner {
                task_id,
                turn_id,
                generation,
            },
            yield_time: Duration::from_millis(request.yield_time_ms()),
            max_output_tokens: request.max_output_tokens(),
            cleanup_barrier: None,
            finalizer: None,
            sandbox_evidence: None,
            guard: Some(Box::new(lease)),
        };

        let mut result = crate::tools::process::run_host_process_with_session(
            &request,
            resources,
            Arc::clone(&cancellation),
            spawn_gate,
            observer,
            Some(session),
        );
        if result.outcome != crate::ProcessOutcome::Running
            && process_may_have_changed_workspace(&result.outcome)
            && (!result.cleanup_confirmed
                || task
                    .workspace_revision
                    .record_terminal_process_effect()
                    .is_err())
        {
            result.outcome = crate::ProcessOutcome::OutcomeUnknown;
            result.recovery_hold = true;
            result.diagnostic = Some(
                "the command may have changed the workspace, but its revision could not be advanced; task execution is held for recovery".into(),
            );
        }
        if let Ok(mut snapshots) = self.permission_modes.lock() {
            if let Some(snapshot) = snapshots.get_mut(&task_id) {
                snapshot.exec_command_grant = None;
                if result.outcome != crate::ProcessOutcome::Running {
                    if snapshot
                        .active_host_cancellation
                        .as_ref()
                        .is_some_and(|active| Arc::ptr_eq(active, &cancellation))
                    {
                        snapshot.active_host_cancellation = None;
                    }
                    if result.recovery_hold
                        || (process_may_have_changed_workspace(&result.outcome)
                            && !result.cleanup_confirmed)
                    {
                        snapshot.host_process_recovery_hold = true;
                    }
                }
            }
        }
        Ok(result)
    }

    /// Run `exec_command` through the shared task policy. Danger Full Access uses its
    /// separately confirmed host backend; external-sandbox keeps its caller-owned boundary;
    /// managed sandbox requests require an exact one-shot grant.
    pub(crate) fn run_exec_command(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        request: &crate::tools::process::HostProcessRequest,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        self.run_exec_command_with_output_observer(
            task_id,
            turn_id,
            request,
            &mut crate::tools::process::discard_process_output,
        )
    }

    pub(crate) fn run_exec_command_with_output_observer(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        request: &crate::tools::process::HostProcessRequest,
        observer: &mut dyn crate::ProcessOutputObserver,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        self.run_exec_command_with_owner_wait(task_id, turn_id, request, observer, None)
    }

    pub(crate) fn run_exec_command_with_owner_wait(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        request: &crate::tools::process::HostProcessRequest,
        observer: &mut dyn crate::ProcessOutputObserver,
        owner_wait: Option<&mut dyn FnMut() -> std::ops::ControlFlow<()>>,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        use crate::tools::permission_policy::SandboxMode;

        let is_bounded_git_status = request.is_bounded_git_status();
        let Some(task_policy) = self.task_execution_policy(task_id) else {
            return Ok(if is_bounded_git_status {
                crate::ProcessResult::empty_for_profile(
                    crate::ProcessOutcome::Denied,
                    crate::ProcessExecutionProfile::GitStatusV1,
                )
            } else {
                crate::ProcessResult::denied_sandbox_exec_command()
            });
        };
        if !is_bounded_git_status && task_policy.sandbox == SandboxMode::DangerFullAccess {
            return self.run_danger_full_access_exec_command_with_output_observer(
                task_id, turn_id, request, observer, owner_wait,
            );
        }
        let denied = || {
            if is_bounded_git_status {
                crate::ProcessResult::empty_for_profile(
                    crate::ProcessOutcome::Denied,
                    crate::ProcessExecutionProfile::GitStatusV1,
                )
            } else if task_policy.sandbox == SandboxMode::ExternalSandbox {
                crate::ProcessResult::empty_for_profile(
                    crate::ProcessOutcome::Denied,
                    crate::ProcessExecutionProfile::ExternalSandboxExecCommandV1,
                )
            } else {
                crate::ProcessResult::denied_sandbox_exec_command()
            }
        };

        let task = self.running_workspace_task(task_id, turn_id)?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|error| WorkspaceReadError::File {
                message: format!("task workspace could not be resolved: {}", error.message()),
            })?;
        if !workspace_revision_fence_is_registered_for_root(&task.workspace_revision, root) {
            return Ok(denied());
        }
        let (revision_lease, workspace_revision) =
            match task.workspace_revision.begin_process_read() {
                Ok(lease) => lease,
                Err(()) => return Ok(denied()),
            };
        let workspace_identity = match root.identity() {
            Ok(identity) => identity,
            Err(_) => return Ok(denied()),
        };
        let resolved_request = request.resolve_working_directory(root.path());
        let ConsumedExecAuthorization {
            effective_policy: policy,
            policy: authorized_policy,
            generation,
            authorization_gate,
            start_gate,
            signal_pending,
            cancellation,
        } = match self.consume_exec_command_authorization(
            task_id,
            turn_id,
            request,
            workspace_identity,
            workspace_revision,
        ) {
            Ok(grant) => grant,
            Err(_) => return Ok(denied()),
        };
        #[cfg(target_os = "linux")]
        let mut policy = policy;
        let spawn_gate_context = ExecCommandSpawnGateContext {
            permission_modes: Arc::clone(&self.permission_modes),
            authorization_gate,
            start_gate,
            signal_pending,
            task_id,
            turn_id,
            generation,
            expected_policy: authorized_policy.clone(),
            request: request.clone(),
            workspace_identity,
            workspace_revision,
            cancellation: Arc::clone(&cancellation),
        };

        // Resource planning uses only the host-selected process contract. Command text, argv and
        // model output do not select a larger workload class or policy.
        #[cfg(target_os = "linux")]
        let adaptive_reservation = if matches!(
            policy.sandbox,
            SandboxMode::ReadOnly | SandboxMode::WorkspaceWrite
        ) && (is_bounded_git_status
            || policy.resources.has_hard_limits())
        {
            let workload = if is_bounded_git_status {
                crate::tools::adaptive_resources::ExecutionWorkload::BoundedGitStatus
            } else {
                crate::tools::adaptive_resources::ExecutionWorkload::GeneralCommand
            };
            match self.process_sessions.reserve_adaptive_resources(
                workload,
                policy.resources,
                crate::tools::permission_policy::ProcessResourceSupport {
                    cpu: true,
                    memory: true,
                    processes: true,
                },
            ) {
                Ok(reservation) => {
                    policy = match policy.with_resource_ceiling(reservation.limits()) {
                        Ok(policy) => policy,
                        Err(error) => {
                            let profile = if is_bounded_git_status {
                                crate::ProcessExecutionProfile::GitStatusV1
                            } else {
                                crate::ProcessExecutionProfile::SandboxedExecCommandV1
                            };
                            return Ok(self.failed_exec_command_admission(
                                task_id,
                                generation,
                                &cancellation,
                                profile,
                                error.into(),
                            ));
                        }
                    };
                    Some(reservation)
                }
                Err(error) => {
                    let profile = if is_bounded_git_status {
                        crate::ProcessExecutionProfile::GitStatusV1
                    } else {
                        crate::ProcessExecutionProfile::SandboxedExecCommandV1
                    };
                    return Ok(self.failed_exec_command_admission(
                        task_id,
                        generation,
                        &cancellation,
                        profile,
                        error.into(),
                    ));
                }
            }
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let adaptive_reservation: Option<()> = None;

        let process_guard = revision_lease.process_lease();
        let mut result = if is_bounded_git_status {
            let spawn_gate = exec_command_spawn_gate(spawn_gate_context);
            let result = crate::tools::process::run_git_status_with_output_observer(
                root,
                policy.resources,
                Arc::clone(&cancellation),
                spawn_gate,
                // This profile promises an all-or-nothing, validated porcelain result.
                // Partial bytes and diagnostics from a rejected status are not releasable.
                &mut crate::tools::process::discard_process_output,
            );
            drop((process_guard, adaptive_reservation));
            result
        } else {
            let process_session = crate::tools::process::ProcessSessionLaunch {
                #[cfg(target_os = "linux")]
                network_acknowledgement: policy.network.requires_native_scope().then(|| {
                    let context = spawn_gate_context.clone();
                    Box::new(move |ack: &mut dyn FnMut() -> std::io::Result<()>| {
                        context.run_authorized_start(ack)
                    }) as _
                }),
                #[cfg(target_os = "linux")]
                network_dns_authorization: matches!(
                    policy.network,
                    crate::tools::permission_policy::NetworkPolicy::Scoped(_)
                )
                .then(|| {
                    let context = spawn_gate_context.clone();
                    Box::new(move |authorize: &mut dyn FnMut() -> std::io::Result<()>| {
                        context.run_authorized_start(authorize)
                    }) as _
                }),
                owner_wait,
                registry: &self.process_sessions,
                owner: crate::tools::process::ProcessSessionOwner {
                    task_id,
                    turn_id,
                    generation,
                },
                yield_time: Duration::from_millis(request.yield_time_ms()),
                max_output_tokens: request.max_output_tokens(),
                cleanup_barrier: None,
                finalizer: None,
                sandbox_evidence: None,
                guard: Some(Box::new((process_guard, adaptive_reservation))),
            };
            if authorized_policy.sandbox == SandboxMode::ExternalSandbox {
                let spawn_gate = exec_command_spawn_gate(spawn_gate_context);
                crate::tools::process::run_external_sandbox_exec_command_with_session(
                    &resolved_request,
                    authorized_policy.resources,
                    Arc::clone(&cancellation),
                    spawn_gate,
                    observer,
                    Some(process_session),
                )
            } else {
                let spawn_gate = exec_command_spawn_gate(spawn_gate_context);
                crate::tools::process::run_sandboxed_exec_command_with_session(
                    &resolved_request,
                    root,
                    policy,
                    Arc::clone(&cancellation),
                    spawn_gate,
                    observer,
                    Some(process_session),
                )
            }
        };
        drop(revision_lease);

        if !is_bounded_git_status
            && result.outcome != crate::ProcessOutcome::Running
            && process_may_have_changed_workspace(&result.outcome)
            && (!result.cleanup_confirmed
                || task
                    .workspace_revision
                    .record_terminal_process_effect()
                    .is_err())
        {
            result.outcome = crate::ProcessOutcome::OutcomeUnknown;
            result.recovery_hold = true;
            result.diagnostic = Some(
                "the command may have changed the workspace, but its revision could not be advanced; task execution is held for recovery".into(),
            );
        }
        if let Ok(mut snapshots) = self.permission_modes.lock() {
            if let Some(snapshot) = snapshots.get_mut(&task_id) {
                snapshot.exec_command_grant = None;
                if result.outcome != crate::ProcessOutcome::Running {
                    if snapshot
                        .active_host_cancellation
                        .as_ref()
                        .is_some_and(|active| Arc::ptr_eq(active, &cancellation))
                    {
                        snapshot.active_host_cancellation = None;
                    }
                    if result.recovery_hold
                        || (!is_bounded_git_status
                            && process_may_have_changed_workspace(&result.outcome)
                            && !result.cleanup_confirmed)
                    {
                        snapshot.host_process_recovery_hold = true;
                    }
                }
            }
        }
        Ok(result)
    }

    /// Retire the consumed one-shot grant when planning fails before a native process session is
    /// created. The ordinary process completion path performs this cleanup after launch; an
    /// admission refusal must release the same task slot so a later approved attempt can retry.
    #[cfg(target_os = "linux")]
    fn failed_exec_command_admission(
        &self,
        task_id: Uuid,
        generation: u64,
        cancellation: &Arc<AtomicBool>,
        profile: crate::ProcessExecutionProfile,
        diagnostic: String,
    ) -> crate::ProcessResult {
        if let Ok(mut snapshots) = self.permission_modes.lock() {
            if let Some(snapshot) = snapshots.get_mut(&task_id) {
                let owns_active_slot = snapshot.generation == generation
                    && snapshot
                        .active_host_cancellation
                        .as_ref()
                        .is_some_and(|active| Arc::ptr_eq(active, cancellation));
                if owns_active_slot {
                    snapshot.active_host_cancellation = None;
                    if snapshot
                        .exec_command_grant
                        .as_ref()
                        .is_some_and(|grant| grant.generation == generation && grant.consumed)
                    {
                        snapshot.exec_command_grant = None;
                    }
                }
            }
        }
        let mut result = crate::ProcessResult::empty_for_profile(
            crate::ProcessOutcome::HostExecutionUnavailable,
            profile,
        );
        result.diagnostic = Some(diagnostic);
        result
    }

    /// Continue one exact task and turn bound native sandbox process session.
    #[cfg(test)]
    pub(crate) fn write_stdin(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        process_id: i32,
        chars: &str,
        yield_time_ms: u64,
        max_output_tokens: Option<usize>,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        self.write_stdin_with_owner_wait(
            task_id,
            turn_id,
            process_id,
            chars,
            yield_time_ms,
            max_output_tokens,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(test)]
    pub(crate) fn write_stdin_with_owner_wait(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        process_id: i32,
        chars: &str,
        yield_time_ms: u64,
        max_output_tokens: Option<usize>,
        owner_wait: Option<&mut dyn FnMut() -> std::ops::ControlFlow<()>>,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        self.write_stdin_with_owner_wait_and_output(
            task_id,
            turn_id,
            process_id,
            chars,
            yield_time_ms,
            max_output_tokens,
            owner_wait,
            &mut crate::tools::process::discard_process_output,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_stdin_with_owner_wait_and_output(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        process_id: i32,
        chars: &str,
        yield_time_ms: u64,
        max_output_tokens: Option<usize>,
        owner_wait: Option<&mut dyn FnMut() -> std::ops::ControlFlow<()>>,
        observer: &mut dyn crate::ProcessOutputObserver,
    ) -> Result<crate::ProcessResult, WorkspaceReadError> {
        let task = self.running_workspace_task(task_id, turn_id)?;
        let background = self.consume_background_interaction(
            task_id,
            turn_id,
            process_id,
            chars,
            yield_time_ms,
            max_output_tokens,
        );
        let owner = if let Some((owner, _)) = &background {
            *owner
        } else {
            let Ok(snapshots) = self.permission_modes.lock() else {
                return Ok(crate::ProcessResult::denied_sandbox_exec_command());
            };
            let Some(snapshot) = snapshots.get(&task_id) else {
                return Ok(crate::ProcessResult::denied_sandbox_exec_command());
            };
            let Some(cancellation) = snapshot.active_host_cancellation.as_ref() else {
                return Ok(crate::ProcessResult::denied_sandbox_exec_command());
            };
            if cancellation.load(Ordering::SeqCst) || snapshot.host_process_recovery_hold {
                return Ok(crate::ProcessResult::denied_sandbox_exec_command());
            }
            crate::tools::process::ProcessSessionOwner {
                task_id,
                turn_id,
                generation: snapshot.generation,
            }
        };
        let inactive_session = || {
            let profile = self.task_execution_policy(task_id).map_or(
                crate::ProcessExecutionProfile::SandboxedExecCommandV1,
                |policy| match policy.sandbox {
                    crate::tools::permission_policy::SandboxMode::DangerFullAccess => {
                        crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1
                    }
                    crate::tools::permission_policy::SandboxMode::ExternalSandbox => {
                        crate::ProcessExecutionProfile::ExternalSandboxExecCommandV1
                    }
                    _ => crate::ProcessExecutionProfile::SandboxedExecCommandV1,
                },
            );
            let mut denied =
                crate::ProcessResult::empty_for_profile(crate::ProcessOutcome::Denied, profile);
            denied.diagnostic = Some("process session is not active for this task and turn".into());
            denied
        };
        if !self.process_sessions.contains(process_id, owner) {
            return Ok(inactive_session());
        }
        let request = crate::tools::process::ProcessSessionPoll {
            process_id,
            owner,
            input: Some(chars.as_bytes()),
            close_stdin: false,
            yield_time: Some(Duration::from_millis(yield_time_ms)),
            max_output_tokens,
            initial_exec: false,
            empty_poll: chars.is_empty(),
        };
        let cancellation = background
            .as_ref()
            .map(|(_, cancellation)| cancellation.as_ref());
        let result = match owner_wait {
            Some(hook) => self.process_sessions.poll_with_owner_wait(
                request,
                observer,
                cancellation,
                Some(hook),
            ),
            None => self.process_sessions.poll_with_interaction_cancellation(
                request,
                observer,
                cancellation,
            ),
        };
        let mut result = match result {
            Ok(result) => result,
            // An earlier poll or revocation removed the exact entry while this
            // request waited for its interaction lock; no process state is unknown.
            Err(crate::ProcessOutcome::Denied) => return Ok(inactive_session()),
            Err(outcome) => {
                let profile = self.task_execution_policy(task_id).map_or(
                    crate::ProcessExecutionProfile::SandboxedExecCommandV1,
                    |policy| match policy.sandbox {
                        crate::tools::permission_policy::SandboxMode::DangerFullAccess => {
                            crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1
                        }
                        crate::tools::permission_policy::SandboxMode::ExternalSandbox => {
                            crate::ProcessExecutionProfile::ExternalSandboxExecCommandV1
                        }
                        _ => crate::ProcessExecutionProfile::SandboxedExecCommandV1,
                    },
                );
                self.process_sessions.terminate(
                    process_id,
                    owner,
                    crate::ProcessOutcome::OutcomeUnknown,
                );
                let mut failed = crate::ProcessResult::empty_for_profile(
                    crate::ProcessOutcome::OutcomeUnknown,
                    profile,
                );
                failed.recovery_hold = true;
                failed.diagnostic = Some(format!(
                    "active process session could not be polled ({outcome:?}); termination was requested"
                ));
                failed
            }
        };

        if result.outcome != crate::ProcessOutcome::Running
            && process_may_have_changed_workspace(&result.outcome)
            && (!result.cleanup_confirmed
                || task
                    .workspace_revision
                    .record_terminal_process_effect()
                    .is_err())
        {
            result.outcome = crate::ProcessOutcome::OutcomeUnknown;
            result.recovery_hold = true;
            result.diagnostic = Some(
                "the command may have changed the workspace, but its revision could not be advanced; task execution is held for recovery".into(),
            );
        }
        if result.outcome != crate::ProcessOutcome::Running {
            if let Ok(mut snapshots) = self.permission_modes.lock() {
                if let Some(snapshot) = snapshots.get_mut(&owner.task_id) {
                    snapshot.active_host_cancellation = None;
                    if result.recovery_hold
                        || (process_may_have_changed_workspace(&result.outcome)
                            && !result.cleanup_confirmed)
                    {
                        snapshot.host_process_recovery_hold = true;
                    }
                }
                if result.recovery_hold || !result.cleanup_confirmed {
                    if let Some(snapshot) = snapshots.get_mut(&task_id) {
                        snapshot.host_process_recovery_hold = true;
                    }
                }
            }
        }
        Ok(result)
    }

    #[cfg(test)]
    pub(crate) fn queue_offline_cargo_results_for_test(
        &mut self,
        task_id: Uuid,
        results: impl IntoIterator<Item = crate::ProcessResult>,
    ) {
        self.test_process_results
            .borrow_mut()
            .insert(task_id, results.into_iter().collect());
    }

    #[cfg(test)]
    pub(crate) fn offline_cargo_filters_for_test(&self, task_id: Uuid) -> Vec<Option<String>> {
        self.test_process_filters
            .borrow()
            .get(&task_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Roll back only a read-only chat submission whose initial event was
    /// never accepted. The synchronous host guarantees that no model or
    /// workspace action ran. Never replace historical tasks or their epoch.
    pub(crate) fn rollback_unadmitted_chat(
        &mut self,
        previous_count: usize,
        initial: bool,
        initial_description: &str,
    ) -> Result<(), &'static str> {
        let reset_initial = initial && previous_count == 1 && self.tasks.len() == 1;
        let appended = self.tasks.len() == previous_count.saturating_add(1);
        if !reset_initial && !appended {
            return if self.tasks.len() == previous_count {
                Ok(())
            } else {
                Err("chat admission task count changed")
            };
        }
        let task = self.tasks.last().ok_or("chat admission task missing")?;
        if reset_initial && task.state == TaskState::Pending && task.turns.is_empty() {
            return Ok(());
        }
        if !matches!(task.state, TaskState::Pending | TaskState::Running)
            || !task.activity_history.is_empty()
            || task.turns.iter().any(|turn| {
                turn.outcome.is_some()
                    || !turn.activity_history.is_empty()
                    || !matches!(turn.state, TurnState::Pending | TurnState::Running)
            })
        {
            return Err("cannot roll back an executed chat task");
        }
        let task_id = task.id;
        let grants = self
            .process_grants
            .get_mut()
            .map_err(|_| "task grant state is unavailable")?;
        if grants.contains_key(&task_id) {
            return Err("cannot roll back a task with process grants");
        }
        {
            let mut snapshots = self
                .permission_modes
                .lock()
                .map_err(|_| "task permission state is unavailable")?;
            if snapshots
                .get(&task_id)
                .is_some_and(|snapshot| snapshot.active_host_cancellation.is_some())
            {
                return Err("cannot roll back a task with active host work");
            }
            if let Some(snapshot) = snapshots.remove(&task_id) {
                snapshot.task_cancellation.store(true, Ordering::SeqCst);
            }
        }
        if reset_initial {
            let task = self.tasks.last_mut().ok_or("chat admission task missing")?;
            task.description = Arc::new(initial_description.to_owned());
            task.state = TaskState::Pending;
            task.events.clear();
            task.history.clear();
            Arc::make_mut(&mut task.turns).clear();
        } else {
            let _ = self.tasks.pop();
        }
        Ok(())
    }

    /// Returns the tasks in creation order as a read-only slice.
    pub fn list_tasks(&self) -> &[Task] {
        &self.tasks
    }
}

fn process_intent(
    grant: &ProcessGrant,
    session_id: Uuid,
    test_filter: Option<&str>,
    root: &WorkspaceRoot,
    revision: u64,
) -> Result<ProcessIntent, &'static str> {
    let identity = root
        .identity()
        .map_err(|_| "workspace identity is unavailable")?;
    let facts = match grant.direct_exec.as_ref() {
        Some(DirectExecIntent::ReadOnly(request)) => grant
            .policy
            .authorization_facts_for_read_only_exec(request)?,
        Some(DirectExecIntent::BoundedWorkspace(request)) => grant
            .policy
            .authorization_facts_for_direct_exec(request.requirements().clone())?,
        None => grant.policy.authorization_facts()?,
    };
    Ok(ProcessIntent::for_grant(
        grant,
        session_id,
        test_filter,
        identity,
        revision,
        facts,
    ))
}

fn workspace_revision_fence_is_registered_for_root(
    revision: &Arc<WorkspaceRevisionFence>,
    root: &WorkspaceRoot,
) -> bool {
    let Ok(identity) = root.identity() else {
        return false;
    };
    WorkspaceRevisionFence::is_registered_for_identity(revision, identity)
}

struct ProcessSpawnGateContext {
    permission_modes: Arc<Mutex<std::collections::HashMap<Uuid, TaskPermissionSnapshot>>>,
    state: Arc<Mutex<ProcessGrantState>>,
    expected: ProcessGrant,
    expected_intent: ProcessIntent,
    expected_digest: [u8; 32],
    revision: Arc<WorkspaceRevisionFence>,
    root: Arc<WorkspaceRoot>,
    session_id: Uuid,
    test_filter: Option<String>,
}

fn process_spawn_gate(context: ProcessSpawnGateContext) -> SpawnAuthorizationGate {
    let ProcessSpawnGateContext {
        permission_modes,
        state,
        expected,
        expected_intent,
        expected_digest,
        revision,
        root,
        session_id,
        test_filter,
    } = context;
    Box::new(move |command, spawn_action| {
        if !workspace_revision_fence_is_registered_for_root(&revision, &root) {
            return Err(SpawnGateError::Denied);
        }
        // A fixed profile cannot apply generic host ceilings. Hold the
        // authority snapshot through the existing final spawn gate, so a
        // concurrent policy change cannot make this a silent exception.
        let Ok(snapshots) = permission_modes.lock() else {
            return Err(SpawnGateError::Denied);
        };
        if snapshots.get(&expected.task_id).is_some_and(|snapshot| {
            snapshot.policy.resources.has_explicit_limits()
                || snapshot.policy.network.requires_native_scope()
        }) {
            return Err(SpawnGateError::Denied);
        }
        let Ok(mut state) = state.lock() else {
            return Err(SpawnGateError::Denied);
        };
        if !launch_command_matches_intent(&command, &expected_intent) {
            return Err(SpawnGateError::Denied);
        }
        if state.epoch != expected.epoch
            || expected.grant_id != expected_intent.grant_id
            || expected.epoch != expected_intent.grant_epoch
            || expected.mode != expected_intent.mode
            || expected.scope != expected_intent.scope
            || expected.task_id != expected_intent.task_id
            || session_id != expected_intent.session_id
        {
            return Err(SpawnGateError::Denied);
        }
        let Some(active) = state.current.as_ref() else {
            return Err(SpawnGateError::Denied);
        };
        let active_scope_matches = if expected.direct_exec.is_some() {
            active.scope == GrantScope::ExactIntent
                && active.direct_exec == expected.direct_exec
                && test_filter.is_none()
        } else {
            active.allows_filter(test_filter.as_deref())
        };
        if active.task_id != expected.task_id
            || active.grant_id != expected.grant_id
            || active.epoch != expected.epoch
            || active.mode != expected.mode
            || active.scope != expected.scope
            || active.exact_filter != expected.exact_filter
            || active.direct_exec != expected.direct_exec
            || active.expiry != expected.expiry
            || !active_scope_matches
            || active.expired()
            || !Arc::ptr_eq(&active.policy, &expected.policy)
        {
            return Err(SpawnGateError::Denied);
        }
        let current_intent = process_intent(
            active,
            session_id,
            test_filter.as_deref(),
            &root,
            revision.current_revision(),
        )
        .ok();
        let current_digest = current_intent.and_then(|intent| intent.digest().ok());
        if expected_intent.digest().ok() != Some(expected_digest) {
            return Err(SpawnGateError::Denied);
        }
        match start_if_authorized(
            &mut state,
            &expected,
            expected_digest,
            current_digest,
            || spawn_action(command),
        ) {
            Ok(child) => Ok(child),
            Err(ProcessStartError::Denied) => Err(SpawnGateError::Denied),
            Err(ProcessStartError::Spawn(error)) => Err(SpawnGateError::Spawn(error)),
        }
    })
}

fn full_access_host_spawn_gate(
    permission_modes: Arc<Mutex<std::collections::HashMap<Uuid, TaskPermissionSnapshot>>>,
    task_id: Uuid,
    generation: u64,
    cancellation: Arc<AtomicBool>,
) -> SpawnAuthorizationGate {
    Box::new(move |command, spawn_action| {
        let start_gate = permission_modes.lock().ok().and_then(|snapshots| {
            snapshots
                .get(&task_id)
                .map(|snapshot| Arc::clone(&snapshot.start_gate))
        });
        let Some(start_gate) = start_gate else {
            return Err(SpawnGateError::Denied);
        };
        let Ok(_start_gate) = start_gate.lock() else {
            return Err(SpawnGateError::Denied);
        };
        let Ok(snapshots) = permission_modes.lock() else {
            return Err(SpawnGateError::Denied);
        };
        let authorized = snapshots.get(&task_id).is_some_and(|snapshot| {
            snapshot.generation == generation
                && snapshot.policy.sandbox
                    == crate::tools::permission_policy::SandboxMode::DangerFullAccess
                && snapshot.policy.network
                    == crate::tools::permission_policy::NetworkPolicy::Enabled
                && !snapshot.signal_pending.load(Ordering::SeqCst)
                && snapshot
                    .active_host_cancellation
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &cancellation))
                && !cancellation.load(Ordering::SeqCst)
        });
        if !authorized {
            return Err(SpawnGateError::Denied);
        }
        // Keep the snapshot lock through spawn so a mode change cannot race between the
        // generation check and process creation. A later change signals the runner token.
        spawn_action(command).map_err(SpawnGateError::Spawn)
    })
}

#[derive(Clone)]
struct ExecCommandSpawnGateContext {
    permission_modes: Arc<Mutex<std::collections::HashMap<Uuid, TaskPermissionSnapshot>>>,
    authorization_gate: Arc<Mutex<()>>,
    start_gate: Arc<Mutex<()>>,
    signal_pending: Arc<AtomicBool>,
    task_id: Uuid,
    turn_id: Uuid,
    generation: u64,
    expected_policy: crate::tools::permission_policy::TaskExecutionPolicy,

    request: crate::tools::process::HostProcessRequest,
    workspace_identity: crate::tools::FileIdentity,
    workspace_revision: u64,
    cancellation: Arc<AtomicBool>,
}

impl ExecCommandSpawnGateContext {
    /// Serializes quick process-start effects and the final payload ACK with cancellation and
    /// policy revocation. The shared permission map is released before performing the effect.
    fn run_authorized_start<T>(
        &self,
        action: impl FnOnce() -> std::io::Result<T>,
    ) -> Result<T, SpawnGateError> {
        let Ok(_task_gate) = self.authorization_gate.lock() else {
            return Err(SpawnGateError::Denied);
        };
        let Ok(_start_gate) = self.start_gate.lock() else {
            return Err(SpawnGateError::Denied);
        };
        self.run_authorized_under_task_gate(action)
    }

    fn run_authorized_under_task_gate<T>(
        &self,
        action: impl FnOnce() -> std::io::Result<T>,
    ) -> Result<T, SpawnGateError> {
        let Ok(snapshots) = self.permission_modes.lock() else {
            return Err(SpawnGateError::Denied);
        };
        let authorized = snapshots.get(&self.task_id).is_some_and(|snapshot| {
            snapshot.generation == self.generation
                && Arc::ptr_eq(&snapshot.authorization_gate, &self.authorization_gate)
                && Arc::ptr_eq(&snapshot.start_gate, &self.start_gate)
                && Arc::ptr_eq(&snapshot.signal_pending, &self.signal_pending)
                && snapshot.policy == self.expected_policy
                && snapshot.policy.sandbox
                    != crate::tools::permission_policy::SandboxMode::DangerFullAccess
                && !snapshot.task_cancellation.load(Ordering::SeqCst)
                && !snapshot.signal_pending.load(Ordering::SeqCst)
                && snapshot
                    .active_host_cancellation
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &self.cancellation))
                && !snapshot.host_process_recovery_hold
                && snapshot.exec_command_grant.as_ref().is_some_and(|grant| {
                    grant.turn_id == self.turn_id
                        && grant.request == self.request
                        && grant.workspace_identity == self.workspace_identity
                        && grant.workspace_revision == self.workspace_revision
                        && grant.generation == self.generation
                        && grant.consumed
                        && std::time::Instant::now() < grant.expires_at
                })
                && !self.cancellation.load(Ordering::SeqCst)
        });
        if !authorized {
            return Err(SpawnGateError::Denied);
        }
        drop(snapshots);
        if self.signal_pending.load(Ordering::SeqCst) || self.cancellation.load(Ordering::SeqCst) {
            return Err(SpawnGateError::Denied);
        }
        action().map_err(SpawnGateError::Spawn)
    }
}

/// Cancellation first linearizes with quick start effects, then signals the shared token used by
/// slow waits. The gate is independent of the authorization gate so DNS waits remain cancellable.
fn signal_task_cancellation(
    start_gate: &Mutex<()>,
    task_cancellation: &AtomicBool,
    host_cancellation: Option<&AtomicBool>,
) {
    let _start_gate = start_gate.lock().ok();
    task_cancellation.store(true, Ordering::SeqCst);
    if let Some(host_cancellation) = host_cancellation {
        host_cancellation.store(true, Ordering::SeqCst);
    }
}

fn exec_command_spawn_gate<T: 'static>(
    context: ExecCommandSpawnGateContext,
) -> SpawnAuthorizationGate<T> {
    Box::new(move |command, spawn_action| context.run_authorized_start(|| spawn_action(command)))
}

fn full_access_host_start_available(snapshot: &TaskPermissionSnapshot) -> bool {
    snapshot.policy.sandbox == crate::tools::permission_policy::SandboxMode::DangerFullAccess
        && snapshot.policy.network == crate::tools::permission_policy::NetworkPolicy::Enabled
        && !snapshot.host_process_recovery_hold
        && snapshot.active_host_cancellation.is_none()
}

fn process_may_have_changed_workspace(outcome: &crate::ProcessOutcome) -> bool {
    !matches!(
        outcome,
        crate::ProcessOutcome::Denied
            | crate::ProcessOutcome::SandboxUnavailable
            | crate::ProcessOutcome::SandboxSetupFailed
            | crate::ProcessOutcome::HostExecutionUnavailable
    )
}

#[cfg(test)]
mod exec_authorization_gate_tests {
    use super::{
        signal_task_cancellation, ExecCommandGrant, ExecCommandSpawnGateContext,
        TaskPermissionSnapshot,
    };
    use crate::tools::permission_policy::TaskExecutionPolicy;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::Duration;
    use uuid::Uuid;

    #[test]
    fn authorized_effect_does_not_hold_the_shared_permission_map() {
        let task_id = Uuid::new_v4();
        let other_task_id = Uuid::new_v4();
        let turn_id = Uuid::new_v4();
        let workspace = tempfile::tempdir().unwrap();
        let root = crate::tools::capture_workspace_root_at(workspace.path()).unwrap();
        let workspace_identity = root.identity().unwrap();
        let request = crate::tools::process::HostProcessRequest::new_direct_argv(
            "/bin/true".into(),
            Vec::new(),
            Some(workspace.path().display().to_string()),
        )
        .unwrap();
        let policy = TaskExecutionPolicy::default();
        let cancellation = Arc::new(AtomicBool::new(false));
        let authorization_gate = Arc::new(Mutex::new(()));
        let start_gate = Arc::new(Mutex::new(()));
        let signal_pending = Arc::new(AtomicBool::new(false));
        let permission_modes = Arc::new(Mutex::new(std::collections::HashMap::from([
            (
                task_id,
                TaskPermissionSnapshot {
                    policy: policy.clone(),
                    generation: 1,
                    authorization_gate: Arc::clone(&authorization_gate),
                    start_gate: Arc::clone(&start_gate),
                    task_cancellation: Arc::clone(&cancellation),
                    signal_pending: Arc::clone(&signal_pending),
                    exec_command_grant: Some(ExecCommandGrant {
                        turn_id,
                        request: request.clone(),
                        workspace_identity,
                        workspace_revision: 7,
                        generation: 1,
                        expires_at: std::time::Instant::now() + Duration::from_secs(60),
                        consumed: true,
                    }),
                    active_host_cancellation: Some(Arc::clone(&cancellation)),
                    host_process_recovery_hold: false,
                },
            ),
            (
                other_task_id,
                TaskPermissionSnapshot {
                    policy: policy.clone(),
                    generation: 1,
                    authorization_gate: Arc::new(Mutex::new(())),
                    start_gate: Arc::new(Mutex::new(())),
                    task_cancellation: Arc::new(AtomicBool::new(false)),
                    signal_pending: Arc::new(AtomicBool::new(false)),
                    exec_command_grant: None,
                    active_host_cancellation: None,
                    host_process_recovery_hold: false,
                },
            ),
        ])));
        let context = ExecCommandSpawnGateContext {
            permission_modes: Arc::clone(&permission_modes),
            authorization_gate: Arc::clone(&authorization_gate),
            start_gate: Arc::clone(&start_gate),
            signal_pending: Arc::clone(&signal_pending),
            task_id,
            turn_id,
            generation: 1,
            expected_policy: policy,
            request,
            workspace_identity,
            workspace_revision: 7,
            cancellation: Arc::clone(&cancellation),
        };
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let slow_effect = std::thread::spawn(move || {
            context.run_authorized_start(|| {
                entered_tx.send(()).unwrap();
                release_rx.recv().map_err(std::io::Error::other)?;
                Ok(())
            })
        });
        entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("authorized effect started");
        assert!(authorization_gate.try_lock().is_err());

        let mut snapshots = permission_modes
            .try_lock()
            .expect("slow effect does not hold the shared permission map");
        snapshots
            .get_mut(&other_task_id)
            .unwrap()
            .host_process_recovery_hold = true;
        drop(snapshots);
        release_tx.send(()).unwrap();
        assert!(slow_effect.join().unwrap().is_ok());
    }

    #[test]
    fn cancellation_serializes_with_the_final_payload_ack() {
        let task_id = Uuid::new_v4();
        let turn_id = Uuid::new_v4();
        let workspace = tempfile::tempdir().unwrap();
        let root = crate::tools::capture_workspace_root_at(workspace.path()).unwrap();
        let workspace_identity = root.identity().unwrap();
        let request = crate::tools::process::HostProcessRequest::new_direct_argv(
            "/bin/true".into(),
            Vec::new(),
            Some(workspace.path().display().to_string()),
        )
        .unwrap();
        let policy = TaskExecutionPolicy::default();
        let cancellation = Arc::new(AtomicBool::new(false));
        let authorization_gate = Arc::new(Mutex::new(()));
        let start_gate = Arc::new(Mutex::new(()));
        let signal_pending = Arc::new(AtomicBool::new(false));
        let permission_modes = Arc::new(Mutex::new(std::collections::HashMap::from([(
            task_id,
            TaskPermissionSnapshot {
                policy: policy.clone(),
                generation: 1,
                authorization_gate: Arc::clone(&authorization_gate),
                start_gate: Arc::clone(&start_gate),
                task_cancellation: Arc::clone(&cancellation),
                signal_pending: Arc::clone(&signal_pending),
                exec_command_grant: Some(ExecCommandGrant {
                    turn_id,
                    request: request.clone(),
                    workspace_identity,
                    workspace_revision: 7,
                    generation: 1,
                    expires_at: std::time::Instant::now() + Duration::from_secs(60),
                    consumed: true,
                }),
                active_host_cancellation: Some(Arc::clone(&cancellation)),
                host_process_recovery_hold: false,
            },
        )])));
        let context = ExecCommandSpawnGateContext {
            permission_modes,
            authorization_gate,
            start_gate: Arc::clone(&start_gate),
            signal_pending,
            task_id,
            turn_id,
            generation: 1,
            expected_policy: policy,
            request,
            workspace_identity,
            workspace_revision: 7,
            cancellation: Arc::clone(&cancellation),
        };

        let (ack_entered_tx, ack_entered_rx) = mpsc::channel();
        let (release_ack_tx, release_ack_rx) = mpsc::channel();
        let ack_completed = Arc::new(AtomicBool::new(false));
        let ack_completed_by_effect = Arc::clone(&ack_completed);
        let ack_context = context.clone();
        let ack = std::thread::spawn(move || {
            ack_context.run_authorized_start(|| {
                assert!(!ack_context.cancellation.load(Ordering::SeqCst));
                ack_entered_tx.send(()).unwrap();
                release_ack_rx.recv().map_err(std::io::Error::other)?;
                if ack_context.cancellation.load(Ordering::SeqCst) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "cancelled before payload acknowledgement",
                    ));
                }
                ack_completed_by_effect.store(true, Ordering::SeqCst);
                Ok(())
            })
        });
        ack_entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("authorized ACK critical section started");

        let (cancel_started_tx, cancel_started_rx) = mpsc::channel();
        let (cancel_done_tx, cancel_done_rx) = mpsc::channel();
        let cancel_gate = Arc::clone(&start_gate);
        let cancel_flag = Arc::clone(&cancellation);
        let cancel = std::thread::spawn(move || {
            cancel_started_tx.send(()).unwrap();
            signal_task_cancellation(&cancel_gate, &cancel_flag, Some(cancel_flag.as_ref()));
            cancel_done_tx.send(()).unwrap();
        });
        cancel_started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("cancellation requested");
        assert!(
            cancel_done_rx
                .recv_timeout(Duration::from_millis(30))
                .is_err(),
            "cancellation must wait for the already-entered short ACK critical section"
        );

        release_ack_tx.send(()).unwrap();
        assert!(ack.join().unwrap().is_ok());
        cancel_done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("cancellation linearized after ACK");
        cancel.join().unwrap();
        assert!(ack_completed.load(Ordering::SeqCst));
        assert!(cancellation.load(Ordering::SeqCst));

        let action_ran = AtomicBool::new(false);
        let denied_after_cancellation = context.run_authorized_start(|| {
            action_ran.store(true, Ordering::SeqCst);
            Ok(())
        });
        assert!(matches!(
            denied_after_cancellation,
            Err(rejentt_sandbox::SpawnGateError::Denied)
        ));
        assert!(!action_ran.load(Ordering::SeqCst));
    }
}

fn effective_exec_request_policy(
    request: &crate::tools::process::HostProcessRequest,
    authorized: crate::tools::permission_policy::TaskExecutionPolicy,
) -> Option<crate::tools::permission_policy::TaskExecutionPolicy> {
    if request.is_bounded_git_status() {
        bounded_git_status_execution_policy(authorized)
    } else {
        Some(authorized)
    }
}

fn bounded_git_status_execution_policy(
    task_policy: crate::tools::permission_policy::TaskExecutionPolicy,
) -> Option<crate::tools::permission_policy::TaskExecutionPolicy> {
    use crate::tools::permission_policy::SandboxMode;

    match task_policy.sandbox {
        SandboxMode::ReadOnly | SandboxMode::WorkspaceWrite => {
            Some(crate::tools::permission_policy::TaskExecutionPolicy {
                sandbox: SandboxMode::ReadOnly,
                network: crate::tools::permission_policy::NetworkPolicy::Restricted,
                ..task_policy
            })
        }
        SandboxMode::ExternalSandbox | SandboxMode::DangerFullAccess => None,
    }
}

#[cfg(test)]
mod bounded_git_status_policy_tests {
    use super::bounded_git_status_execution_policy;
    use crate::tools::permission_policy::{
        ApprovalPolicy, NetworkPolicy, ProcessResourceLimits, ProcessResourcePolicy, SandboxMode,
        TaskExecutionPolicy, WindowsSandboxMode,
    };

    #[test]
    fn fixed_git_request_only_narrows_filesystem_and_network_policy() {
        let resources = ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
            timeout_ms: Some(5_000),
            output_bytes: Some(128 * 1024),
            cpu_ms: Some(3_000),
            memory_bytes: Some(512 * 1024 * 1024),
            process_count: Some(16),
        });
        let task_policy = TaskExecutionPolicy {
            approval: ApprovalPolicy::OnRequest,
            sandbox: SandboxMode::WorkspaceWrite,
            windows_sandbox: WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Enabled,
            resources,
        };

        let effective = bounded_git_status_execution_policy(task_policy.clone()).unwrap();
        assert_eq!(effective.sandbox, SandboxMode::ReadOnly);
        assert_eq!(effective.network, NetworkPolicy::Restricted);
        assert_eq!(effective.approval, task_policy.approval);
        assert_eq!(effective.windows_sandbox, task_policy.windows_sandbox);
        assert_eq!(
            effective.windows_mxc_allowed,
            task_policy.windows_mxc_allowed
        );
        assert_eq!(effective.resources, resources);
    }

    #[test]
    fn fixed_git_request_rejects_external_and_unrestricted_task_modes() {
        for sandbox in [SandboxMode::ExternalSandbox, SandboxMode::DangerFullAccess] {
            let task_policy = TaskExecutionPolicy {
                sandbox,
                ..TaskExecutionPolicy::default()
            };
            assert!(bounded_git_status_execution_policy(task_policy).is_none());
        }
    }
}

impl Default for TaskSession {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "process_grant_tests.rs"]
mod process_grant_tests;

#[cfg(test)]
#[path = "full_access_host_authorization_tests.rs"]
mod full_access_host_authorization_tests;
