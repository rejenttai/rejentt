//! Live, host-owned background process retention derived from the reference
//! session-wide process store. Origin task, turn, policy generation and
//! executed profile remain immutable; current interactions require fresh
//! authority. A checkpoint never restores a live handle or this authority.

use super::*;
use crate::tools::permission_policy::{SandboxMode, TaskExecutionPolicy};
use crate::tools::process::{BackgroundProcessState, ProcessSessionOwner};
use crate::{ProcessExecutionProfile, ProcessResult};

pub(in crate::core::lifecycle) struct BackgroundInteractionGrant {
    task_id: Uuid,
    turn_id: Uuid,
    generation: u64,
    process_id: i32,
    owner: ProcessSessionOwner,
    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    managed_network: Option<Arc<crate::tools::process::ManagedPolicySnapshot>>,
    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    expires_at: std::time::Instant,
    chars: String,
    yield_time_ms: u64,
    max_output_tokens: Option<usize>,
}

impl std::fmt::Debug for BackgroundInteractionGrant {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BackgroundInteractionGrant")
            .field("task_id", &self.task_id)
            .field("turn_id", &self.turn_id)
            .field("process_id", &self.process_id)
            .finish_non_exhaustive()
    }
}

fn retained_profile(policy: TaskExecutionPolicy) -> Option<ProcessExecutionProfile> {
    match policy.sandbox {
        SandboxMode::WorkspaceWrite => Some(ProcessExecutionProfile::SandboxedExecCommandV1),
        SandboxMode::DangerFullAccess => {
            Some(ProcessExecutionProfile::DangerFullAccessExecCommandV1)
        }
        // Caller-owned outer sandbox and read-only routes are not admitted
        // to background ownership until that lifecycle is qualified.
        SandboxMode::ReadOnly | SandboxMode::ExternalSandbox => None,
    }
}

impl TaskSession {
    /// Called only by a retained host after checking its actual connection and
    /// before admitting the next task. Selection changes close old processes
    /// rather than transferring their wider policy to the new turn.
    pub(crate) fn prepare_retained_background_access(
        &mut self,
        policy: TaskExecutionPolicy,
        allow: bool,
    ) -> Result<Vec<ProcessResult>, &'static str> {
        self.prepare_retained_background_access_inner(
            policy,
            allow,
            #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
            None,
        )
    }

    #[cfg(all(
        any(test, feature = "linked-managed-runtime-qualification"),
        target_os = "linux",
        feature = "explicit-proxy-host-fixture"
    ))]
    pub(crate) fn prepare_qualified_retained_background_access(
        &mut self,
        policy: TaskExecutionPolicy,
        allow: bool,
        controller: Option<Arc<crate::tools::process::ManagedPolicySnapshot>>,
    ) -> Result<Vec<ProcessResult>, &'static str> {
        if controller.is_some()
            && (policy.network != crate::tools::permission_policy::NetworkPolicy::Restricted
                || !matches!(
                    policy.sandbox,
                    SandboxMode::ReadOnly | SandboxMode::WorkspaceWrite
                ))
        {
            return Err("incompatible managed background policy");
        }
        self.prepare_retained_background_access_inner(policy, allow, controller)
    }

    fn prepare_retained_background_access_inner(
        &mut self,
        policy: TaskExecutionPolicy,
        allow: bool,
        #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
        controller: Option<Arc<crate::tools::process::ManagedPolicySnapshot>>,
    ) -> Result<Vec<ProcessResult>, &'static str> {
        policy.validate()?;
        let next =
            (self.close_processes_on_turn_end && allow && retained_profile(policy).is_some())
                .then_some(policy);
        #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
        let next_managed = next.and(controller);
        #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
        let changed_controller = self.background_managed_network != next_managed;
        #[cfg(not(all(target_os = "linux", feature = "explicit-proxy-host-fixture")))]
        let changed_controller = false;
        let entries = self.process_sessions.background_state()?;
        let origins_valid = entries
            .iter()
            .all(|entry| self.background_origin_is_valid(*entry));
        let results = if self.background_policy != next || changed_controller || !origins_valid {
            self.close_retained_background(None)?
        } else {
            Vec::new()
        };
        *self
            .background_interaction
            .get_mut()
            .map_err(|_| "background interaction unavailable")? = None;
        if !self.retained_process_cleanup_pending() {
            self.background_policy = next;
            #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
            if self.background_managed_network != next_managed {
                self.background_managed_network = next_managed;
            }
        }
        Ok(results)
    }

    /// Controlled lifecycle fixture only: a real harmless child and existing
    /// registry/lease; does not represent native proxy or sandbox evidence.
    #[cfg(all(test, target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    pub(crate) fn insert_controlled_managed_background_process(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        cleanup: Arc<AtomicBool>,
    ) -> i32 {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        let task = self.running_workspace_task(task_id, turn_id).unwrap();
        let lease = task.workspace_revision.begin_process_session().unwrap();
        let (owner, cancelled) = {
            let mut snapshots = self.permission_modes.lock().unwrap();
            let snapshot = snapshots.get_mut(&task_id).unwrap();
            assert!(snapshot.managed_network.is_some());
            assert!(same_managed_controller(
                &snapshot.managed_network,
                &self.background_managed_network
            ));
            assert!(snapshot.active_host_cancellation.is_none());
            let cancelled = Arc::clone(&snapshot.task_cancellation);
            snapshot.active_host_cancellation = Some(Arc::clone(&cancelled));
            (
                ProcessSessionOwner {
                    task_id,
                    turn_id,
                    generation: snapshot.generation,
                },
                cancelled,
            )
        };
        let child = Command::new("/bin/sh")
            .args([
                "-c",
                "printf ready; IFS= read -r line; printf 'accepted:%s' \"$line\"",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let group = -(child.id() as i32);
        let spawned = rejentt_pty::spawn_from_std_child_blocking(
            child,
            Box::new(move || {
                // SAFETY: scalar PID and signal; fixture created its own process group.
                unsafe {
                    libc::kill(group, libc::SIGKILL);
                }
            }),
            false,
        )
        .unwrap();
        self.process_sessions
            .insert(
                spawned,
                crate::tools::process::ProcessSessionInsert {
                    owner,
                    profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                    run_id: Uuid::new_v4(),
                    output_limit: 1024,
                    timeout: Some(Duration::from_secs(30)),
                    cancelled,
                    cleanup_probe: Arc::new(move || cleanup.load(Ordering::SeqCst)),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: Some(Box::new(lease)),
                },
            )
            .unwrap()
    }

    pub(crate) fn retained_background_entries(
        &self,
    ) -> Result<Vec<BackgroundProcessState>, &'static str> {
        self.process_sessions.background_state()
    }

    pub(crate) fn close_retained_background(
        &mut self,
        process_id: Option<i32>,
    ) -> Result<Vec<ProcessResult>, &'static str> {
        *self
            .background_interaction
            .get_mut()
            .map_err(|_| "background interaction unavailable")? = None;
        if process_id.is_none() {
            self.background_policy = None;
            #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
            {
                self.background_managed_network = None;
            }
        }
        let results = self.process_sessions.settle_background(process_id)?;
        let mut settled = Vec::with_capacity(results.len());
        for (owner, mut result) in results {
            let task = self
                .get_task(owner.task_id)
                .ok_or("background origin task missing")?;
            if process_may_have_changed_workspace(&result.outcome)
                && (!result.cleanup_confirmed
                    || task
                        .workspace_revision
                        .record_terminal_process_effect()
                        .is_err())
            {
                result.outcome = crate::ProcessOutcome::OutcomeUnknown;
                result.recovery_hold = true;
                result.diagnostic = Some("background process workspace revision could not be advanced; held for recovery".into());
            }
            let mut snapshots = self
                .permission_modes
                .lock()
                .map_err(|_| "task permission state unavailable")?;
            let snapshot = snapshots
                .get_mut(&owner.task_id)
                .ok_or("background origin policy missing")?;
            snapshot.active_host_cancellation = None;
            snapshot.exec_command_grant = None;
            if result.recovery_hold || !result.cleanup_confirmed {
                snapshot.host_process_recovery_hold = true;
            }
            settled.push(result);
        }
        Ok(settled)
    }

    // Called only on an explicit successful completion. The process still has
    // exactly its original owner, not a new standing task grant.
    pub(crate) fn retain_completed_turn_processes(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
    ) -> Result<bool, &'static str> {
        let Some(policy) = self.background_policy else {
            return Ok(false);
        };
        let Some(profile) = retained_profile(policy) else {
            return Ok(false);
        };
        if self.running_workspace_task(task_id, turn_id).is_err() {
            return Ok(false);
        }
        let mut snapshots = self
            .permission_modes
            .lock()
            .map_err(|_| "task permission state unavailable")?;
        let Some(snapshot) = snapshots.get_mut(&task_id) else {
            return Ok(false);
        };
        #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
        if !same_managed_controller(&snapshot.managed_network, &self.background_managed_network) {
            return Ok(false);
        }
        if snapshot.policy != policy
            || snapshot.host_process_recovery_hold
            || snapshot.task_cancellation.load(Ordering::SeqCst)
            || snapshot
                .active_host_cancellation
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Ok(false);
        }
        let owner = ProcessSessionOwner {
            task_id,
            turn_id,
            generation: snapshot.generation,
        };
        let retained = self.process_sessions.retain_turn(owner, profile)?;
        if retained {
            snapshot.exec_command_grant = None;
        }
        Ok(retained)
    }

    fn background_origin_is_valid(&self, entry: BackgroundProcessState) -> bool {
        let Some(policy) = self.background_policy else {
            return false;
        };
        if !entry.interaction_allowed || retained_profile(policy) != Some(entry.profile) {
            return false;
        }
        let Some(origin) = self.get_task(entry.owner.task_id) else {
            return false;
        };
        if origin.state() != TaskState::Succeeded
            || !origin
                .get_turn(entry.owner.turn_id)
                .is_some_and(|turn| turn.state() == TurnState::Succeeded)
        {
            return false;
        }
        self.permission_modes.lock().is_ok_and(|snapshots| {
            snapshots.get(&entry.owner.task_id).is_some_and(|snapshot| {
                #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
                if !same_managed_controller(
                    &snapshot.managed_network,
                    &self.background_managed_network,
                ) {
                    return false;
                }
                snapshot.policy == policy
                    && snapshot.generation == entry.owner.generation
                    && !snapshot.host_process_recovery_hold
                    && !snapshot.task_cancellation.load(Ordering::SeqCst)
                    && !snapshot
                        .active_host_cancellation
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::SeqCst))
            })
        })
    }

    fn background_interaction_owner(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        process_id: i32,
    ) -> Option<(ProcessSessionOwner, u64, Arc<AtomicBool>)> {
        let policy = self.background_policy?;
        let current = self.running_workspace_task(task_id, turn_id).ok()?;
        let entry = self
            .retained_background_entries()
            .ok()?
            .into_iter()
            .find(|entry| entry.process_id == process_id)?;
        if entry.owner.task_id == task_id || !self.background_origin_is_valid(entry) {
            return None;
        }
        let origin = self.get_task(entry.owner.task_id)?;
        if !Arc::ptr_eq(
            current.workspace_root.as_ref().ok()?,
            origin.workspace_root.as_ref().ok()?,
        ) {
            return None;
        }
        let snapshots = self.permission_modes.lock().ok()?;
        let snapshot = snapshots.get(&task_id)?;
        #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
        if !same_managed_controller(&snapshot.managed_network, &self.background_managed_network) {
            return None;
        }
        if snapshot.policy != policy
            || snapshot.host_process_recovery_hold
            || snapshot.task_cancellation.load(Ordering::SeqCst)
        {
            return None;
        }
        Some((
            entry.owner,
            snapshot.generation,
            Arc::clone(&snapshot.task_cancellation),
        ))
    }

    pub(crate) fn background_interaction_available(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        process_id: i32,
    ) -> bool {
        self.background_interaction_owner(task_id, turn_id, process_id)
            .is_some()
    }

    /// Mint an exact one-use request only after the current host action gate
    /// has made its decision and, if necessary, obtained approval.
    pub(crate) fn authorize_background_interaction_once(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        process_id: i32,
        chars: &str,
        yield_time_ms: u64,
        max_output_tokens: Option<usize>,
    ) -> Result<(), &'static str> {
        self.authorize_background_interaction_inner(
            task_id,
            turn_id,
            process_id,
            chars,
            yield_time_ms,
            max_output_tokens,
            #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
            None,
        )
    }

    #[cfg(all(
        any(test, feature = "linked-managed-runtime-qualification"),
        target_os = "linux",
        feature = "explicit-proxy-host-fixture"
    ))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn authorize_qualified_background_interaction_once(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        process_id: i32,
        chars: &str,
        yield_time_ms: u64,
        max_output_tokens: Option<usize>,
        authority: &QualifiedExecAuthority,
    ) -> Result<(), &'static str> {
        self.authorize_background_interaction_inner(
            task_id,
            turn_id,
            process_id,
            chars,
            yield_time_ms,
            max_output_tokens,
            Some(authority),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn authorize_background_interaction_inner(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        process_id: i32,
        chars: &str,
        yield_time_ms: u64,
        max_output_tokens: Option<usize>,
        #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))] authority: Option<
            &QualifiedExecAuthority,
        >,
    ) -> Result<(), &'static str> {
        #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
        if self
            .task_qualified_network_rules(task_id, turn_id)
            .map(|(current, _)| current)
            .as_ref()
            != authority
        {
            return Err("managed background action has no matching current authorization");
        }
        let (owner, generation, _) = self
            .background_interaction_owner(task_id, turn_id, process_id)
            .ok_or("retained background interaction is unavailable")?;
        let mut grant = self
            .background_interaction
            .lock()
            .map_err(|_| "background interaction unavailable")?;
        *grant = Some(BackgroundInteractionGrant {
            task_id,
            turn_id,
            generation,
            process_id,
            owner,
            #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
            managed_network: self.background_managed_network.clone(),
            #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
            expires_at: std::time::Instant::now()
                .checked_add(Duration::from_secs(60))
                .ok_or("background authorization expiry unavailable")?,
            chars: chars.to_owned(),
            yield_time_ms,
            max_output_tokens,
        });
        Ok(())
    }

    pub(super) fn consume_background_interaction(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        process_id: i32,
        chars: &str,
        yield_time_ms: u64,
        max_output_tokens: Option<usize>,
    ) -> Option<(ProcessSessionOwner, Arc<AtomicBool>)> {
        let grant = self.background_interaction.lock().ok()?.take()?;
        #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
        if !same_managed_controller(&grant.managed_network, &self.background_managed_network)
            || (grant.managed_network.is_some() && std::time::Instant::now() >= grant.expires_at)
        {
            return None;
        }
        if grant.task_id != task_id
            || grant.turn_id != turn_id
            || grant.process_id != process_id
            || grant.chars != chars
            || grant.yield_time_ms != yield_time_ms
            || grant.max_output_tokens != max_output_tokens
        {
            return None;
        }
        let (owner, generation, cancellation) =
            self.background_interaction_owner(task_id, turn_id, process_id)?;
        (owner == grant.owner && generation == grant.generation).then_some((owner, cancellation))
    }
}

#[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
fn same_managed_controller(
    left: &Option<Arc<crate::tools::process::ManagedPolicySnapshot>>,
    right: &Option<Arc<crate::tools::process::ManagedPolicySnapshot>>,
) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => Arc::ptr_eq(left, right),
        (None, None) => true,
        _ => false,
    }
}
