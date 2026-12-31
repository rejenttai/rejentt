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
    /// Trusted live host only. Subsequent calls cannot extend an existing
    /// limit, including across changes of selected task policy. Not persisted.
    pub(crate) fn tighten_background_lifetime(
        &mut self,
        lifetime: Duration,
    ) -> Result<(), &'static str> {
        if lifetime.is_zero() || std::time::Instant::now().checked_add(lifetime).is_none() {
            return Err("invalid retained background lifetime");
        }
        if self.background_lifetime.is_some_and(|old| lifetime > old) {
            return Err("retained background lifetime cannot be increased");
        }
        self.process_sessions
            .tighten_background_lifetime(lifetime)?;
        self.background_lifetime = Some(lifetime);
        Ok(())
    }

    /// Called only by a retained host after checking its actual connection and
    /// before admitting the next task. Selection changes close old processes
    /// rather than transferring their wider policy to the new turn.
    pub(crate) fn prepare_retained_background_access(
        &mut self,
        policy: TaskExecutionPolicy,
        allow: bool,
    ) -> Result<Vec<ProcessResult>, &'static str> {
        self.prepare_retained_background_access_inner(policy, allow)
    }

    fn prepare_retained_background_access_inner(
        &mut self,
        policy: TaskExecutionPolicy,
        allow: bool,
    ) -> Result<Vec<ProcessResult>, &'static str> {
        policy.validate()?;
        let next = (self.close_processes_on_turn_end
            && allow
            && retained_profile(policy.clone()).is_some())
        .then_some(policy);
        let entries = self.process_sessions.background_state()?;
        let origins_valid = entries
            .iter()
            .all(|entry| self.background_origin_is_valid(*entry));
        let results = if self.background_policy != next || !origins_valid {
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
        }
        Ok(results)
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
            let turn_index = self
                .get_task(owner.task_id)
                .ok_or("background origin task missing")?
                .turns()
                .iter()
                .position(|turn| turn.id() == owner.turn_id)
                .ok_or("background origin turn missing")?;
            let activity = TurnActivitySummary::ProcessFinished {
                succeeded: result.succeeded(),
                output_bytes: result.stdout.len().saturating_add(result.stderr.len()),
            };
            self.get_task_mut(owner.task_id)
                .ok_or("background origin task missing")?
                .record_activity(turn_index, &[activity.into()]);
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
        let Some(policy) = self.background_policy.clone() else {
            return Ok(false);
        };
        let Some(profile) = retained_profile(policy.clone()) else {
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
        let retained =
            self.process_sessions
                .retain_turn(owner, profile, self.background_lifetime)?;
        if retained {
            snapshot.exec_command_grant = None;
        }
        Ok(retained)
    }

    fn background_origin_is_valid(&self, entry: BackgroundProcessState) -> bool {
        let Some(policy) = self.background_policy.clone() else {
            return false;
        };
        if !entry.interaction_allowed || retained_profile(policy.clone()) != Some(entry.profile) {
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
        let policy = self.background_policy.clone()?;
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
    ) -> Result<(), &'static str> {
        let (owner, generation, _) = self
            .background_interaction_owner(task_id, turn_id, process_id)
            .ok_or("retained background interaction is unavailable")?;
        crate::contracts::process_execution::validate_stdin_chunk(chars.as_bytes())?;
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
