//! Bubblewrap setup, authorized spawn, runner handshake, and payload supervision.

use super::super::cgroup::Supervisor;
use super::super::outcome::StopReason;
use super::super::process::{self, bounded_host, ManagedChild};
use super::super::RUNNER_HANDSHAKE_TIMEOUT;
use super::super::{
    cargo_command_args, confirm_setup, landlock_runner_command_args, settle_before_launch,
    supervision,
};
use super::{ActiveRun, PreparedRun};
use crate::sandbox::{sandbox, SandboxLaunch};
use crate::{
    runner_handshake::RunnerHandshakePipes, runner_protocol::RunnerStatus, LandlockRequirement,
    ProcessOutputObserver, SandboxOutcome, SandboxRunResult, SpawnGateError,
};
use std::io;
use std::process::Command;
use std::sync::atomic::Ordering;

pub(super) fn execute_payload(
    active: &mut ActiveRun,
    observer: &mut dyn ProcessOutputObserver,
) -> io::Result<()> {
    if !verify_sandbox_setup(active)? {
        return Ok(());
    }

    let plan = build_spawn_plan(active)?;
    let Some(mut payload) = spawn_authorized_payload(active, plan)? else {
        return Ok(());
    };
    if !confirm_runner_status(active, &mut payload)? {
        return Ok(());
    }
    supervise_payload(active, payload, observer)
}

struct SpawnPlan {
    command: Command,
    handshake: Option<RunnerHandshakePipes>,
}

struct SpawnedPayload {
    child: ManagedChild,
    handshake: Option<RunnerHandshakePipes>,
}

fn verify_sandbox_setup(active: &mut ActiveRun) -> io::Result<bool> {
    let PreparedRun {
        evidence,
        directories,
        bubblewrap_executable,
        requirements,
        limits,
        runner,
        filter,
        cancelled,
        result,
        ..
    } = &mut active.prepared;
    active.lease.record(&format!(
        "{}\n{}\n",
        active.supervisor.unit(),
        active.supervisor.group().display()
    ))?;
    let mut probe = sandbox(
        directories,
        requirements,
        SandboxLaunch {
            bubblewrap_executable,
            group: active.supervisor.group(),
            cpu_budget_usec: limits.cpu_budget_usec,
            filter,
            runner: runner.as_ref(),
            handshake: None,
        },
        evidence,
    )?;
    probe.args(["--", "/usr/bin/true"]);
    confirm_setup(evidence, bounded_host(&mut probe), || {
        active.supervisor.verify()
    })?;
    if cancelled.load(Ordering::SeqCst) {
        settle_before_launch(result, &mut active.supervisor, StopReason::Cancelled);
        return Ok(false);
    }
    Ok(true)
}

fn build_spawn_plan(active: &mut ActiveRun) -> io::Result<SpawnPlan> {
    let PreparedRun {
        evidence,
        directories,
        bubblewrap_executable,
        landlock_requirement,
        requirements,
        test_filter,
        limits,
        runner,
        filter,
        result,
        ..
    } = &mut active.prepared;
    let handshake = runner
        .as_ref()
        .map(|_| RunnerHandshakePipes::new())
        .transpose()?;
    let mut command = sandbox(
        directories,
        requirements,
        SandboxLaunch {
            bubblewrap_executable,
            group: active.supervisor.group(),
            cpu_budget_usec: limits.cpu_budget_usec,
            filter,
            runner: runner.as_ref(),
            handshake: handshake.as_ref(),
        },
        evidence,
    )?;
    if runner.is_some() {
        command.args(landlock_runner_command_args(
            *landlock_requirement,
            requirements,
            test_filter.as_deref(),
        )?);
    } else {
        command.args(cargo_command_args(requirements, test_filter.as_deref()));
        // The direct command begins payload execution at spawn; sample first.
        active.supervisor.capture_memory_event_baseline();
    }
    result.outcome = SandboxOutcome::SpawnFailed;
    Ok(SpawnPlan { command, handshake })
}

fn spawn_authorized_payload(
    active: &mut ActiveRun,
    plan: SpawnPlan,
) -> io::Result<Option<SpawnedPayload>> {
    let SpawnPlan { command, handshake } = plan;
    let result = &mut active.prepared.result;
    let Some(gate) = active.prepared.spawn_gate.take() else {
        result.outcome = SandboxOutcome::Denied;
        result.diagnostic = Some("product spawn authorization gate is missing".into());
        return Ok(None);
    };
    let child = match gate(command, Box::new(|mut command: Command| command.spawn())) {
        Ok(child) => child,
        Err(SpawnGateError::Denied) => {
            result.outcome = SandboxOutcome::Denied;
            return Ok(None);
        }
        Err(SpawnGateError::Spawn(error)) => return Err(error),
    };
    active.launched = true;
    Ok(Some(SpawnedPayload {
        child: ManagedChild::new(child),
        handshake,
    }))
}

fn confirm_runner_status(active: &mut ActiveRun, payload: &mut SpawnedPayload) -> io::Result<bool> {
    let PreparedRun {
        result,
        evidence,
        landlock_requirement,
        requirements,
        cancelled,
        ..
    } = &mut active.prepared;
    let Some(handshake) = payload.handshake.as_mut() else {
        return Ok(true);
    };
    handshake.close_child_ends();
    let status = handshake.receive_status(cancelled, RUNNER_HANDSHAKE_TIMEOUT);
    let bounded_copy = requirements.workspace() == crate::WorkspaceRequirement::BoundedCopyV1;
    match status {
        Ok(RunnerStatus::Applied { .. }) if !bounded_copy => {
            evidence.landlock_applied();
            // The isolated runner checks network state before reporting Landlock success.
            evidence.loopback_applied();
        }
        Ok(RunnerStatus::BoundedWorkspaceApplied { .. }) if bounded_copy => {
            evidence.landlock_applied();
            evidence.bounded_workspace_applied();
        }
        Ok(RunnerStatus::Unavailable { abi }) => {
            evidence.landlock_unavailable();
            if *landlock_requirement == LandlockRequirement::Required {
                result.outcome = SandboxOutcome::SandboxUnavailable;
                result.diagnostic = Some(format!(
                    "required Landlock filesystem-write control is unavailable (ABI {abi:?})"
                ));
                stop_after_runner_handshake_failure(
                    &mut payload.child,
                    &mut active.supervisor,
                    result,
                )?;
                return Ok(false);
            }
        }
        Ok(RunnerStatus::Failed { errno }) => {
            evidence.runner_failed();
            result.outcome = SandboxOutcome::SandboxSetupFailed;
            result.diagnostic = Some(format!(
                "sandbox runner setup failed before payload execution (errno {errno})"
            ));
            stop_after_runner_handshake_failure(
                &mut payload.child,
                &mut active.supervisor,
                result,
            )?;
            return Ok(false);
        }
        Ok(_) => {
            evidence.runner_failed();
            result.outcome = SandboxOutcome::SandboxSetupFailed;
            result.diagnostic = Some(
                "fixed runner reported a status incompatible with the requested profile".into(),
            );
            stop_after_runner_handshake_failure(
                &mut payload.child,
                &mut active.supervisor,
                result,
            )?;
            return Ok(false);
        }
        Err(error) => {
            if cancelled.load(Ordering::SeqCst) {
                result.outcome = SandboxOutcome::Cancelled;
            } else {
                evidence.runner_failed();
                result.outcome = SandboxOutcome::SandboxSetupFailed;
            }
            result.diagnostic = Some(format!("fixed runner handshake failed: {error}"));
            stop_after_runner_handshake_failure(
                &mut payload.child,
                &mut active.supervisor,
                result,
            )?;
            return Ok(false);
        }
    }

    // The fixed runner cannot start the payload until the parent acknowledges this verified
    // status frame, so this is the payload's memory-event baseline.
    active.supervisor.capture_memory_event_baseline();
    if let Err(error) = handshake.acknowledge() {
        result.outcome = SandboxOutcome::SandboxSetupFailed;
        result.diagnostic = Some(format!("fixed runner acknowledgement failed: {error}"));
        stop_after_runner_handshake_failure(&mut payload.child, &mut active.supervisor, result)?;
        return Ok(false);
    }
    Ok(true)
}

fn supervise_payload(
    active: &mut ActiveRun,
    mut payload: SpawnedPayload,
    observer: &mut dyn ProcessOutputObserver,
) -> io::Result<()> {
    let PreparedRun {
        result,
        requirements,
        limits,
        cancelled,
        ..
    } = &mut active.prepared;
    let (out, err) = {
        let child = payload.child.child_mut()?;
        let out = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing stdout"))?;
        let err = child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("missing stderr"))?;
        (out, err)
    };
    let run_id = result.run_id;
    supervision::supervise(
        supervision::PayloadInputs {
            child: &mut payload.child,
            supervisor: &mut active.supervisor,
            limits: *limits,
            output_limit: limits.output_bytes,
            cancelled,
            started: active.started,
            test_evidence_available: requirements.profile_id() == "offline_cargo_test",
            run_id,
            output_observer: Some(observer),
        },
        out,
        err,
    )?
    .apply_to(result);
    Ok(())
}

fn stop_after_runner_handshake_failure(
    child: &mut ManagedChild,
    supervisor: &mut Supervisor,
    result: &mut SandboxRunResult,
) -> io::Result<()> {
    let cgroup_clean = supervisor.clean();
    let child_reaped = process::reap(child.child_mut()?);
    result.cleanup_confirmed = cgroup_clean && child_reaped;
    Ok(())
}
