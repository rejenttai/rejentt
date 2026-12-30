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
    ProcessOutputObserver, SandboxOutcome, SandboxRunResult, SandboxRunnerPin, SpawnGateError,
};
use std::io;
use std::process::{Command, Stdio};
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
    broker_command: Option<Command>,
    broker_stream: Option<std::os::unix::net::UnixStream>,
    network_handoff: Option<std::os::unix::net::UnixStream>,
    workspace_handoff: Option<std::os::unix::net::UnixStream>,
    workspace_receiver: Option<std::os::unix::net::UnixStream>,
    handshake: Option<RunnerHandshakePipes>,
}

struct SpawnedPayload {
    child: ManagedChild,
    broker_child: Option<ManagedChild>,
    workspace_receiver: Option<std::os::unix::net::UnixStream>,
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
            network_handoff: None,
            workspace_handoff: None,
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
    #[cfg(all(
        feature = "bounded-workspace-host-fixture",
        target_os = "linux",
        target_endian = "little",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    let wants_workspace_export = active.prepared.workspace_stage_export.is_some();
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
    let (network_handoff, broker_stream) = if requirements.uses_managed_connect() {
        let (runner_stream, broker_stream) = std::os::unix::net::UnixStream::pair()?;
        (Some(runner_stream), Some(broker_stream))
    } else {
        (None, None)
    };
    let broker_command = if let Some(policy) = requirements.managed_connect() {
        let Some(runner) = runner.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "managed CONNECT requires the pinned runner executable",
            ));
        };
        Some(managed_connect_broker_command(
            runner,
            policy,
            active.supervisor.group(),
        )?)
    } else {
        None
    };
    #[cfg(all(
        feature = "bounded-workspace-host-fixture",
        target_os = "linux",
        target_endian = "little",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    let (workspace_handoff, workspace_receiver) = if wants_workspace_export {
        let (runner_stream, host_stream) = std::os::unix::net::UnixStream::pair()?;
        (Some(runner_stream), Some(host_stream))
    } else {
        (None, None)
    };
    #[cfg(not(all(
        feature = "bounded-workspace-host-fixture",
        target_os = "linux",
        target_endian = "little",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    )))]
    let (workspace_handoff, workspace_receiver) = (None, None);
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
            network_handoff: network_handoff.as_ref(),
            workspace_handoff: workspace_handoff.as_ref(),
        },
        evidence,
    )?;
    if runner.is_some() {
        let mut args = landlock_runner_command_args(
            *landlock_requirement,
            requirements,
            test_filter.as_deref(),
        )?;
        if workspace_handoff.is_some() {
            let cwd = args
                .iter()
                .position(|argument| argument == "--cwd")
                .ok_or_else(|| io::Error::other("workspace stage handoff missing runner cwd"))?;
            args.splice(
                cwd..cwd,
                [
                    "--workspace-stage-fd".into(),
                    crate::runner_protocol::WORKSPACE_HANDOFF_FD
                        .to_string()
                        .into(),
                ],
            );
        }
        command.args(args);
    } else {
        command.args(cargo_command_args(requirements, test_filter.as_deref()));
        // The direct command begins payload execution at spawn; sample first.
        active.supervisor.capture_memory_event_baseline();
    }
    result.outcome = SandboxOutcome::SpawnFailed;
    Ok(SpawnPlan {
        command,
        broker_command,
        broker_stream,
        network_handoff,
        workspace_handoff,
        workspace_receiver,
        handshake,
    })
}

fn spawn_authorized_payload(
    active: &mut ActiveRun,
    plan: SpawnPlan,
) -> io::Result<Option<SpawnedPayload>> {
    let SpawnPlan {
        command,
        mut broker_command,
        mut broker_stream,
        mut network_handoff,
        workspace_handoff,
        workspace_receiver,
        handshake,
    } = plan;
    let result = &mut active.prepared.result;
    let Some(gate) = active.prepared.spawn_gate.take() else {
        result.outcome = SandboxOutcome::Denied;
        result.diagnostic = Some("product spawn authorization gate is missing".into());
        return Ok(None);
    };
    let broker_state = std::sync::Arc::new(std::sync::Mutex::new(None::<std::process::Child>));
    let broker_state_for_spawn = std::sync::Arc::clone(&broker_state);
    let child = match gate(
        command,
        Box::new(move |mut command: Command| {
            let mut broker_child = if let Some(mut broker_command) = broker_command.take() {
                let stream = broker_stream.take().ok_or_else(|| {
                    io::Error::other("managed broker channel was already consumed")
                })?;
                use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
                let stream_fd = stream.into_raw_fd();
                // SAFETY: ownership of this live UnixStream descriptor transfers to OwnedFd.
                let stream_fd = unsafe { OwnedFd::from_raw_fd(stream_fd) };
                broker_command.stdin(Stdio::from(stream_fd));
                Some(broker_command.spawn()?)
            } else {
                None
            };
            match command.spawn() {
                Ok(child) => {
                    let mut slot = broker_state_for_spawn
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *slot = broker_child.take();
                    Ok(child)
                }
                Err(error) => {
                    if let Some(mut broker) = broker_child {
                        let _ = broker.kill();
                        let _ = broker.wait();
                    }
                    Err(error)
                }
            }
        }),
    ) {
        Ok(child) => child,
        Err(SpawnGateError::Denied) => {
            result.outcome = SandboxOutcome::Denied;
            return Ok(None);
        }
        Err(SpawnGateError::Spawn(error)) => return Err(error),
    };
    drop(network_handoff.take());
    drop(workspace_handoff);
    let broker_child = broker_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .map(ManagedChild::new);
    active.launched = true;
    Ok(Some(SpawnedPayload {
        child: ManagedChild::new(child),
        broker_child,
        workspace_receiver,
        handshake,
    }))
}

fn confirm_runner_status(active: &mut ActiveRun, payload: &mut SpawnedPayload) -> io::Result<bool> {
    let PreparedRun {
        result,
        evidence,
        landlock_requirement,
        requirements,
        #[cfg(all(
            feature = "bounded-workspace-host-fixture",
            target_os = "linux",
            target_endian = "little",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        ))]
        directories,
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
        Ok(RunnerStatus::Applied { .. })
            if !bounded_copy && !requirements.uses_managed_connect() =>
        {
            evidence.landlock_applied();
            // The isolated runner checks network state before reporting Landlock success.
            evidence.loopback_applied();
        }
        Ok(RunnerStatus::BoundedWorkspaceApplied { .. }) if bounded_copy => {
            evidence.landlock_applied();
            evidence.bounded_workspace_applied();
        }
        Ok(RunnerStatus::ManagedConnectApplied { .. }) if requirements.uses_managed_connect() => {
            evidence.landlock_applied();
            evidence.managed_connect_applied();
        }
        Ok(RunnerStatus::Unavailable { abi }) => {
            evidence.landlock_unavailable();
            if requirements.uses_managed_connect() {
                evidence.managed_connect_unavailable();
            }
            if *landlock_requirement == LandlockRequirement::Required {
                result.outcome = SandboxOutcome::SandboxUnavailable;
                result.diagnostic = Some(format!(
                    "required Landlock filesystem-write control is unavailable (ABI {abi:?})"
                ));
                stop_after_runner_handshake_failure(
                    &mut payload.child,
                    payload.broker_child.as_mut(),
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
                payload.broker_child.as_mut(),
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
                payload.broker_child.as_mut(),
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
                payload.broker_child.as_mut(),
                &mut active.supervisor,
                result,
            )?;
            return Ok(false);
        }
    }

    // Capture the immutable pre-launch baseline while the trusted runner
    // is held at ACK. The sender has already closed the handoff channel.
    if let Some(receiver) = payload.workspace_receiver.take() {
        #[cfg(not(all(
            feature = "bounded-workspace-host-fixture",
            target_os = "linux",
            target_endian = "little",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        )))]
        {
            drop(receiver);
            result.outcome = SandboxOutcome::SandboxSetupFailed;
            result.diagnostic = Some("workspace export fixture is unavailable".into());
            stop_after_runner_handshake_failure(
                &mut payload.child,
                payload.broker_child.as_mut(),
                &mut active.supervisor,
                result,
            )?;
            return Ok(false);
        }
        #[cfg(all(
            feature = "bounded-workspace-host-fixture",
            target_os = "linux",
            target_endian = "little",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        ))]
        {
            let retained = crate::bounded_workspace::receive_workspace_stage(receiver).and_then(
                |(stage, baseline)| {
                    let source = crate::capture_workspace_source_snapshot(
                        directories.for_resource(crate::PinnedResourceId::Workspace),
                    )?;
                    source.verify_stage_baseline(&baseline)?;
                    Ok((stage, baseline, source))
                },
            );
            match retained {
                Ok(stage) => active.retained_stage = Some(stage),
                Err(error) => {
                    result.outcome = SandboxOutcome::SandboxSetupFailed;
                    result.diagnostic = Some(format!(
                        "workspace stage handoff failed before payload: {error}"
                    ));
                    stop_after_runner_handshake_failure(
                        &mut payload.child,
                        payload.broker_child.as_mut(),
                        &mut active.supervisor,
                        result,
                    )?;
                    return Ok(false);
                }
            }
            if cancelled.load(Ordering::SeqCst) {
                result.outcome = SandboxOutcome::Cancelled;
                stop_after_runner_handshake_failure(
                    &mut payload.child,
                    payload.broker_child.as_mut(),
                    &mut active.supervisor,
                    result,
                )?;
                return Ok(false);
            }
        }
    }

    // The fixed runner cannot start the payload until the parent acknowledges this verified
    // status frame, so this is the payload's memory-event baseline.
    active.supervisor.capture_memory_event_baseline();
    if let Err(error) = handshake.acknowledge() {
        result.outcome = SandboxOutcome::SandboxSetupFailed;
        result.diagnostic = Some(format!("fixed runner acknowledgement failed: {error}"));
        stop_after_runner_handshake_failure(
            &mut payload.child,
            payload.broker_child.as_mut(),
            &mut active.supervisor,
            result,
        )?;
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
        evidence,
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
    let managed_connect_broker_failed = supervision::supervise(
        supervision::PayloadInputs {
            child: &mut payload.child,
            supervisor: &mut active.supervisor,
            limits: *limits,
            output_limit: limits.output_bytes,
            cancelled,
            started: active.started,
            test_evidence_available: requirements.profile_id() == "offline_cargo_test",
            broker_child: payload.broker_child.as_mut(),
            run_id,
            output_observer: Some(observer),
        },
        out,
        err,
    )?
    .apply_to(result);
    if managed_connect_broker_failed {
        evidence.managed_connect_failed();
    }
    Ok(())
}

fn managed_connect_broker_command(
    runner: &SandboxRunnerPin,
    policy: &crate::ManagedConnectPolicy,
    group: &std::path::Path,
) -> io::Result<Command> {
    let port = policy.port().to_string();
    crate::managed_connect::build_broker_command(
        runner,
        [
            "--rejentt-managed-connect-broker-v1",
            "--hostname",
            policy.hostname(),
            "--port",
            &port,
        ],
        group,
        None,
    )
}

fn stop_after_runner_handshake_failure(
    child: &mut ManagedChild,
    broker: Option<&mut ManagedChild>,
    supervisor: &mut Supervisor,
    result: &mut SandboxRunResult,
) -> io::Result<()> {
    result.cleanup_confirmed =
        settle_handshake_failure_cleanup(child, broker, || supervisor.clean());
    Ok(())
}

fn settle_handshake_failure_cleanup(
    child: &mut ManagedChild,
    broker: Option<&mut ManagedChild>,
    mut clean_cgroup: impl FnMut() -> bool,
) -> bool {
    // Terminate the owned process tree first, then explicitly settle both direct handles. A
    // passive reap timeout followed by `ManagedChild::drop` would kill only after this function
    // had already recorded an uncertain result.
    let _ = clean_cgroup();
    let child_reaped = process::terminate_and_reap(child);
    let broker_reaped = match broker {
        Some(broker) => process::terminate_and_reap(broker),
        None => true,
    };
    let cgroup_clean = clean_cgroup();
    cgroup_clean && child_reaped && broker_reaped
}

#[cfg(test)]
mod handshake_failure_cleanup_tests {
    use super::{settle_handshake_failure_cleanup, ManagedChild};
    use std::process::Command;

    fn long_lived_child() -> ManagedChild {
        ManagedChild::new(
            Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .expect("start child that remains alive until terminated"),
        )
    }

    #[test]
    fn handshake_failure_kills_and_reaps_payload_and_broker_before_confirming_cleanup() {
        let mut payload = long_lived_child();
        let mut broker = long_lived_child();
        let mut cleanup_attempts = 0;

        let confirmed = settle_handshake_failure_cleanup(&mut payload, Some(&mut broker), || {
            cleanup_attempts += 1;
            cleanup_attempts == 2
        });

        assert!(confirmed);
        assert_eq!(cleanup_attempts, 2);
        for child in [&mut payload, &mut broker] {
            assert!(child
                .child_mut()
                .expect("owned child remains available")
                .try_wait()
                .expect("confirm child was reaped")
                .is_some());
        }
    }

    #[test]
    fn handshake_failure_keeps_uncertain_status_when_cgroup_cleanup_is_unconfirmed() {
        let mut payload = long_lived_child();
        let mut cleanup_attempts = 0;

        let confirmed = settle_handshake_failure_cleanup(&mut payload, None, || {
            cleanup_attempts += 1;
            false
        });

        assert!(!confirmed);
        assert_eq!(cleanup_attempts, 2);
        assert!(payload
            .child_mut()
            .expect("owned child remains available")
            .try_wait()
            .expect("confirm payload was reaped")
            .is_some());
    }
}
