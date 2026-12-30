//! Windows implementation of the shared host-backed command supervisor.
//!
//! The explicitly authorized Full Access host path adapts `codex-rs/utils/pty/src/win/job.rs` at
//! pinned Codex commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0). Rejentt starts
//! that payload suspended, assigns it to a non-breakaway Job Object before resuming it, and fails
//! closed if process cleanup cannot be established. Sandboxed commands use the adapted native
//! ProcessContainer backend; External Sandbox relies on the caller's outer boundary.

use super::HOST_EXEC_OUTPUT_LIMIT;

#[path = "windows/job_limits.rs"]
mod job_limits;
use super::{host_result_for_profile, HostProcessRequest, HostResultDetails, ProcessSessionLaunch};
use crate::contracts::process_execution::{ProcessOutcome, ProcessResult};
use crate::tools::permission_policy::{NetworkPolicy, WindowsSandboxMode};
pub(super) use job_limits::{host_command_limits, JobLimits};
use rejentt_sandbox::{
    ProcessOutputDelivery, ProcessOutputObserver, ProcessOutputStream, SpawnAction,
    SpawnAuthorizationGate, SpawnGateError,
};
use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle, RawHandle};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_BROKEN_PIPE};
use windows_sys::Win32::Storage::FileSystem::ReadFile;
use windows_sys::Win32::System::Pipes::PeekNamedPipe;
use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED};

const POLL_INTERVAL: Duration = Duration::from_millis(10);
const CLEANUP_WAIT: Duration = Duration::from_millis(500);
const WATCHDOG_CANCELLED: u8 = 1;
const WATCHDOG_TIMED_OUT: u8 = 2;

/// Execute general command arguments through the adapted native Windows ProcessContainer. The
/// product grant is checked by the existing SpawnAuthorizationGate at the final native spawn;
/// setup failures never route to the Full Access host executor.
pub(crate) fn run_sandboxed_exec_command_observed(
    request: &HostProcessRequest,
    workspace: &crate::tools::WorkspaceRoot,
    policy: crate::tools::permission_policy::TaskExecutionPolicy,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate<rejentt_pty::SpawnedProcess>,
    observer: &mut dyn ProcessOutputObserver,
) -> ProcessResult {
    run_sandboxed_exec_command_with_session(
        request, workspace, policy, cancelled, spawn_gate, observer, None,
    )
}

/// Spawn a native Windows sandbox process session through the same product-owned final gate.
pub(crate) fn run_sandboxed_exec_command_with_session(
    request: &HostProcessRequest,
    workspace: &crate::tools::WorkspaceRoot,
    policy: crate::tools::permission_policy::TaskExecutionPolicy,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate<rejentt_pty::SpawnedProcess>,
    observer: &mut dyn ProcessOutputObserver,
    session: Option<ProcessSessionLaunch<'_, '_>>,
) -> ProcessResult {
    use rejentt_sandbox::{
        WindowsSandboxAbsolutePathBuf as AbsolutePathBuf,
        WindowsSandboxNetworkPolicy as NetworkSandboxPolicy, MAX_ELEVATED_CAPTURE_OUTPUT_BYTES,
    };

    let started = Instant::now();
    let run_id = uuid::Uuid::new_v4();
    let output_limit_ceiling = HOST_EXEC_OUTPUT_LIMIT.min(MAX_ELEVATED_CAPTURE_OUTPUT_BYTES);
    let (wall_limit, output_limit, job_limits) =
        match host_command_limits(request, policy.resources, output_limit_ceiling) {
            Ok(limits) => limits,
            Err(error) => {
                return windows_sandbox_empty_result(
                    ProcessOutcome::SandboxSetupFailed,
                    output_limit_ceiling,
                    started,
                    Some(error.into()),
                    true,
                )
            }
        };
    let local_registry = crate::tools::process::ProcessSessionRegistry::default();
    let caller_session = session.is_some();
    let mut session = session.unwrap_or(ProcessSessionLaunch {
        owner_wait: None,
        registry: &local_registry,
        owner: crate::tools::process::ProcessSessionOwner {
            task_id: run_id,
            turn_id: run_id,
            generation: 0,
        },
        yield_time: Duration::from_secs(30),
        max_output_tokens: None,
        cleanup_barrier: None,
        finalizer: None,
        sandbox_evidence: None,
        guard: None,
    });
    if cancelled.load(Ordering::SeqCst) {
        return windows_sandbox_empty_result(
            ProcessOutcome::Cancelled,
            output_limit,
            started,
            None,
            true,
        );
    }
    if matches!(
        policy.sandbox,
        crate::tools::permission_policy::SandboxMode::DangerFullAccess
            | crate::tools::permission_policy::SandboxMode::ExternalSandbox
    ) {
        return windows_sandbox_empty_result(
            ProcessOutcome::Denied,
            output_limit,
            started,
            Some("the selected Windows sandbox session mode is not managed native access".into()),
            true,
        );
    }

    let workspace_path = match workspace.canonical_verified_path() {
        Ok(path) => path,
        Err(error) => {
            return windows_sandbox_empty_result(
                ProcessOutcome::SandboxSetupFailed,
                output_limit,
                started,
                Some(format!("verify captured task workspace: {error}")),
                true,
            )
        }
    };
    // The trust check is common to all native Windows backends, with no
    // change to ReadOnly or explicit Full Access/outer-boundary execution.
    let owner_metadata_workspace = if policy.sandbox
        == crate::tools::permission_policy::SandboxMode::WorkspaceWrite
    {
        let checked = workspace.duplicate().and_then(|root| {
                crate::tools::owner_settings::authority::verify_windows_native_writable_workspace_authority(&root)
                    .map_err(|message| io::Error::new(io::ErrorKind::PermissionDenied, message))?;
                Ok(root)
            });
        match checked {
            Ok(root) => Some(root),
            Err(error) => {
                return windows_sandbox_empty_result(
                    ProcessOutcome::SandboxSetupFailed,
                    output_limit,
                    started,
                    Some(error.to_string()),
                    true,
                )
            }
        }
    } else {
        None
    };
    let Some(working_directory) = request.working_directory.as_deref() else {
        return windows_sandbox_empty_result(
            ProcessOutcome::SandboxSetupFailed,
            output_limit,
            started,
            Some("task workspace is unavailable for sandboxed execution".into()),
            true,
        );
    };
    let requested_cwd = if working_directory.is_absolute() {
        working_directory.to_path_buf()
    } else {
        workspace_path.join(working_directory)
    };
    let cwd = match std::fs::canonicalize(&requested_cwd) {
        Ok(path)
            if path_within_windows_root(&path, &workspace_path)
                && std::fs::metadata(&path).is_ok_and(|metadata| metadata.is_dir()) =>
        {
            normalize_windows_process_path(&path)
        }
        Ok(_) => {
            return windows_sandbox_empty_result(
                ProcessOutcome::Denied,
                output_limit,
                started,
                Some("sandboxed cwd is outside the captured task workspace".into()),
                true,
            )
        }
        Err(error) => {
            return windows_sandbox_empty_result(
                ProcessOutcome::Denied,
                output_limit,
                started,
                Some(error.to_string()),
                true,
            )
        }
    };
    let workspace_root = match AbsolutePathBuf::from_absolute_path_checked(&workspace_path) {
        Ok(path) => path,
        Err(error) => {
            return windows_sandbox_empty_result(
                ProcessOutcome::SandboxSetupFailed,
                output_limit,
                started,
                Some(format!("resolve sandbox workspace root: {error}")),
                true,
            )
        }
    };
    let workspace_roots = vec![workspace_root.clone()];
    let network = match &policy.network {
        crate::tools::permission_policy::NetworkPolicy::Restricted => {
            NetworkSandboxPolicy::Restricted
        }
        crate::tools::permission_policy::NetworkPolicy::Enabled => NetworkSandboxPolicy::Enabled,
        crate::tools::permission_policy::NetworkPolicy::IsolatedLoopback
        | crate::tools::permission_policy::NetworkPolicy::Scoped(_) => {
            return windows_sandbox_empty_result(
                ProcessOutcome::SandboxSetupFailed,
                output_limit,
                started,
                Some("native scoped networking unavailable on Windows".into()),
                true,
            );
        }
    };
    let command = match request.command() {
        Ok(command) => command,
        Err(error) => {
            return windows_sandbox_empty_result(
                ProcessOutcome::SandboxSetupFailed,
                output_limit,
                started,
                Some(error.to_string()),
                true,
            )
        }
    };
    let mut argv = Vec::new();
    for argument in std::iter::once(command.get_program()).chain(command.get_args()) {
        let Some(argument) = argument.to_str() else {
            return windows_sandbox_empty_result(
                ProcessOutcome::SandboxSetupFailed,
                output_limit,
                started,
                Some("Windows sandbox command contains a non-Unicode argument".into()),
                true,
            );
        };
        argv.push(argument.to_owned());
    }
    if argv.is_empty() {
        return windows_sandbox_empty_result(
            ProcessOutcome::SandboxSetupFailed,
            output_limit,
            started,
            Some("Windows sandbox command is empty".into()),
            true,
        );
    }
    let rejentt_home = match resolve_rejentt_sandbox_home() {
        Ok(home) => home,
        Err(error) => {
            return windows_sandbox_empty_result(
                ProcessOutcome::SandboxSetupFailed,
                output_limit,
                started,
                Some(error),
                true,
            )
        }
    };
    if let Some(root) = owner_metadata_workspace.as_ref() {
        if let Err(message) = verify_windows_native_settings_disjoint(root, &rejentt_home) {
            return windows_sandbox_empty_result(
                ProcessOutcome::SandboxSetupFailed,
                output_limit,
                started,
                Some(message.into()),
                true,
            );
        }
    }
    let workspace_authority_home = rejentt_home.clone();
    let mut env_map = restricted_windows_environment();
    let (permission_profile, admitted_temp_roots) = match native_windows_permission_profile(
        policy.sandbox,
        network,
        &workspace_roots,
        workspace,
        &rejentt_home,
        &mut env_map,
    ) {
        Ok(profile) => profile,
        Err(error) => {
            return windows_sandbox_empty_result(
                ProcessOutcome::SandboxSetupFailed,
                output_limit,
                started,
                Some(error.into()),
                true,
            );
        }
    };
    let ambient_authority_home = rejentt_home.clone();
    let deny_read_paths = match windows_rejentt_secret_paths(&rejentt_home) {
        Ok(paths) => paths,
        Err(error) => {
            return windows_sandbox_empty_result(
                ProcessOutcome::SandboxSetupFailed,
                output_limit,
                started,
                Some(format!(
                    "cannot establish owner-private read restrictions: {error}"
                )),
                true,
            );
        }
    };
    let authorized_deny_read_paths = deny_read_paths.clone();
    let mxc_available = policy.windows_mxc_allowed && rejentt_windows_mxc_sandbox::is_available();
    let elevated_ready = rejentt_sandbox::windows_sandbox_setup_is_complete(&rejentt_home);
    let resolved_permissions = rejentt_sandbox::WindowsSandboxResolvedPermissions::
        try_from_permission_profile_for_workspace_roots(&permission_profile, &workspace_roots)
        .ok();
    let elevated_policy_supported = elevated_ready
        && resolved_permissions.as_ref().is_some_and(|permissions| {
            permissions
                .validate_elevated_filesystem_policy(Path::new(&cwd))
                .is_ok()
        });
    let restricted_token_policy_supported = resolved_permissions
        .as_ref()
        .is_some_and(|permissions| permissions.has_full_disk_read_access())
        && deny_read_paths.is_empty();
    // Required hard controls can use the MXC wrapper Job or the direct
    // restricted-token Job. Elevated IPC never receives a host Job.
    // Keep the existing network/filesystem selector authoritative.
    let selection = match resource_compatible_windows_selection(
        policy.windows_sandbox,
        job_limits != JobLimits::default(),
    ) {
        Ok(selection) => selection,
        Err(message) => {
            return windows_sandbox_empty_result(
                ProcessOutcome::SandboxSetupFailed,
                output_limit,
                started,
                Some(message.into()),
                true,
            );
        }
    };
    let backend = match select_windows_sandbox_backend(
        selection,
        policy.network.clone(),
        mxc_available,
        elevated_policy_supported && job_limits == JobLimits::default(),
        restricted_token_policy_supported,
    ) {
        Ok(backend) => backend,
        Err(message) => {
            return windows_sandbox_empty_result(
                ProcessOutcome::SandboxUnavailable,
                output_limit,
                started,
                Some(message.into()),
                true,
            )
        }
    };
    let mxc_receipt = (backend == SelectedWindowsSandboxBackend::Mxc).then(|| {
        Arc::new(rejentt_windows_mxc_sandbox::MxcReceiptTracker::new(
            run_id.as_u128(),
            *uuid::Uuid::new_v4().as_bytes(),
            *uuid::Uuid::new_v4().as_bytes(),
        ))
    });
    // Populated only inside the existing final spawn gate, before the
    // restricted-token backend creates a payload. The same Arc remains owned
    // by the registry cleanup barrier through resumed/retained sessions.
    let legacy_job = (backend == SelectedWindowsSandboxBackend::Unelevated
        && job_limits != JobLimits::default())
    .then(|| Arc::new(OnceLock::<Arc<rejentt_pty::JobObject>>::new()));
    let tty = request.tty;
    let (spawn_command, spawn): (
        std::process::Command,
        SpawnAction<rejentt_pty::SpawnedProcess>,
    ) = match backend {
        SelectedWindowsSandboxBackend::Mxc => {
            let mxc_spec = rejentt_windows_mxc_sandbox::MxcSandboxSpec {
                permission_profile,
                sandbox_policy_cwd: workspace_path,
                workspace_roots: workspace_roots
                    .iter()
                    .map(|root| root.as_path().to_path_buf())
                    .collect(),
                command: argv,
                command_cwd: cwd,
                environment: env_map,
                deny_read_paths: deny_read_paths
                    .into_iter()
                    .map(|path| path.into_path_buf())
                    .collect(),
            };
            let tracker = Arc::clone(
                mxc_receipt
                    .as_ref()
                    .expect("MXC backend has a private status channel"),
            );
            let launcher =
                match rejentt_windows_mxc_sandbox::create_launcher_invocation(mxc_spec, &tracker) {
                    Ok(launcher) => launcher,
                    Err(error) => {
                        return windows_sandbox_empty_result(
                            ProcessOutcome::SandboxSetupFailed,
                            output_limit,
                            started,
                            Some(format!("prepare native MXC wrapper: {error:#}")),
                            true,
                        )
                    }
                };
            let program = launcher.program.clone();
            let args = launcher.args.clone();
            let command_cwd = launcher.command_cwd.clone();
            let environment = launcher.environment.clone();
            let mut command = std::process::Command::new(&program);
            command
                .args(&args)
                .current_dir(&command_cwd)
                .env_clear()
                .envs(&environment);
            (
                command,
                Box::new(move |_command| {
                    let future = async move {
                        let pipe = tracker.bind()?;
                        let spawned = if tty {
                            rejentt_pty::spawn_pty_process(
                                &program,
                                &args,
                                &command_cwd,
                                &environment,
                                &None,
                                rejentt_pty::TerminalSize::default(),
                                rejentt_pty::ChildFds::Inherited(&[]),
                            )
                            .await
                        } else {
                            rejentt_pty::spawn_pipe_process(
                                &program,
                                &args,
                                &command_cwd,
                                &environment,
                                &None,
                                &[],
                            )
                            .await
                        }
                        .map_err(|error| io::Error::other(format!("{error:#}")))?;
                        // No SDK call is possible until the wrapper receives the
                        // host acknowledgement. Require the *existing* assigned Job
                        // before sending it, on pipe and ConPTY alike.
                        let wrapper_pid = spawned.session.windows_process_id();
                        if let Some(job) = spawned.session.windows_job().filter(|job| {
                            // The trusted wrapper blocks on its private host proof
                            // before preparing the SDK request. Read back all hard
                            // limits on its exact existing Job before supplying
                            // that proof. Pinned MXC SDK d666552 creates
                            // the child suspended, with no breakaway flag,
                            // then assigns its nested UI Job before resume. On failure the pipe closes without ACK;
                            // return the spawned wrapper to its existing owner so
                            // the normal registry still confirms termination.
                            job.require_tree_cleanup().is_ok()
                                && (job_limits == JobLimits::default()
                                    || wrapper_pid.is_some_and(|pid| {
                                        matches!(job.contains_process(pid), Ok(true))
                                            && job_limits.configure(job).is_ok()
                                    }))
                        }) {
                            tracker.monitor(pipe, wrapper_pid, job);
                        }
                        Ok::<_, io::Error>(spawned)
                    };
                    run_windows_spawn_future(future).map_err(|error| {
                        io::Error::other(format!("start native MXC sandbox session: {error:#}"))
                    })
                }),
            )
        }
        SelectedWindowsSandboxBackend::Elevated | SelectedWindowsSandboxBackend::Unelevated => {
            let level = match backend {
                SelectedWindowsSandboxBackend::Elevated => {
                    rejentt_sandbox::WindowsSandboxLevel::Elevated
                }
                SelectedWindowsSandboxBackend::Unelevated => {
                    rejentt_sandbox::WindowsSandboxLevel::RestrictedToken
                }
                SelectedWindowsSandboxBackend::Mxc => unreachable!(),
            };
            let timeout_ms = wall_limit.map(|limit| limit.as_millis().min(u64::MAX as u128) as u64);
            let legacy_job_for_spawn = legacy_job.clone();
            let backend_name = match backend {
                SelectedWindowsSandboxBackend::Elevated => "elevated",
                SelectedWindowsSandboxBackend::Unelevated => "unelevated",
                SelectedWindowsSandboxBackend::Mxc => unreachable!(),
            };
            (
                std::process::Command::new(format!(
                    "rejentt-windows-{backend_name}-native-sandbox-session"
                )),
                Box::new(move |_command| {
                    let future = async move {
                        let required_job = if let Some(slot) = legacy_job_for_spawn {
                            let job = Arc::new(rejentt_pty::JobObject::create_without_breakaway()?);
                            job.require_tree_cleanup()?;
                            job_limits.configure(&job)?;
                            slot.set(Arc::clone(&job)).map_err(|_| {
                                io::Error::other("native restricted-token Job already prepared")
                            })?;
                            Some(job)
                        } else {
                            None
                        };
                        rejentt_sandbox::spawn_windows_sandbox_session_for_level(
                            rejentt_sandbox::WindowsSandboxSessionRequest {
                                permission_profile: &permission_profile,
                                workspace_roots: &workspace_roots,
                                rejentt_home: &rejentt_home,
                                command: argv,
                                cwd: &cwd,
                                env_map,
                                windows_sandbox_level: level,
                                proxy_enforced: false,
                                network_proxy_restricting_sid: None,
                                proxy_settings_mode:
                                    rejentt_sandbox::WindowsSandboxProxySettingsMode::Reconcile,
                                timeout_ms,
                                read_roots_override: None,
                                read_roots_include_platform_defaults: false,
                                write_roots_override: None,
                                deny_read_paths_override: &deny_read_paths,
                                deny_write_paths_override: &[],
                                tty,
                                stdin_open: true,
                                required_job,
                            },
                        )
                        .await
                    };
                    run_windows_spawn_future(future).map_err(|error| {
                        io::Error::other(format!(
                            "start native Windows {backend_name} sandbox session: {error:#}"
                        ))
                    })
                }),
            )
        }
    };
    // The profile contains only explicit admitted temporary roots. Recheck
    // their captured identities and owner authority at the final spawn gate;
    // never replace an unsafe/different directory with a new writable grant.
    let spawn: SpawnAction<rejentt_pty::SpawnedProcess> = Box::new(move |command| {
        if windows_rejentt_secret_paths(&ambient_authority_home)? != authorized_deny_read_paths {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "owner-private paths changed before sandbox launch",
            ));
        }
        for root in &admitted_temp_roots {
            verify_windows_ambient_root(root, &ambient_authority_home)
                .map_err(|message| io::Error::new(io::ErrorKind::PermissionDenied, message))?;
        }
        spawn(command)
    });
    let Some(reservation) = session.registry.try_reserve(session.owner) else {
        return windows_sandbox_empty_result(
            if cancelled.load(Ordering::SeqCst) {
                ProcessOutcome::Cancelled
            } else {
                ProcessOutcome::HostExecutionUnavailable
            },
            output_limit,
            started,
            Some(super::SESSION_CAPACITY_DIAGNOSTIC.into()),
            true,
        );
    };
    // Recheck the same captured workspace and owner settings inside the
    // existing final host authorization gate, immediately before native setup.
    let spawn: SpawnAction<rejentt_pty::SpawnedProcess> = Box::new(move |command| {
        if let Some(workspace) = owner_metadata_workspace.as_ref() {
            crate::tools::owner_settings::authority::verify_windows_native_writable_workspace_authority(workspace)
                .map_err(|message| io::Error::new(io::ErrorKind::PermissionDenied, message))?;
            verify_windows_native_settings_disjoint(workspace, &workspace_authority_home)
                .map_err(|message| io::Error::new(io::ErrorKind::PermissionDenied, message))?;
        }
        spawn(command)
    });
    let spawned = match spawn_gate(spawn_command, spawn) {
        Ok(spawned) => spawned,
        Err(SpawnGateError::Denied) => {
            return windows_sandbox_empty_result(
                if cancelled.load(Ordering::SeqCst) {
                    ProcessOutcome::Cancelled
                } else {
                    ProcessOutcome::Denied
                },
                output_limit,
                started,
                None,
                true,
            )
        }
        Err(SpawnGateError::Spawn(error)) => {
            let clean = legacy_job
                .as_ref()
                .and_then(|slot| slot.get())
                .is_none_or(|job| {
                    let _ = job.terminate();
                    let deadline = Instant::now() + CLEANUP_WAIT;
                    while Instant::now() < deadline {
                        if matches!(job.active_process_count(), Ok(0)) {
                            return true;
                        }
                        std::thread::sleep(POLL_INTERVAL);
                    }
                    matches!(job.active_process_count(), Ok(0))
                });
            return windows_sandbox_empty_result(
                if clean {
                    ProcessOutcome::SandboxSetupFailed
                } else {
                    ProcessOutcome::OutcomeUnknown
                },
                output_limit,
                started,
                Some(error.to_string()),
                clean,
            );
        }
    };
    let mxc_job = mxc_receipt
        .as_ref()
        .and_then(|_| spawned.session.windows_job());
    let cleanup = spawned.session.cleanup_confirmation();
    session.sandbox_evidence = Some(windows_sandbox_evidence(backend, policy));
    let reservation = if let Some(tracker) = mxc_receipt.as_ref().map(Arc::clone) {
        reservation.observe_results(Arc::new(move |result| {
            apply_mxc_receipt(result, tracker.current());
        }))
    } else {
        reservation
    };
    let caller_cleanup = session.cleanup_barrier.take();
    let cleanup_probe: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
        // Once admission is acknowledged, wrapper exit alone never proves
        // worker/descendant cleanup. Query that exact non-breakaway Job.
        mxc_receipt
            .as_ref()
            .is_none_or(|tracker| match tracker.current() {
                rejentt_windows_mxc_sandbox::MxcReceipt::AwaitingWrapper => true,
                rejentt_windows_mxc_sandbox::MxcReceipt::UnverifiedMembership => false,
                _ => mxc_job
                    .as_ref()
                    .is_some_and(|job| matches!(job.active_process_count(), Ok(0))),
            })
            && legacy_job.as_ref().is_none_or(|slot| {
                slot.get()
                    .is_some_and(|job| matches!(job.active_process_count(), Ok(0)))
            })
            && cleanup
                .as_ref()
                .is_none_or(|state| state.load(Ordering::Acquire))
            && caller_cleanup.as_ref().is_none_or(|confirm| confirm())
    });
    let process_id = match reservation.insert(
        spawned,
        crate::tools::process::ProcessSessionInsert {
            owner: session.owner,
            profile: crate::ProcessExecutionProfile::SandboxedExecCommandV1,
            run_id,
            output_limit,
            timeout: wall_limit,
            cancelled: Arc::clone(&cancelled),
            cleanup_probe,
            finalizer: session.finalizer,
            sandbox_evidence: session.sandbox_evidence,
            guard: session.guard,
        },
    ) {
        Ok(process_id) => process_id,
        Err(error) => {
            let mut result = windows_sandbox_empty_result(
                error.outcome,
                output_limit,
                started,
                Some("the native Windows process session could not be registered".into()),
                error.cleanup_confirmed,
            );
            result.recovery_hold = !error.cleanup_confirmed;
            result.run_id = run_id;
            return result;
        }
    };
    let mut result = match session.registry.poll_with_owner_wait(
        crate::tools::process::ProcessSessionPoll {
            process_id,
            owner: session.owner,
            input: None,
            close_stdin: false,
            yield_time: Some(session.yield_time),
            max_output_tokens: session.max_output_tokens,
            initial_exec: true,
            empty_poll: false,
        },
        observer,
        None,
        session.owner_wait,
    ) {
        Ok(result) => result,
        Err(outcome) => {
            session
                .registry
                .terminate(process_id, session.owner, outcome);
            let mut result = windows_sandbox_empty_result(outcome, output_limit, started, Some("native Windows process session state was unavailable; termination was requested".into()), false);
            result.run_id = run_id;
            return result;
        }
    };
    if !caller_session && result.outcome == ProcessOutcome::Running {
        let Some(process_id) = result.session_id else {
            return windows_sandbox_empty_result(
                ProcessOutcome::OutcomeUnknown,
                output_limit,
                started,
                Some("native MXC session lost its process identifier".into()),
                false,
            );
        };
        let mut stdout = std::mem::take(&mut result.stdout);
        let mut stderr = std::mem::take(&mut result.stderr);
        let mut output_bytes = result.output_bytes;
        let mut truncated = result.truncated;
        loop {
            let next = match session.registry.poll(
                crate::tools::process::ProcessSessionPoll {
                    process_id,
                    owner: session.owner,
                    input: None,
                    close_stdin: false,
                    yield_time: Some(Duration::from_secs(30)),
                    max_output_tokens: None,
                    initial_exec: false,
                    empty_poll: true,
                },
                observer,
            ) {
                Ok(next) => next,
                Err(outcome) => {
                    session
                        .registry
                        .terminate(process_id, session.owner, outcome);
                    let mut failed = windows_sandbox_empty_result(
                        ProcessOutcome::OutcomeUnknown,
                        output_limit,
                        started,
                        Some("native MXC process state was lost while waiting".into()),
                        false,
                    );
                    failed.run_id = run_id;
                    return failed;
                }
            };
            output_bytes = output_bytes.saturating_add(next.output_bytes);
            truncated |= next.truncated;
            stdout.push_str(&next.stdout);
            stderr.push_str(&next.stderr);
            result = next;
            if result.outcome != ProcessOutcome::Running {
                break;
            }
        }
        result.stdout = stdout;
        result.stderr = stderr;
        result.output_bytes = output_bytes;
        result.truncated = truncated;
    }
    if !caller_session && !result.cleanup_confirmed {
        result = session
            .registry
            .settle_unconfirmed_one_shot(process_id, session.owner, result);
    }
    result.run_id = run_id;
    result
}

fn run_windows_spawn_future<F, T, E>(future: F) -> io::Result<T>
where
    F: std::future::Future<Output = Result<T, E>> + Send + 'static,
    T: Send + 'static,
    E: std::fmt::Display + Send + 'static,
{
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    let runtime = RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .expect("Windows sandbox process-session runtime must be available")
    });
    let result = if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(move || runtime.block_on(future))
            .join()
            .map_err(|_| io::Error::other("Windows sandbox process-session worker panicked"))?
    } else {
        runtime.block_on(future)
    };
    // Native ACL and setup errors use alternate Display to retain their
    // complete cause chain (operation, path, and underlying Win32 error).
    result.map_err(|error| io::Error::other(format!("{error:#}")))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SelectedWindowsSandboxBackend {
    Mxc,
    Elevated,
    Unelevated,
}

fn resource_compatible_windows_selection(
    selection: WindowsSandboxMode,
    required_job_limits: bool,
) -> Result<WindowsSandboxMode, &'static str> {
    if !required_job_limits {
        return Ok(selection);
    }
    match selection {
        WindowsSandboxMode::Automatic
        | WindowsSandboxMode::Mxc
        | WindowsSandboxMode::Unelevated => Ok(selection),
        WindowsSandboxMode::Elevated => {
            Err("elevated Windows backend cannot enforce required aggregate Job limits")
        }
    }
}

fn select_windows_sandbox_backend(
    selection: WindowsSandboxMode,
    network: NetworkPolicy,
    mxc_available: bool,
    elevated_policy_supported: bool,
    restricted_token_policy_supported: bool,
) -> Result<SelectedWindowsSandboxBackend, &'static str> {
    if network.requires_native_scope() {
        return Err("native scoped networking unavailable on Windows");
    }
    match selection {
        WindowsSandboxMode::Mxc if mxc_available => Ok(SelectedWindowsSandboxBackend::Mxc),
        WindowsSandboxMode::Mxc => Err(
            "the explicitly selected Windows MXC backend is unavailable on this host; no fallback was attempted",
        ),
        WindowsSandboxMode::Elevated if elevated_policy_supported => {
            Ok(SelectedWindowsSandboxBackend::Elevated)
        }
        WindowsSandboxMode::Elevated => Err(
            "the explicitly selected elevated Windows sandbox is unavailable or cannot enforce this filesystem policy; no fallback was attempted",
        ),
        WindowsSandboxMode::Unelevated if network == NetworkPolicy::Restricted => Err(
            "the explicitly selected unelevated Windows token backend cannot enforce restricted networking",
        ),
        WindowsSandboxMode::Unelevated if restricted_token_policy_supported => {
            Ok(SelectedWindowsSandboxBackend::Unelevated)
        }
        WindowsSandboxMode::Unelevated => Err(
            "the explicitly selected unelevated Windows token backend cannot enforce the host secret-file restrictions",
        ),
        WindowsSandboxMode::Automatic if network == NetworkPolicy::Restricted => {
            if mxc_available {
                Ok(SelectedWindowsSandboxBackend::Mxc)
            } else if elevated_policy_supported {
                Ok(SelectedWindowsSandboxBackend::Elevated)
            } else {
                Err(
                    "restricted Windows network policy requires native MXC or a pre-provisioned elevated Windows backend",
                )
            }
        }
        WindowsSandboxMode::Automatic if restricted_token_policy_supported => {
            Ok(SelectedWindowsSandboxBackend::Unelevated)
        }
        WindowsSandboxMode::Automatic if mxc_available => {
            Ok(SelectedWindowsSandboxBackend::Mxc)
        }
        WindowsSandboxMode::Automatic if elevated_policy_supported => {
            Ok(SelectedWindowsSandboxBackend::Elevated)
        }
        WindowsSandboxMode::Automatic => Err(
            "no available Windows sandbox backend can enforce the selected filesystem and network policy",
        ),
    }
}

fn windows_sandbox_evidence(
    backend: SelectedWindowsSandboxBackend,
    policy: crate::tools::permission_policy::TaskExecutionPolicy,
) -> rejentt_sandbox::SandboxIsolationEvidence {
    let workspace_write =
        policy.sandbox == crate::tools::permission_policy::SandboxMode::WorkspaceWrite;
    let network_restricted = policy.network == NetworkPolicy::Restricted;
    match backend {
        SelectedWindowsSandboxBackend::Mxc => {
            let (memory, processes) = match policy.resources {
                crate::tools::permission_policy::ProcessResourcePolicy::ReferenceDefaults => {
                    (false, false)
                }
                crate::tools::permission_policy::ProcessResourcePolicy::HostSelected(limits) => (
                    limits.memory_bytes.is_some(),
                    limits.process_count.is_some(),
                ),
            };
            rejentt_sandbox::SandboxIsolationEvidence::requested_windows_mxc_exec(
                workspace_write,
                network_restricted,
                workspace_write,
                memory,
                processes,
            )
        }
        SelectedWindowsSandboxBackend::Elevated | SelectedWindowsSandboxBackend::Unelevated => {
            let backend = if backend == SelectedWindowsSandboxBackend::Elevated {
                rejentt_sandbox::SandboxBackend::WindowsElevated
            } else {
                rejentt_sandbox::SandboxBackend::WindowsRestrictedToken
            };
            let mut evidence =
                rejentt_sandbox::SandboxIsolationEvidence::requested_windows_native_exec(
                    backend,
                    workspace_write,
                    network_restricted,
                    matches!(policy.resources, crate::tools::permission_policy::ProcessResourcePolicy::HostSelected(limits) if limits.memory_bytes.is_some()),
                    matches!(policy.resources, crate::tools::permission_policy::ProcessResourcePolicy::HostSelected(limits) if limits.process_count.is_some()),
                );
            evidence.mark_windows_exec_applied();
            evidence
        }
    }
}

fn apply_mxc_receipt(result: &mut ProcessResult, receipt: rejentt_windows_mxc_sandbox::MxcReceipt) {
    use rejentt_windows_mxc_sandbox::MxcReceipt::{
        AwaitingWrapper, Exited, Preparing, Rejected, Started, UnverifiedMembership, WaitFailed,
    };
    if matches!(receipt, Started | Exited(_) | WaitFailed) {
        if let Some(evidence) = result.sandbox_evidence.as_mut() {
            evidence.mark_windows_mxc_exec_applied();
        }
    }
    // Keep supervisor-owned cancellation, timeouts and cleanup holds. An exit
    // code from the wrapper alone is never an exit code from the payload.
    if let ProcessOutcome::Exited(_) = result.outcome {
        match receipt {
            Exited(code) => result.outcome = ProcessOutcome::Exited(code),
            AwaitingWrapper | Rejected => {
                result.outcome = ProcessOutcome::SandboxSetupFailed;
                result.diagnostic = Some("Windows MXC did not start the native workload".into());
            }
            Preparing | Started | WaitFailed | UnverifiedMembership => {
                result.outcome = ProcessOutcome::OutcomeUnknown;
                result.diagnostic =
                    Some("Windows MXC did not confirm native workload completion".into());
            }
        }
    }
}

fn windows_sandbox_empty_result(
    outcome: ProcessOutcome,
    output_limit: usize,
    started: Instant,
    diagnostic: Option<String>,
    cleanup_confirmed: bool,
) -> ProcessResult {
    let mut result = ProcessResult::empty_for_profile(
        outcome,
        crate::ProcessExecutionProfile::SandboxedExecCommandV1,
    );
    result.output_limit = output_limit;
    result.elapsed_ms = started.elapsed().as_millis() as u64;
    result.diagnostic = diagnostic;
    result.cleanup_confirmed = cleanup_confirmed;
    result.recovery_hold = !cleanup_confirmed;
    result
}

fn sandbox_windows_result(
    outcome: ProcessOutcome,
    output_limit: usize,
    started: Instant,
    stdout: String,
    stderr: String,
    output_bytes: usize,
    truncated: bool,
    cleanup_confirmed: bool,
    diagnostic: Option<String>,
) -> ProcessResult {
    let mut result = windows_sandbox_empty_result(
        outcome,
        output_limit,
        started,
        diagnostic,
        cleanup_confirmed,
    );
    result.stdout = stdout;
    result.stderr = stderr;
    result.output_bytes = output_bytes;
    result.truncated = truncated;
    result
}

fn path_within_windows_root(candidate: &std::path::Path, root: &std::path::Path) -> bool {
    let key = |path: &std::path::Path| {
        normalize_windows_process_path(path)
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase()
    };
    let candidate = key(candidate);
    let root = key(root);
    candidate == root || candidate.starts_with(&(root + "/"))
}

fn normalize_windows_process_path(path: &std::path::Path) -> std::path::PathBuf {
    let path = path.to_string_lossy().replace('/', "\\");
    let strip_prefix = |prefix: &str| {
        path.get(..prefix.len())
            .filter(|value| value.eq_ignore_ascii_case(prefix))
            .map(|_| &path[prefix.len()..])
    };
    if let Some(unc) = strip_prefix(r"\\?\UNC\") {
        std::path::PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(plain) = strip_prefix(r"\\?\") {
        std::path::PathBuf::from(plain)
    } else {
        std::path::PathBuf::from(path)
    }
}

fn resolve_rejentt_sandbox_home() -> Result<std::path::PathBuf, String> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| {
            "could not resolve an absolute per-user Rejentt settings directory".to_owned()
        })?;
    let config_root = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| home.join(".config"));
    Ok(config_root.join("rejentt"))
}

fn verify_windows_ambient_root(
    root: &crate::tools::WorkspaceRoot,
    native_settings_home: &Path,
) -> Result<(), &'static str> {
    crate::tools::owner_settings::authority::verify_ambient_writable_authority(root)?;
    verify_windows_native_settings_disjoint(root, native_settings_home)
}

fn verify_windows_native_settings_disjoint(
    root: &crate::tools::WorkspaceRoot,
    native_settings_home: &Path,
) -> Result<(), &'static str> {
    // Native setup has its own concrete authority location. The ordinary
    // owner loader prefers HOME, while native setup prefers USERPROFILE.
    // Protect both paths for every admitted native writable root.
    crate::tools::owner_settings::verify_owner_settings_disjoint(root.path(), native_settings_home)
        .map_err(|_| "writable directory overlaps native sandbox settings")
}

fn admit_windows_temp_roots(
    environment: &mut std::collections::HashMap<String, String>,
    workspace: &crate::tools::WorkspaceRoot,
    native_settings_home: &Path,
) -> Vec<crate::tools::WorkspaceRoot> {
    let mut variables = environment
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("TEMP") || key.eq_ignore_ascii_case("TMP"))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect::<Vec<_>>();
    variables.sort_by(|(left, _), (right, _)| {
        (left.to_ascii_uppercase(), left).cmp(&(right.to_ascii_uppercase(), right))
    });
    let mut safe_value = None;
    let mut unsafe_keys = Vec::new();
    let mut admitted: Vec<crate::tools::WorkspaceRoot> = Vec::new();
    for (key, value) in variables {
        let path = Path::new(&value);
        let root = path
            .is_absolute()
            .then(|| crate::tools::capture_workspace_root_at(path).ok())
            .flatten()
            .filter(|root| {
                // An ambient strict ancestor of the selected workspace could
                // override its protected metadata carveouts. Legacy ACLs
                // cannot protect missing paths; broad-ancestor precedence
                // remains unqualified. An exact, already admitted workspace
                // may retain temp variables without any extra write rule,
                // provided its captured identity and authority agree.
                let encompasses_workspace = path_within_windows_root(workspace.path(), root.path());
                let is_same_workspace = encompasses_workspace
                    && path_within_windows_root(root.path(), workspace.path())
                    && matches!(
                        (root.identity(), workspace.identity()),
                        (Ok(ambient), Ok(selected)) if ambient == selected
                    );
                (!encompasses_workspace || is_same_workspace)
                    && verify_windows_ambient_root(root, native_settings_home).is_ok()
                    && rejentt_sandbox::WindowsSandboxAbsolutePathBuf::from_absolute_path_checked(
                        root.path(),
                    )
                    .is_ok()
            });
        if let Some((root, child_path)) = root.and_then(|root| {
            // Use the verified directory's DOS/UNC path, not a raw input alias.
            // WorkspaceRoot capture already normalizes supported verbatim
            // paths; reject paths that cannot be represented losslessly in
            // the child environment or reopened with the same identity.
            let child_path = root.path().to_str()?.to_owned();
            let reopened = crate::tools::capture_workspace_root_at(Path::new(&child_path)).ok()?;
            if !matches!(
                (root.identity(), reopened.identity()),
                (Ok(admitted), Ok(child)) if admitted == child
            ) {
                return None;
            }
            Some((root, child_path))
        }) {
            safe_value.get_or_insert_with(|| child_path.clone());
            environment.insert(key, child_path);
            if !admitted.iter().any(|existing| {
                path_within_windows_root(existing.path(), root.path())
                    && path_within_windows_root(root.path(), existing.path())
            }) {
                admitted.push(root);
            }
        } else {
            unsafe_keys.push(key);
        }
    }
    for key in unsafe_keys {
        if let Some(value) = &safe_value {
            // Preserve ordinary temp use when the other ambient location was
            // independently admitted. No symbolic temp rule will be granted.
            environment.insert(key, value.clone());
        } else {
            environment.remove(&key);
        }
    }
    admitted
}

fn native_windows_permission_profile(
    sandbox: crate::tools::permission_policy::SandboxMode,
    network: rejentt_sandbox::WindowsSandboxNetworkPolicy,
    workspace_roots: &[rejentt_sandbox::WindowsSandboxAbsolutePathBuf],
    workspace: &crate::tools::WorkspaceRoot,
    native_settings_home: &Path,
    environment: &mut std::collections::HashMap<String, String>,
) -> Result<
    (
        rejentt_sandbox::WindowsSandboxPermissionProfile,
        Vec<crate::tools::WorkspaceRoot>,
    ),
    &'static str,
> {
    use crate::tools::permission_policy::SandboxMode;
    use rejentt_sandbox::{
        WindowsSandboxAbsolutePathBuf as AbsolutePathBuf,
        WindowsSandboxPermissionProfile as PermissionProfile,
    };

    let mut admitted_temp_roots = Vec::new();
    let mut permission_profile = match sandbox {
        SandboxMode::ReadOnly => PermissionProfile::read_only(),
        SandboxMode::WorkspaceWrite => {
            admitted_temp_roots =
                admit_windows_temp_roots(environment, workspace, native_settings_home);
            let mut writable_roots = workspace_roots.to_vec();
            for root in &admitted_temp_roots {
                // A scratch directory inside the workspace already receives
                // its existing workspace policy; don't add a second write
                // rule that might override protected metadata.
                if !path_within_windows_root(root.path(), workspace.path()) {
                    let path = AbsolutePathBuf::from_absolute_path_checked(root.path())
                        .map_err(|_| "ambient writable directory is not an admitted native path")?;
                    writable_roots.push(path);
                }
            }
            // Both native MXC and legacy ACL evaluators resolve :tmpdir from
            // TEMP/TMP. Exclude it and :slash_tmp; the only additional write
            // roots are the exact, already verified paths above.
            PermissionProfile::workspace_write_with(
                &writable_roots,
                network,
                /*exclude_tmpdir_env_var*/ true,
                /*exclude_slash_tmp*/ true,
            )
        }
        SandboxMode::DangerFullAccess | SandboxMode::ExternalSandbox => {
            return Err("native Windows profile requires managed sandbox access");
        }
    };
    if let PermissionProfile::Managed {
        network: selected, ..
    } = &mut permission_profile
    {
        *selected = network;
    }
    Ok((permission_profile, admitted_temp_roots))
}

fn restricted_windows_environment() -> std::collections::HashMap<String, String> {
    [
        "PATH",
        "PATHEXT",
        "SYSTEMDRIVE",
        "LOCALAPPDATA",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
    ]
    .into_iter()
    .filter_map(|name| {
        std::env::var(name)
            .ok()
            .map(|value| (name.to_owned(), value))
    })
    .collect()
}

/// Inspect only metadata. The owner settings loader and native helper setup can select
/// different roots. Never infer that there are no carveouts from an inspection error.
fn windows_rejentt_secret_paths(
    native_home: &Path,
) -> io::Result<Vec<rejentt_sandbox::WindowsSandboxAbsolutePathBuf>> {
    let ordinary = crate::tools::owner_settings::current_ordinary_config_path()
        .ok_or_else(|| io::Error::other("ordinary owner settings location is unavailable"))?;
    let ordinary = ordinary
        .parent()
        .ok_or_else(|| io::Error::other("invalid settings path"))?;
    fn canonical_policy_path(path: &Path) -> io::Result<std::path::PathBuf> {
        let physical = std::fs::canonicalize(path)?;
        physical.to_str().ok_or_else(|| {
            io::Error::other("owner-private path cannot be represented in native policy")
        })?;
        Ok(normalize_windows_process_path(&physical))
    }
    if ordinary.to_str().is_none() || native_home.to_str().is_none() {
        return Err(io::Error::other(
            "owner settings location cannot be represented in native policy",
        ));
    }
    let mut paths = std::collections::BTreeSet::new();
    let mut direct_directory = |home: &Path, protect_entire_root: bool| -> io::Result<()> {
        if !home.is_absolute()
            || home
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(io::Error::other("owner-private directory is not direct"));
        }
        for ancestor in home.ancestors().collect::<Vec<_>>().into_iter().rev() {
            match std::fs::symlink_metadata(ancestor) {
                Ok(metadata)
                    if metadata.is_dir() && !crate::tools::owner_settings::is_link(&metadata) => {}
                Ok(_) => return Err(io::Error::other("owner-private directory is not direct")),
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        let root = canonical_policy_path(home)?;
        if protect_entire_root {
            paths.insert(root.clone());
        }
        // A protected child DACL need not inherit its parent's deny ACE. Cover
        // stored leaves explicitly as well as directories; never follow a reparse
        // point when constructing an elevated ACL operation.
        let mut dirs = vec![root.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                let metadata = std::fs::symlink_metadata(&path)?;
                if crate::tools::owner_settings::is_link(&metadata) {
                    return Err(io::Error::other("owner-private entry is not direct"));
                }
                if !protect_entire_root && dir == root {
                    // The command runner reads its staged binary and uses its log
                    // directory. Setup already implements the native ACL for them.
                    // Old setup versions stored an account record under .sandbox.
                    let name = entry.file_name();
                    if metadata.is_dir() && name.eq_ignore_ascii_case(".sandbox") {
                        let legacy = path.join("sandbox_users.json");
                        match std::fs::symlink_metadata(&legacy) {
                            Ok(m) if m.is_file() && !crate::tools::owner_settings::is_link(&m) => {
                                paths.insert(canonical_policy_path(&legacy)?);
                            }
                            Ok(_) => {
                                return Err(io::Error::other(
                                    "legacy owner-private entry is not direct",
                                ))
                            }
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                            Err(e) => return Err(e),
                        }
                        continue;
                    }
                    if (metadata.is_dir() && name.eq_ignore_ascii_case(".sandbox-bin"))
                        || (metadata.is_file() && name.eq_ignore_ascii_case("cap_sid"))
                    {
                        continue;
                    }
                }
                let path = canonical_policy_path(&path)?;
                if metadata.is_dir() {
                    dirs.push(path.clone());
                }
                paths.insert(path);
            }
        }
        Ok(())
    };
    direct_directory(native_home, false)?;
    if !(path_within_windows_root(ordinary, native_home)
        && path_within_windows_root(native_home, ordinary))
    {
        direct_directory(ordinary, true)?;
    }
    paths
        .into_iter()
        .map(|path| {
            rejentt_sandbox::WindowsSandboxAbsolutePathBuf::from_absolute_path_checked(path)
                .map_err(io::Error::other)
        })
        .collect()
}

fn terminate_child_and_wait(child: &mut Child) -> bool {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return true;
    }
    let _ = child.kill();
    let deadline = Instant::now() + CLEANUP_WAIT;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => std::thread::sleep(POLL_INTERVAL),
            Err(_) => return false,
        }
    }
    matches!(child.try_wait(), Ok(Some(_)))
}

/// Keeps wall-time and cancellation enforcement active while output delivery applies
/// synchronous backpressure in the caller's observer.
struct JobObjectWatchdog {
    stop: Arc<AtomicBool>,
    outcome: Arc<AtomicU8>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl JobObjectWatchdog {
    fn start(
        job: Arc<rejentt_pty::JobObject>,
        root: Arc<OwnedHandle>,
        cancelled: Arc<AtomicBool>,
        started: Instant,
        wall_limit: Option<Duration>,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let outcome = Arc::new(AtomicU8::new(0));
        let worker_stop = Arc::clone(&stop);
        let worker_outcome = Arc::clone(&outcome);
        let worker = std::thread::Builder::new()
            .name("rejentt-host-process-watchdog".into())
            .spawn(move || loop {
                if worker_stop.load(Ordering::SeqCst) {
                    return;
                }
                let code = if cancelled.load(Ordering::SeqCst) {
                    WATCHDOG_CANCELLED
                } else if wall_limit.is_some_and(|limit| started.elapsed() >= limit) {
                    WATCHDOG_TIMED_OUT
                } else {
                    0
                };
                if code != 0 {
                    worker_outcome.store(code, Ordering::SeqCst);
                    let _ = job.terminate_and_wait(&root, CLEANUP_WAIT);
                    return;
                }
                std::thread::sleep(POLL_INTERVAL);
            })?;
        Ok(Self {
            stop,
            outcome,
            worker: Some(worker),
        })
    }

    fn outcome(&self) -> Option<ProcessOutcome> {
        match self.outcome.load(Ordering::SeqCst) {
            WATCHDOG_CANCELLED => Some(ProcessOutcome::Cancelled),
            WATCHDOG_TIMED_OUT => Some(ProcessOutcome::TimedOut),
            _ => None,
        }
    }

    fn stop(&mut self) -> Option<ProcessOutcome> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.outcome()
    }
}

impl Drop for JobObjectWatchdog {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[derive(Default)]
struct CapturedOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    retained: usize,
    limit_exceeded: bool,
    observer_stopped: bool,
    observer_panicked: bool,
}

enum PipeDrainOutcome {
    Eof,
    Pending,
    ObserverStopped,
}

fn drain_pipe(
    pipe: RawHandle,
    stdout: bool,
    output: &mut CapturedOutput,
    output_limit: usize,
    stream: ProcessOutputStream,
    delivery: &mut ProcessOutputDelivery<'_>,
) -> io::Result<PipeDrainOutcome> {
    let mut buffer = [0_u8; rejentt_sandbox::MAX_PROCESS_OUTPUT_CHUNK_BYTES];
    let mut reads = 0;
    loop {
        if reads >= 8 {
            return Ok(PipeDrainOutcome::Pending);
        }
        let mut available = 0_u32;
        // SAFETY: `pipe` is a live read handle owned by ChildStdout/ChildStderr. No buffer is
        // requested; the API only reports bytes currently available without blocking.
        let peeked = unsafe {
            PeekNamedPipe(
                pipe.cast(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut available,
                std::ptr::null_mut(),
            )
        };
        if peeked == 0 {
            // SAFETY: GetLastError reports the immediately preceding failed PeekNamedPipe call.
            if unsafe { GetLastError() } == ERROR_BROKEN_PIPE {
                return Ok(PipeDrainOutcome::Eof);
            }
            return Err(io::Error::last_os_error());
        }
        if available == 0 {
            return Ok(PipeDrainOutcome::Pending);
        }
        let count = (available as usize).min(buffer.len());
        let mut read = 0_u32;
        // SAFETY: `pipe` is live, the buffer has `count` writable bytes, and PeekNamedPipe
        // confirmed at least that many bytes are available on this anonymous pipe.
        let read_ok = unsafe {
            ReadFile(
                pipe.cast(),
                buffer.as_mut_ptr(),
                count as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if read_ok == 0 {
            // SAFETY: GetLastError reports the immediately preceding failed ReadFile call.
            if unsafe { GetLastError() } == ERROR_BROKEN_PIPE {
                return Ok(PipeDrainOutcome::Eof);
            }
            return Err(io::Error::last_os_error());
        }
        reads += 1;
        if read == 0 {
            return Ok(PipeDrainOutcome::Pending);
        }
        let retained = (read as usize).min(output_limit.saturating_sub(output.retained));
        if stdout {
            output.stdout.extend_from_slice(&buffer[..retained]);
        } else {
            output.stderr.extend_from_slice(&buffer[..retained]);
        }
        output.retained += retained;
        output.limit_exceeded |= retained < read as usize;
        if delivery
            .deliver(stream, &buffer[..read as usize])?
            .is_break()
        {
            output.observer_stopped = true;
            output.observer_panicked = delivery.observer_panicked();
            return Ok(PipeDrainOutcome::ObserverStopped);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_with_limits_and_observer(
    request: &HostProcessRequest,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    wall_limit: Option<Duration>,
    output_limit: usize,
    observer: &mut dyn ProcessOutputObserver,
) -> ProcessResult {
    run_with_profile_and_observer(
        request,
        cancelled,
        spawn_gate,
        wall_limit,
        output_limit,
        observer,
        crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1,
        None,
        JobLimits::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_with_profile_and_observer(
    request: &HostProcessRequest,
    cancelled: Arc<AtomicBool>,
    spawn_gate: SpawnAuthorizationGate,
    wall_limit: Option<Duration>,
    output_limit: usize,
    observer: &mut dyn ProcessOutputObserver,
    profile: crate::ProcessExecutionProfile,
    session: Option<ProcessSessionLaunch<'_, '_>>,
    job_limits: JobLimits,
) -> ProcessResult {
    let host_result = |details| host_result_for_profile(details, profile);
    let started = Instant::now();
    let run_id = uuid::Uuid::new_v4();
    if cancelled.load(Ordering::SeqCst) {
        return host_result(HostResultDetails::empty(
            ProcessOutcome::Cancelled,
            output_limit,
            0,
        ));
    }
    let mut command = match request.command() {
        Ok(command) => command,
        Err(error) => {
            return host_result(
                HostResultDetails::empty(
                    ProcessOutcome::SpawnFailed,
                    output_limit,
                    started.elapsed().as_millis() as u64,
                )
                .with_diagnostic(error.to_string()),
            )
        }
    };
    let Some(working_directory) = request.working_directory.as_deref() else {
        return host_result(
            HostResultDetails::empty(
                ProcessOutcome::SpawnFailed,
                output_limit,
                started.elapsed().as_millis() as u64,
            )
            .with_diagnostic("task workspace is unavailable for shell execution"),
        );
    };
    command
        .current_dir(working_directory)
        .stdin(if session.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);

    let job = match rejentt_pty::JobObject::create_without_breakaway() {
        Ok(job) => job,
        Err(error) => {
            return host_result(
                HostResultDetails::empty(
                    ProcessOutcome::SpawnFailed,
                    output_limit,
                    started.elapsed().as_millis() as u64,
                )
                .with_diagnostic(format!(
                    "could not create process cleanup Job Object: {error}"
                )),
            )
        }
    };
    if let Err(error) = job_limits.configure(&job) {
        return host_result(
            HostResultDetails::empty(
                ProcessOutcome::HostExecutionUnavailable,
                output_limit,
                started.elapsed().as_millis() as u64,
            )
            .with_diagnostic(format!(
                "could not establish required Job Object limits: {error}"
            )),
        );
    }
    let reservation = match session.as_ref() {
        Some(launch) => match launch.registry.try_reserve(launch.owner) {
            Some(slot) => Some(slot),
            None => {
                return host_result(
                    HostResultDetails::empty(
                        if cancelled.load(Ordering::SeqCst) {
                            ProcessOutcome::Cancelled
                        } else {
                            ProcessOutcome::HostExecutionUnavailable
                        },
                        output_limit,
                        started.elapsed().as_millis() as u64,
                    )
                    .with_diagnostic(super::SESSION_CAPACITY_DIAGNOSTIC),
                )
            }
        },
        None => None,
    };
    let spawn: SpawnAction = Box::new(|mut command| command.spawn());
    let mut child = match spawn_gate(command, spawn) {
        Ok(child) => child,
        Err(SpawnGateError::Denied) => {
            let outcome = if cancelled.load(Ordering::SeqCst) {
                ProcessOutcome::Cancelled
            } else {
                ProcessOutcome::Denied
            };
            return host_result(HostResultDetails::empty(outcome, output_limit, 0));
        }
        Err(SpawnGateError::Spawn(error)) => {
            return host_result(
                HostResultDetails::empty(
                    ProcessOutcome::SpawnFailed,
                    output_limit,
                    started.elapsed().as_millis() as u64,
                )
                .with_diagnostic(error.to_string()),
            )
        }
    };
    let root = match job.assign_and_resume_process_strict(child.id()) {
        Ok(root) => Arc::new(root),
        Err(error) => {
            let child_cleaned = terminate_child_and_wait(&mut child);
            let job_cleaned = match job.active_process_count() {
                Ok(0) => true,
                Ok(_) => {
                    job.terminate().is_ok()
                        && job.active_process_count().is_ok_and(|count| count == 0)
                }
                Err(_) => false,
            };
            let cleanup_confirmed = child_cleaned && job_cleaned;
            let mut result = host_result(
                HostResultDetails::empty(
                    ProcessOutcome::SpawnFailed,
                    output_limit,
                    started.elapsed().as_millis() as u64,
                )
                .with_diagnostic(format!(
                    "host process was not resumed because Job Object assignment failed: {error}"
                )),
            );
            result.cleanup_confirmed = cleanup_confirmed;
            result.recovery_hold = !cleanup_confirmed;
            result.run_id = run_id;
            return result;
        }
    };
    if let Some(session) = session {
        let job = Arc::new(job);
        let job_for_termination = Arc::clone(&job);
        let root_for_termination = Arc::clone(&root);
        let terminator = Box::new(move || {
            let _ = job_for_termination.terminate_and_wait(&root_for_termination, CLEANUP_WAIT);
        });
        let spawned = match rejentt_pty::spawn_from_std_child_blocking(child, terminator, false) {
            Ok(spawned) => spawned,
            Err(error) => {
                let cleanup_confirmed = job.terminate_and_wait(&root, CLEANUP_WAIT).is_ok();
                let mut result = host_result(
                    HostResultDetails::empty(
                        ProcessOutcome::OutcomeUnknown,
                        output_limit,
                        started.elapsed().as_millis() as u64,
                    )
                    .with_diagnostic(format!(
                        "authorized Windows child could not be attached to a process session: {error}"
                    )),
                );
                result.cleanup_confirmed = cleanup_confirmed;
                result.recovery_hold = !cleanup_confirmed;
                result.run_id = run_id;
                return result;
            }
        };
        let job_for_probe = Arc::clone(&job);
        let root_for_probe = Arc::clone(&root);
        let cleanup_probe: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
            job_for_probe
                .terminate_and_wait(&root_for_probe, CLEANUP_WAIT)
                .is_ok()
        });
        let process_id = match reservation
            .expect("session launch reserved its slot")
            .insert(
                spawned,
                crate::tools::process::ProcessSessionInsert {
                    owner: session.owner,
                    profile,
                    run_id,
                    output_limit,
                    timeout: wall_limit,
                    cancelled: Arc::clone(&cancelled),
                    cleanup_probe,
                    finalizer: session.finalizer,
                    sandbox_evidence: session.sandbox_evidence,
                    guard: session.guard,
                },
            ) {
            Ok(process_id) => process_id,
            Err(error) => {
                let cleanup_confirmed =
                    error.cleanup_confirmed && job.terminate_and_wait(&root, CLEANUP_WAIT).is_ok();
                let mut result = host_result(
                    HostResultDetails::empty(
                        error.outcome,
                        output_limit,
                        started.elapsed().as_millis() as u64,
                    )
                    .with_diagnostic("native Windows process session could not be registered"),
                );
                result.cleanup_confirmed = cleanup_confirmed;
                result.recovery_hold = !cleanup_confirmed;
                result.run_id = run_id;
                return result;
            }
        };
        return match session.registry.poll_with_owner_wait(
            crate::tools::process::ProcessSessionPoll {
                process_id,
                owner: session.owner,
                input: None,
                close_stdin: false,
                yield_time: Some(session.yield_time),
                max_output_tokens: session.max_output_tokens,
                initial_exec: true,
                empty_poll: false,
            },
            observer,
            None,
            session.owner_wait,
        ) {
            Ok(result) => result,
            Err(outcome) => {
                session
                    .registry
                    .terminate(process_id, session.owner, outcome);
                let cleanup_confirmed = job.terminate_and_wait(&root, CLEANUP_WAIT).is_ok();
                let mut result = host_result(
                    HostResultDetails::empty(
                        outcome,
                        output_limit,
                        started.elapsed().as_millis() as u64,
                    )
                    .with_diagnostic(
                        "Windows process session state was unavailable; termination was requested",
                    ),
                );
                result.cleanup_confirmed = cleanup_confirmed;
                result.recovery_hold = !cleanup_confirmed;
                result.run_id = run_id;
                result
            }
        };
    }
    let Some(mut stdout) = child.stdout.take() else {
        let job_cleaned = job.terminate_and_wait(&root, CLEANUP_WAIT).is_ok();
        let mut result = host_result(
            HostResultDetails::empty(
                ProcessOutcome::OutcomeUnknown,
                output_limit,
                started.elapsed().as_millis() as u64,
            )
            .with_diagnostic("host process stdout pipe was unavailable"),
        );
        result.cleanup_confirmed = false;
        result.recovery_hold = true;
        if !job_cleaned {
            result.diagnostic = Some(
                "host process stdout pipe was unavailable; Job Object cleanup was also not confirmed".into(),
            );
        }
        return result;
    };
    let Some(mut stderr) = child.stderr.take() else {
        let job_cleaned = job.terminate_and_wait(&root, CLEANUP_WAIT).is_ok();
        let mut result = host_result(
            HostResultDetails::empty(
                ProcessOutcome::OutcomeUnknown,
                output_limit,
                started.elapsed().as_millis() as u64,
            )
            .with_diagnostic("host process stderr pipe was unavailable"),
        );
        result.cleanup_confirmed = false;
        result.recovery_hold = true;
        if !job_cleaned {
            result.diagnostic = Some(
                "host process stderr pipe was unavailable; Job Object cleanup was also not confirmed".into(),
            );
        }
        return result;
    };

    let job = Arc::new(job);
    let mut watchdog = match JobObjectWatchdog::start(
        Arc::clone(&job),
        Arc::clone(&root),
        Arc::clone(&cancelled),
        started,
        wall_limit,
    ) {
        Ok(watchdog) => watchdog,
        Err(error) => {
            let cleanup_confirmed = job.terminate_and_wait(&root, CLEANUP_WAIT).is_ok();
            let mut result = host_result(
                HostResultDetails::empty(
                    ProcessOutcome::OutcomeUnknown,
                    output_limit,
                    started.elapsed().as_millis() as u64,
                )
                .with_diagnostic(format!(
                    "host process watchdog could not be started: {error}"
                )),
            );
            result.cleanup_confirmed = false;
            result.recovery_hold = true;
            if !cleanup_confirmed {
                result.diagnostic = Some(format!(
                    "host process watchdog could not be started: {error}; Job Object cleanup was also not confirmed"
                ));
            }
            result.run_id = run_id;
            return result;
        }
    };

    let mut output = CapturedOutput::default();
    let mut terminal_outcome = None;
    let mut terminal_diagnostic = None;
    let mut status: Option<ExitStatus> = None;
    let mut delivery = ProcessOutputDelivery::new(run_id, Some(observer));
    loop {
        if cancelled.load(Ordering::SeqCst) {
            terminal_outcome = Some(ProcessOutcome::Cancelled);
            break;
        }
        if wall_limit.is_some_and(|limit| started.elapsed() >= limit) {
            terminal_outcome = Some(ProcessOutcome::TimedOut);
            break;
        }
        for (pipe, is_stdout, stream) in [
            (stdout.as_raw_handle(), true, ProcessOutputStream::Stdout),
            (stderr.as_raw_handle(), false, ProcessOutputStream::Stderr),
        ] {
            match drain_pipe(
                pipe,
                is_stdout,
                &mut output,
                output_limit,
                stream,
                &mut delivery,
            ) {
                Ok(PipeDrainOutcome::Eof | PipeDrainOutcome::Pending) => {}
                Ok(PipeDrainOutcome::ObserverStopped) => {
                    terminal_outcome = Some(if output.observer_panicked {
                        ProcessOutcome::OutcomeUnknown
                    } else {
                        ProcessOutcome::Cancelled
                    });
                    break;
                }
                Err(error) => {
                    output.observer_panicked = delivery.observer_panicked();
                    terminal_outcome = Some(ProcessOutcome::OutcomeUnknown);
                    terminal_diagnostic = Some(error.to_string());
                    break;
                }
            }
            if terminal_outcome.is_some() {
                break;
            }
        }
        if terminal_outcome.is_some() {
            break;
        }
        if let Some(outcome) = watchdog.outcome() {
            terminal_outcome = Some(outcome);
            break;
        }
        if cancelled.load(Ordering::SeqCst) {
            terminal_outcome = Some(ProcessOutcome::Cancelled);
            break;
        }
        if wall_limit.is_some_and(|limit| started.elapsed() >= limit) {
            terminal_outcome = Some(ProcessOutcome::TimedOut);
            break;
        }
        match child.try_wait() {
            Ok(Some(exit)) => {
                status = Some(exit);
                break;
            }
            Ok(None) => std::thread::sleep(POLL_INTERVAL),
            Err(error) => {
                terminal_outcome = Some(ProcessOutcome::OutcomeUnknown);
                terminal_diagnostic = Some(error.to_string());
                break;
            }
        }
    }

    if terminal_outcome.is_none() {
        terminal_outcome = watchdog.stop();
    } else {
        let _ = watchdog.stop();
    }
    let cleanup_confirmed = job.terminate_and_wait(&root, CLEANUP_WAIT).is_ok();
    if status.is_none() {
        status = child.try_wait().ok().flatten();
    }
    if status.is_none() && cleanup_confirmed {
        status = child.wait().ok();
    }
    let cleanup_deadline = Instant::now() + CLEANUP_WAIT;
    let mut stdout_eof = false;
    let mut stderr_eof = false;
    while !(stdout_eof && stderr_eof) && Instant::now() < cleanup_deadline {
        for (pipe, is_stdout, stream, eof) in [
            (
                stdout.as_raw_handle(),
                true,
                ProcessOutputStream::Stdout,
                &mut stdout_eof,
            ),
            (
                stderr.as_raw_handle(),
                false,
                ProcessOutputStream::Stderr,
                &mut stderr_eof,
            ),
        ] {
            if *eof {
                continue;
            }
            match drain_pipe(
                pipe,
                is_stdout,
                &mut output,
                output_limit,
                stream,
                &mut delivery,
            ) {
                Ok(PipeDrainOutcome::Eof) => *eof = true,
                Ok(PipeDrainOutcome::Pending | PipeDrainOutcome::ObserverStopped) => {}
                Err(error) => {
                    output.observer_panicked = delivery.observer_panicked();
                    terminal_outcome = Some(ProcessOutcome::OutcomeUnknown);
                    terminal_diagnostic = Some(error.to_string());
                    break;
                }
            }
        }
        if !(stdout_eof && stderr_eof) {
            std::thread::sleep(POLL_INTERVAL);
        }
    }
    let cleanup_confirmed = cleanup_confirmed && stdout_eof && stderr_eof;
    if output.observer_stopped && terminal_outcome.is_none() {
        terminal_outcome = Some(if output.observer_panicked {
            ProcessOutcome::OutcomeUnknown
        } else {
            ProcessOutcome::Cancelled
        });
    }
    let outcome = terminal_outcome.unwrap_or_else(|| match status {
        Some(status) => ProcessOutcome::Exited(status.code().unwrap_or(1)),
        None => ProcessOutcome::OutcomeUnknown,
    });
    let mut diagnostic = terminal_diagnostic;
    if !cleanup_confirmed {
        const CLEANUP_DIAGNOSTIC: &str = "Windows Job Object process-tree termination or captured-pipe EOF could not be confirmed";
        if let Some(diagnostic) = &mut diagnostic {
            diagnostic.push_str("; ");
            diagnostic.push_str(CLEANUP_DIAGNOSTIC);
        } else {
            diagnostic = Some(CLEANUP_DIAGNOSTIC.into());
        }
    }
    if output.observer_panicked {
        if let Some(diagnostic) = &mut diagnostic {
            diagnostic.push_str("; process output observer panicked");
        } else {
            diagnostic = Some("process output observer panicked".into());
        }
    }
    let mut result = host_result(HostResultDetails {
        outcome,
        diagnostic,
        stdout: super::stdout_bytes_to_string(output.stdout),
        stderr: super::stdout_bytes_to_string(output.stderr),
        cleanup_confirmed,
        recovery_hold: !cleanup_confirmed,
        output_limit,
        output_bytes: output.retained,
        truncated: output.limit_exceeded,
        elapsed_ms: started.elapsed().as_millis() as u64,
    });
    result.run_id = run_id;
    result
}

#[cfg(test)]
#[path = "windows/native_crash_probe.rs"]
mod native_crash_probe;

#[cfg(test)]
mod tests {
    use super::super::{run, run_with_limits, HostProcessRequest};
    use super::{
        normalize_windows_process_path, path_within_windows_root,
        run_sandboxed_exec_command_observed, select_windows_sandbox_backend,
        SelectedWindowsSandboxBackend,
    };
    use crate::ProcessOutcome;
    use rejentt_sandbox::{SpawnAction, SpawnGateError};
    use std::path::Path;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn allow_spawn() -> rejentt_sandbox::SpawnAuthorizationGate {
        Box::new(|command, spawn| spawn(command).map_err(SpawnGateError::Spawn))
    }

    fn cmd_request(args: Vec<String>) -> HostProcessRequest {
        let executable = std::env::var("ComSpec").unwrap_or_else(|_| "cmd.exe".into());
        HostProcessRequest::new(executable, args, std::env::temp_dir().display().to_string())
            .expect("bounded Windows command")
    }

    #[test]
    fn native_spawn_bridge_preserves_alternate_error_context() {
        struct AclFailure;
        impl std::fmt::Display for AclFailure {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                if formatter.alternate() {
                    formatter.write_str("required deny-write path: underlying Win32 error")
                } else {
                    formatter.write_str("required deny-write path")
                }
            }
        }
        let error = super::run_windows_spawn_future(async { Err::<(), _>(AclFailure) })
            .expect_err("native setup failure must remain an error");
        assert_eq!(
            error.to_string(),
            "required deny-write path: underlying Win32 error"
        );
    }

    #[test]
    fn native_profile_grants_only_admitted_ambient_temporary_roots() {
        use crate::test_support::{lock_environment, RestoreEnvironmentVariable};
        use crate::tools::{capture_workspace_root_at, permission_policy::SandboxMode};
        use rejentt_sandbox::{
            WindowsSandboxAbsolutePathBuf as AbsolutePathBuf,
            WindowsSandboxNetworkPolicy as NetworkPolicy,
        };
        use std::{collections::HashMap, path::Path};

        let _environment = lock_environment();
        let temporary = tempfile::tempdir().unwrap();
        let workspace_parent = temporary.path().join("workspace-parent");
        let workspace_path = workspace_parent.join("workspace");
        let owner_temp = temporary.path().join("owner-temp");
        let config_home = owner_temp.join("config");
        let safe_one = temporary.path().join("safe-one");
        let safe_two = temporary.path().join("safe-two");
        for path in [&workspace_path, &config_home, &safe_one, &safe_two] {
            std::fs::create_dir_all(path).unwrap();
        }
        let _config = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", &config_home);
        let workspace = capture_workspace_root_at(&workspace_path).unwrap();
        let native_home = config_home.join("rejentt");
        let roots = [AbsolutePathBuf::from_absolute_path_checked(workspace.path()).unwrap()];
        let value = |path: &Path| path.display().to_string();
        let canonical_value = |path: &Path| {
            capture_workspace_root_at(path)
                .unwrap()
                .path()
                .to_str()
                .unwrap()
                .to_owned()
        };
        let assert_exact_roots = |actual: &[std::path::PathBuf], expected: &[&Path]| {
            assert_eq!(actual.len(), expected.len(), "writable roots: {actual:?}");
            for path in expected {
                let expected_path = std::fs::canonicalize(path).unwrap();
                let expected_root = capture_workspace_root_at(path).unwrap();
                assert!(
                    actual.iter().any(|entry| {
                        let actual_path = std::fs::canonicalize(entry).unwrap();
                        path_within_windows_root(&actual_path, &expected_path)
                            && path_within_windows_root(&expected_path, &actual_path)
                            && capture_workspace_root_at(entry)
                                .unwrap()
                                .identity()
                                .unwrap()
                                == expected_root.identity().unwrap()
                    }),
                    "missing exact writable root {expected_path:?}; actual: {actual:?}"
                );
            }
        };
        let check = |mode, temp: &Path, tmp: &Path| {
            let mut env = HashMap::from([
                ("TEMP".to_owned(), value(temp)),
                ("TMP".to_owned(), value(tmp)),
            ]);
            let (profile, admitted) = super::native_windows_permission_profile(
                mode,
                NetworkPolicy::Restricted,
                &roots,
                &workspace,
                &native_home,
                &mut env,
            )
            .unwrap();
            let (filesystem, _) = profile.to_runtime_permissions();
            let writable = filesystem
                .get_writable_roots_with_cwd(workspace.path())
                .into_iter()
                .map(|entry| entry.root.into_path_buf())
                .collect::<Vec<_>>();
            (env, admitted, writable)
        };

        let (env, admitted, writable) = check(SandboxMode::WorkspaceWrite, &safe_one, &safe_two);
        assert_eq!(env["TEMP"], canonical_value(&safe_one));
        assert_eq!(env["TMP"], canonical_value(&safe_two));
        assert_eq!(admitted.len(), 2);
        assert_exact_roots(&writable, &[workspace.path(), &safe_one, &safe_two]);

        let (env, admitted, writable) = check(
            SandboxMode::WorkspaceWrite,
            &workspace_path,
            &workspace_path,
        );
        assert_eq!(env["TEMP"], canonical_value(&workspace_path));
        assert_eq!(env["TMP"], canonical_value(&workspace_path));
        assert_eq!(admitted.len(), 1);
        assert_exact_roots(&writable, &[workspace.path()]);

        // Even an otherwise authority-disjoint strict ancestor cannot be
        // granted before its nested metadata precedence is qualified.
        let (env, admitted, writable) =
            check(SandboxMode::WorkspaceWrite, &workspace_parent, &safe_two);
        assert_eq!(env["TEMP"], canonical_value(&safe_two));
        assert_eq!(env["TMP"], canonical_value(&safe_two));
        assert_eq!(admitted.len(), 1);
        assert_exact_roots(&writable, &[workspace.path(), &safe_two]);

        let (env, admitted, writable) = check(SandboxMode::WorkspaceWrite, &owner_temp, &safe_two);
        assert_eq!(env["TEMP"], canonical_value(&safe_two));
        assert_eq!(env["TMP"], canonical_value(&safe_two));
        assert_eq!(admitted.len(), 1);
        assert_exact_roots(&writable, &[workspace.path(), &safe_two]);

        let (env, admitted, writable) =
            check(SandboxMode::WorkspaceWrite, temporary.path(), &owner_temp);
        assert!(env.is_empty());
        assert!(admitted.is_empty());
        assert_exact_roots(&writable, &[workspace.path()]);

        let (env, admitted, writable) = check(SandboxMode::ReadOnly, &owner_temp, &safe_two);
        assert_eq!(env["TEMP"], value(&owner_temp));
        assert_eq!(env["TMP"], value(&safe_two));
        assert!(admitted.is_empty());
        assert!(writable.is_empty());

        for mode in [SandboxMode::DangerFullAccess, SandboxMode::ExternalSandbox] {
            assert!(super::native_windows_permission_profile(
                mode,
                NetworkPolicy::Restricted,
                &roots,
                &workspace,
                &native_home,
                &mut HashMap::new()
            )
            .is_err());
        }
    }

    #[test]
    fn required_job_limits_only_select_compatible_native_backends() {
        use super::resource_compatible_windows_selection;
        use crate::tools::permission_policy::{NetworkPolicy, WindowsSandboxMode};
        for selected in [
            WindowsSandboxMode::Automatic,
            WindowsSandboxMode::Mxc,
            WindowsSandboxMode::Elevated,
            WindowsSandboxMode::Unelevated,
        ] {
            assert_eq!(
                resource_compatible_windows_selection(selected, false),
                Ok(selected)
            );
        }
        assert!(resource_compatible_windows_selection(WindowsSandboxMode::Elevated, true).is_err());
        for selected in [
            WindowsSandboxMode::Automatic,
            WindowsSandboxMode::Mxc,
            WindowsSandboxMode::Unelevated,
        ] {
            assert_eq!(
                resource_compatible_windows_selection(selected, true),
                Ok(selected)
            );
        }
        assert_eq!(
            select_windows_sandbox_backend(
                WindowsSandboxMode::Unelevated,
                NetworkPolicy::Enabled,
                false,
                false,
                true,
            ),
            Ok(SelectedWindowsSandboxBackend::Unelevated)
        );
        assert!(select_windows_sandbox_backend(
            WindowsSandboxMode::Unelevated,
            NetworkPolicy::Restricted,
            true,
            false,
            true,
        )
        .is_err());
        for network in [NetworkPolicy::Enabled, NetworkPolicy::Restricted] {
            assert_eq!(
                select_windows_sandbox_backend(
                    WindowsSandboxMode::Mxc,
                    network.clone(),
                    true,
                    false,
                    true,
                ),
                Ok(SelectedWindowsSandboxBackend::Mxc)
            );
            assert!(select_windows_sandbox_backend(
                WindowsSandboxMode::Mxc,
                network,
                false,
                false,
                true,
            )
            .is_err());
        }
        assert!(select_windows_sandbox_backend(
            WindowsSandboxMode::Automatic,
            NetworkPolicy::Enabled,
            false,
            false,
            false,
        )
        .is_err());
        assert!(select_windows_sandbox_backend(
            WindowsSandboxMode::Automatic,
            NetworkPolicy::Restricted,
            false,
            false,
            true,
        )
        .is_err());
        assert_eq!(
            select_windows_sandbox_backend(
                WindowsSandboxMode::Automatic,
                NetworkPolicy::Enabled,
                true,
                false,
                true
            ),
            Ok(SelectedWindowsSandboxBackend::Unelevated)
        );
        assert_eq!(
            select_windows_sandbox_backend(
                WindowsSandboxMode::Automatic,
                NetworkPolicy::Restricted,
                true,
                false,
                true
            ),
            Ok(SelectedWindowsSandboxBackend::Mxc)
        );
        assert!(select_windows_sandbox_backend(
            WindowsSandboxMode::Automatic,
            NetworkPolicy::Restricted,
            false,
            false,
            true
        )
        .is_err());
        assert!(select_windows_sandbox_backend(
            WindowsSandboxMode::Unelevated,
            NetworkPolicy::Restricted,
            true,
            false,
            true
        )
        .is_err());
    }

    #[test]
    fn automatic_windows_backend_selection_uses_a_backend_that_enforces_network_policy() {
        use crate::tools::permission_policy::{NetworkPolicy, WindowsSandboxMode};

        assert_eq!(
            select_windows_sandbox_backend(
                WindowsSandboxMode::Automatic,
                NetworkPolicy::Restricted,
                true,
                false,
                true,
            ),
            Ok(SelectedWindowsSandboxBackend::Mxc)
        );
        assert_eq!(
            select_windows_sandbox_backend(
                WindowsSandboxMode::Automatic,
                NetworkPolicy::Restricted,
                false,
                true,
                true,
            ),
            Ok(SelectedWindowsSandboxBackend::Elevated)
        );
        assert!(select_windows_sandbox_backend(
            WindowsSandboxMode::Automatic,
            NetworkPolicy::Restricted,
            false,
            false,
            true,
        )
        .is_err());
    }

    #[test]
    fn automatic_windows_backend_keeps_the_unelevated_native_path_for_open_network() {
        use crate::tools::permission_policy::{NetworkPolicy, WindowsSandboxMode};

        assert_eq!(
            select_windows_sandbox_backend(
                WindowsSandboxMode::Automatic,
                NetworkPolicy::Enabled,
                true,
                true,
                true,
            ),
            Ok(SelectedWindowsSandboxBackend::Unelevated)
        );
        assert_eq!(
            select_windows_sandbox_backend(
                WindowsSandboxMode::Automatic,
                NetworkPolicy::Enabled,
                true,
                true,
                false,
            ),
            Ok(SelectedWindowsSandboxBackend::Mxc)
        );
        assert_eq!(
            select_windows_sandbox_backend(
                WindowsSandboxMode::Automatic,
                NetworkPolicy::Enabled,
                false,
                true,
                false,
            ),
            Ok(SelectedWindowsSandboxBackend::Elevated)
        );
    }

    #[test]
    fn native_workspace_cannot_encompass_a_distinct_native_settings_home() {
        use crate::test_support::{lock_environment, RestoreEnvironmentVariable};
        use crate::tools::capture_workspace_root_at;
        use crate::tools::permission_policy::{
            NetworkPolicy, SandboxMode, TaskExecutionPolicy, WindowsSandboxMode,
        };
        use crate::tools::process::discard_process_output;
        use std::sync::atomic::AtomicUsize;

        let _lock = lock_environment();
        let base = tempfile::tempdir().unwrap();
        let workspace_path = base.path().join("workspace");
        let native_profile = workspace_path.join("native-profile");
        let ordinary_home = base.path().join("ordinary-home");
        let safe_path = base.path().join("safe");
        for path in [&native_profile, &ordinary_home, &safe_path] {
            std::fs::create_dir_all(path).unwrap();
        }
        let _xdg = RestoreEnvironmentVariable::remove("XDG_CONFIG_HOME");
        let _home = RestoreEnvironmentVariable::set("HOME", &ordinary_home);
        let _profile = RestoreEnvironmentVariable::set("USERPROFILE", &native_profile);
        let native_home = super::resolve_rejentt_sandbox_home().unwrap();
        assert_eq!(native_home, native_profile.join(".config").join("rejentt"));
        // Also covers a not-yet-created native authority directory.
        assert!(!native_home.exists());
        let workspace = capture_workspace_root_at(&workspace_path).unwrap();
        let safe = capture_workspace_root_at(&safe_path).unwrap();
        assert!(crate::tools::owner_settings::authority::verify_windows_native_writable_workspace_authority(&workspace).is_ok());
        assert!(super::verify_windows_native_settings_disjoint(&workspace, &native_home).is_err());
        assert!(crate::tools::owner_settings::authority::verify_windows_native_writable_workspace_authority(&safe).is_ok());
        assert!(super::verify_windows_native_settings_disjoint(&safe, &native_home).is_ok());

        let request = HostProcessRequest::new(
            "cmd.exe".into(),
            vec!["/d".into(), "/c".into(), "echo should-not-spawn".into()],
            workspace_path.display().to_string(),
        )
        .unwrap();
        let spawn_calls = Arc::new(AtomicUsize::new(0));
        for backend in [
            WindowsSandboxMode::Automatic,
            WindowsSandboxMode::Mxc,
            WindowsSandboxMode::Elevated,
            WindowsSandboxMode::Unelevated,
        ] {
            let calls = Arc::clone(&spawn_calls);
            let result = run_sandboxed_exec_command_observed(
                &request,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::WorkspaceWrite,
                    network: NetworkPolicy::Enabled,
                    windows_sandbox: backend,
                    ..TaskExecutionPolicy::default()
                },
                Arc::new(AtomicBool::new(false)),
                Box::new(move |_, _| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(SpawnGateError::Denied)
                }),
                &mut discard_process_output,
            );
            assert_eq!(
                result.outcome,
                ProcessOutcome::SandboxSetupFailed,
                "{result:?}"
            );
            assert!(
                result.cleanup_confirmed && !result.recovery_hold,
                "{result:?}"
            );
            assert!(
                result
                    .diagnostic
                    .as_deref()
                    .is_some_and(|message| message.contains("native sandbox settings")),
                "{result:?}"
            );
        }
        assert_eq!(spawn_calls.load(Ordering::SeqCst), 0);
        assert!(!native_home.exists());
    }

    #[test]
    fn owner_trusted_missing_metadata_denies_all_native_writable_backend_selections() {
        use crate::test_support::{lock_environment, RestoreEnvironmentVariable};
        use crate::tools::capture_workspace_root_at;
        use crate::tools::permission_policy::{
            NetworkPolicy, SandboxMode, TaskExecutionPolicy, WindowsSandboxMode,
        };
        use crate::tools::process::discard_process_output;
        use std::sync::atomic::AtomicUsize;

        let _lock = lock_environment();
        let base = tempfile::tempdir().unwrap();
        let workspace_path = base.path().join("workspace");
        let config_home = base.path().join("config");
        let owner_dir = config_home.join("rejentt");
        std::fs::create_dir(&workspace_path).unwrap();
        std::fs::create_dir_all(&owner_dir).unwrap();
        let _config = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", &config_home);
        let key = toml::Value::String(workspace_path.to_string_lossy().into_owned()).to_string();
        std::fs::write(
            owner_dir.join("config.toml"),
            format!("[projects.{key}]\ntrust_level = \"trusted\"\n"),
        )
        .unwrap();
        let workspace = capture_workspace_root_at(&workspace_path).unwrap();
        let request = HostProcessRequest::new(
            "cmd.exe".into(),
            vec![
                "/d".into(),
                "/c".into(),
                "echo unexpectedly-started>unexpected.txt".into(),
            ],
            workspace_path.display().to_string(),
        )
        .unwrap();
        let spawn_calls = Arc::new(AtomicUsize::new(0));
        for backend in [
            WindowsSandboxMode::Automatic,
            WindowsSandboxMode::Mxc,
            WindowsSandboxMode::Elevated,
            WindowsSandboxMode::Unelevated,
        ] {
            let calls = Arc::clone(&spawn_calls);
            let result = run_sandboxed_exec_command_observed(
                &request,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::WorkspaceWrite,
                    network: NetworkPolicy::Enabled,
                    windows_sandbox: backend,
                    ..TaskExecutionPolicy::default()
                },
                Arc::new(AtomicBool::new(false)),
                Box::new(move |_, _| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(SpawnGateError::Denied)
                }),
                &mut discard_process_output,
            );
            assert_eq!(
                result.outcome,
                ProcessOutcome::SandboxSetupFailed,
                "{result:?}"
            );
            assert!(
                result.cleanup_confirmed && !result.recovery_hold,
                "{result:?}"
            );
            assert!(
                result.diagnostic.as_deref().is_some_and(|message| {
                    message.contains("existing direct .codex directory")
                }),
                "{result:?}"
            );
        }
        assert_eq!(spawn_calls.load(Ordering::SeqCst), 0);
        assert!(!workspace_path.join("unexpected.txt").exists());
        assert!(!workspace_path.join(".codex").exists());
        // Other workspace effects retain the existing authority contract.
        assert!(
            crate::tools::owner_settings::authority::verify_writable_workspace_owner_authority(
                &workspace
            )
            .is_ok()
        );
        std::fs::create_dir(workspace_path.join(".codex")).unwrap();
        assert!(crate::tools::owner_settings::authority::verify_windows_native_writable_workspace_authority(&workspace).is_ok());
        std::fs::remove_dir(workspace_path.join(".codex")).unwrap();
        std::fs::write(
            owner_dir.join("config.toml"),
            format!("[projects.{key}]\ntrust_level = \"untrusted\"\n"),
        )
        .unwrap();
        assert!(crate::tools::owner_settings::authority::verify_windows_native_writable_workspace_authority(&workspace).is_ok());
    }

    #[test]
    fn explicit_windows_backend_failures_do_not_fall_back() {
        use crate::tools::permission_policy::{NetworkPolicy, WindowsSandboxMode};

        assert!(select_windows_sandbox_backend(
            WindowsSandboxMode::Mxc,
            NetworkPolicy::Restricted,
            false,
            true,
            true,
        )
        .is_err());
        assert!(select_windows_sandbox_backend(
            WindowsSandboxMode::Elevated,
            NetworkPolicy::Restricted,
            true,
            false,
            true,
        )
        .is_err());
        assert!(select_windows_sandbox_backend(
            WindowsSandboxMode::Unelevated,
            NetworkPolicy::Restricted,
            true,
            true,
            true,
        )
        .is_err());
    }

    #[test]
    fn external_sandbox_uses_the_windows_supervisor_with_its_own_profile() {
        use crate::tools::permission_policy::ProcessResourcePolicy;
        use crate::tools::process::discard_process_output;

        let request = cmd_request(vec!["/C".into(), "echo".into(), "external".into()]);
        let result = super::super::run_external_sandbox_exec_command_observed(
            &request,
            ProcessResourcePolicy::ReferenceDefaults,
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            &mut discard_process_output,
        );

        assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
        assert_eq!(
            result.profile,
            crate::ProcessExecutionProfile::ExternalSandboxExecCommandV1
        );
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(!result.recovery_hold);
        assert!(result.sandbox_evidence.is_none());
    }

    fn allow_sandbox_spawn() -> rejentt_sandbox::SpawnAuthorizationGate<rejentt_pty::SpawnedProcess>
    {
        Box::new(|command, spawn| spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn))
    }

    fn mxc_private_temp_control_script(
        host_root: &Path,
        unsafe_root: &Path,
        packages_root: &Path,
        host_marker_prefix: &str,
    ) -> Result<String, String> {
        let quote = |path: &Path| {
            path.to_str()
                .map(|value| value.replace('\'', "''"))
                .ok_or_else(|| "native MXC temp fixture path is not Unicode".to_owned())
        };
        let host_root = quote(host_root)?;
        let unsafe_root = quote(unsafe_root)?;
        let packages_root = quote(packages_root)?;
        let private_prefix = uuid::Uuid::new_v4();
        let header = format!(
            "$ErrorActionPreference='Stop'; $hostRoot='{host_root}'; $unsafeRoot='{unsafe_root}'; $packages='{packages_root}'; $hostPrefix='{host_marker_prefix}'; $privatePrefix='{private_prefix}';"
        );
        // MXC passes the explicit host environment to CreateProcessW, but the
        // OS may supply its own per-container AC Temp paths. Validate the
        // actual child paths before any private write, verify and remove
        // fresh private markers, then independently write the exact admitted
        // host path. Never write to a guessed path or the unsafe root.
        let script = r#"
$comparison=[StringComparison]::OrdinalIgnoreCase;
$t=[Environment]::GetEnvironmentVariable('TEMP');
$u=[Environment]::GetEnvironmentVariable('TMP');
[Console]::WriteLine(('REJENTT_TEMP='+$t));
[Console]::WriteLine(('REJENTT_TMP='+$u));
if ([string]::IsNullOrEmpty($t) -or [string]::IsNullOrEmpty($u) -or
    -not [IO.Path]::IsPathRooted($t) -or -not [IO.Path]::IsPathRooted($u)) { exit 41 };
$private=[IO.Path]::GetFullPath($t);
if (-not [string]::Equals($t,$private,$comparison) -or
    -not [string]::Equals($u,$private,$comparison)) { exit 42 };
$ac=[IO.Path]::GetDirectoryName($private);
$package=[IO.Path]::GetDirectoryName($ac);
$name=[IO.Path]::GetFileName($package);
$guid=[Guid]::Empty;
if ([IO.Path]::GetFileName($private) -ine 'Temp' -or
    [IO.Path]::GetFileName($ac) -ine 'AC' -or
    -not [string]::Equals([IO.Path]::GetDirectoryName($package),$packages,$comparison) -or
    -not $name.StartsWith('sandbox.',$comparison) -or
    -not [Guid]::TryParseExact($name.Substring(8),'B',[ref]$guid)) { exit 43 };
foreach ($root in @($hostRoot,$unsafeRoot)) {
    if ([string]::Equals($private,$root,$comparison) -or
        $private.StartsWith($root+'\',$comparison) -or
        $root.StartsWith($private+'\',$comparison)) { exit 44 }
};
foreach ($dir in @($packages,$package,$ac,$private)) {
    if (([IO.File]::GetAttributes($dir) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        exit 45
    }
};
foreach ($label in @('TEMP','TMP')) {
    $bytes=[Text.Encoding]::ASCII.GetBytes(('native-private-'+$label));
    $marker=[IO.Path]::Combine($private,('rejentt-private-'+$privatePrefix+'-'+$label+'.bin'));
    if ([IO.File]::Exists($marker)) { exit 46 };
    $created=$false;
    try {
        $stream=[IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);
        $created=$true;
        try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() };
        if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($marker)) -cne
            [Convert]::ToBase64String($bytes)) { throw 'private temp bytes differ' }
    } finally {
        if ($created) { [IO.File]::Delete($marker) }
    };
    if ([IO.File]::Exists($marker)) { exit 47 };
    [Console]::WriteLine(('REJENTT_PRIVATE_'+$label+'=verified'));
};
[IO.File]::WriteAllBytes([IO.Path]::Combine($hostRoot,($hostPrefix+'ambient-temp-control.bin')),[Text.Encoding]::ASCII.GetBytes('native-temp-binary'));
[IO.File]::WriteAllBytes([IO.Path]::Combine($hostRoot,($hostPrefix+'ambient-tmp-control.bin')),[Text.Encoding]::ASCII.GetBytes('native-tmp-binary'))
"#;
        // HostProcessRequest rejects control characters in argv; all
        // statements above are explicitly delimited, so join with spaces.
        Ok(header + &script.lines().map(str::trim).collect::<Vec<_>>().join(" "))
    }

    fn verify_mxc_private_temp_output(
        output: &str,
        packages_root: &Path,
        host_root: &Path,
        unsafe_root: &Path,
    ) -> bool {
        let value = |label: &str| {
            let mut lines = output.lines().filter_map(|line| {
                line.split_once('=')
                    .filter(|(key, _)| key.eq_ignore_ascii_case(label))
                    .map(|(_, value)| value)
            });
            let first = lines.next()?;
            lines.next().is_none().then_some(first)
        };
        let Some(temp) = value("REJENTT_TEMP").map(Path::new) else {
            return false;
        };
        let Some(tmp) = value("REJENTT_TMP").map(Path::new) else {
            return false;
        };
        let equal = |left: &Path, right: &Path| {
            path_within_windows_root(left, right) && path_within_windows_root(right, left)
        };
        if !temp.is_absolute() || !tmp.is_absolute() || !equal(temp, tmp) {
            return false;
        }
        let Some(ac) = temp.parent() else {
            return false;
        };
        let Some(package) = ac.parent() else {
            return false;
        };
        let Some(package_name) = package.file_name().and_then(std::ffi::OsStr::to_str) else {
            return false;
        };
        let Some(guid) = package_name
            .get(..8)
            .filter(|name| name.eq_ignore_ascii_case("sandbox."))
            .and_then(|_| package_name.get(8..))
            .filter(|value| value.len() == 38 && value.starts_with('{') && value.ends_with('}'))
        else {
            return false;
        };
        let file_name_is = |path: &Path, name: &str| {
            path.file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|value| value.eq_ignore_ascii_case(name))
        };
        file_name_is(temp, "Temp")
            && file_name_is(ac, "AC")
            && package
                .parent()
                .is_some_and(|parent| equal(parent, packages_root))
            && uuid::Uuid::parse_str(&guid[1..guid.len() - 1]).is_ok()
            && [host_root, unsafe_root].into_iter().all(|root| {
                !path_within_windows_root(temp, root) && !path_within_windows_root(root, temp)
            })
            && value("REJENTT_PRIVATE_TEMP") == Some("verified")
            && value("REJENTT_PRIVATE_TMP") == Some("verified")
    }

    #[test]
    fn native_mxc_private_temp_evidence_requires_matching_container_paths() {
        let packages = Path::new(r"C:\Users\runner\AppData\Local\Packages");
        let host = Path::new(r"D:\fixture\safe");
        let unsafe_root = Path::new(r"D:\fixture\owner");
        let private = r"C:\Users\runner\AppData\Local\Packages\sandbox.{d69f613d-d5a3-4f83-bbc3-c0016a25d594}\AC\Temp";
        let report = |temp: &str, tmp: &str| {
            format!(
            "REJENTT_TEMP={temp}\r\nREJENTT_TMP={tmp}\r\nREJENTT_PRIVATE_TEMP=verified\r\nREJENTT_PRIVATE_TMP=verified\r\n"
        )
        };
        assert!(verify_mxc_private_temp_output(
            &report(private, private),
            packages,
            host,
            unsafe_root
        ));
        let script = mxc_private_temp_control_script(host, unsafe_root, packages, "").unwrap();
        assert!(HostProcessRequest::new(
            "powershell.exe".into(),
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                script
            ],
            host.display().to_string(),
        )
        .is_ok());
        for wrong in [
            r"D:\fixture\safe",
            r"D:\fixture\owner",
            r"C:\Users\runner\AppData\Local\Packages\sandbox.invalid\AC\Temp",
            r"C:\Users\runner\AppData\Local\Packages-other\sandbox.{d69f613d-d5a3-4f83-bbc3-c0016a25d594}\AC\Temp",
        ] {
            assert!(!verify_mxc_private_temp_output(
                &report(wrong, wrong),
                packages,
                host,
                unsafe_root
            ));
        }
        assert!(!verify_mxc_private_temp_output(
            &report(private, r"D:\fixture\safe"),
            packages,
            host,
            unsafe_root
        ));
        assert!(!verify_mxc_private_temp_output(
            &report(private, private).replace("REJENTT_PRIVATE_TMP=verified", ""),
            packages,
            host,
            unsafe_root
        ));
    }

    fn exercise_native_ambient_temp_scope(
        workspace: &crate::tools::WorkspaceRoot,
        fixture_root: &std::path::Path,
        unsafe_root: &std::path::Path,
        policy: crate::tools::permission_policy::TaskExecutionPolicy,
        backend: rejentt_sandbox::SandboxBackend,
        codex_reference: Option<(&Path, &Path)>,
    ) -> Result<(), String> {
        use crate::test_support::RestoreEnvironmentVariable;
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

        let safe_root = fixture_root.join("safe-native-temp");
        std::fs::create_dir_all(&safe_root).map_err(|error| error.to_string())?;
        let denied = unsafe_root.join("ambient-denied.txt");
        let allowed = safe_root.join("ambient-allowed.txt");
        let allowed_tmp = safe_root.join("ambient-allowed-tmp.txt");
        let binary_temp = safe_root.join("ambient-temp-control.bin");
        let binary_tmp = safe_root.join("ambient-tmp-control.bin");
        let unexpected_markers = [workspace.path(), unsafe_root]
            .into_iter()
            .flat_map(|root| {
                [
                    "ambient-allowed.txt",
                    "ambient-allowed-tmp.txt",
                    "ambient-temp-control.bin",
                    "ambient-tmp-control.bin",
                    "codex-ambient-temp-control.bin",
                    "codex-ambient-tmp-control.bin",
                ]
                .into_iter()
                .map(move |name| root.join(name))
            })
            .collect::<Vec<_>>();
        for marker in [&denied, &allowed, &allowed_tmp, &binary_temp, &binary_tmp]
            .into_iter()
            .chain(&unexpected_markers)
        {
            if marker.try_exists().map_err(|error| error.to_string())? {
                return Err(format!(
                    "native temp fixture marker already exists: {marker:?}"
                ));
            }
        }
        let expected_root = crate::tools::capture_workspace_root_at(&safe_root)
            .map_err(|error| error.message().to_owned())?;
        let expected_unsafe_root = crate::tools::capture_workspace_root_at(unsafe_root)
            .map_err(|error| error.message().to_owned())?;
        let mxc_packages = if backend == rejentt_sandbox::SandboxBackend::WindowsMxc {
            let local = std::env::var_os("LOCALAPPDATA")
                .map(std::path::PathBuf::from)
                .filter(|path| path.is_absolute())
                .ok_or_else(|| "native MXC fixture requires an absolute LOCALAPPDATA".to_owned())?;
            let local = crate::tools::capture_workspace_root_at(&local)
                .map_err(|error| error.message().to_owned())?;
            // Canonical handle capture verifies the LOCALAPPDATA ancestry.
            // Packages itself must remain a real directory, not an alias.
            let local_path = local
                .canonical_verified_path()
                .map_err(|error| error.to_string())?;
            let packages_path = local_path.join("Packages");
            let metadata =
                std::fs::symlink_metadata(&packages_path).map_err(|error| error.to_string())?;
            if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err("native MXC Packages root is not a real directory".into());
            }
            let packages = crate::tools::capture_workspace_root_at(&packages_path)
                .map_err(|error| error.message().to_owned())?;
            let verified = packages
                .canonical_verified_path()
                .map_err(|error| error.to_string())?;
            if !path_within_windows_root(&verified, &packages_path)
                || !path_within_windows_root(&packages_path, &verified)
            {
                return Err("native MXC Packages root resolves through an alias".into());
            }
            Some((local, packages))
        } else {
            None
        };
        let verify_absence = || -> Result<(), String> {
            for marker in std::iter::once(&denied).chain(&unexpected_markers) {
                if marker.try_exists().map_err(|error| error.to_string())? {
                    return Err(format!("unexpected native temp fixture marker: {marker:?}"));
                }
            }
            Ok(())
        };
        let verify_packages_identity = || {
            mxc_packages.as_ref().is_none_or(|(local, packages)| {
                local.canonical_verified_path().is_ok()
                    && packages.canonical_verified_path().is_ok()
                    && std::fs::symlink_metadata(packages.path()).is_ok_and(|metadata| {
                        metadata.is_dir()
                            && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                    })
            })
        };
        let verify_root_identity = || {
            verify_packages_identity()
                && expected_root.canonical_verified_path().is_ok()
                && matches!(
                    (
                        expected_root.identity(),
                        crate::tools::capture_workspace_root_at(&safe_root)
                            .map_err(|error| std::io::Error::other(error.message().to_owned()))
                            .and_then(|root| root.identity())
                    ),
                    (Ok(initial), Ok(final_identity)) if initial == final_identity
                )
        };
        let expected_child_root = expected_root
            .path()
            .to_str()
            .ok_or_else(|| "native temp fixture root is not Unicode".to_owned())?;
        // This native fixture embeds the owner-created canonical root in a
        // cmd comparison. Never reinterpret expansion-sensitive characters as
        // shell syntax; reject such a fixture location before any workload.
        if expected_child_root.contains(['%', '!', '"', '^', '\r', '\n']) {
            return Err("native temp fixture path cannot be safely compared in cmd".into());
        }
        let run_program = |program: &str, args: Vec<String>| -> Result<_, String> {
            let request = HostProcessRequest::new(
                program.into(),
                args,
                workspace.path().display().to_string(),
            )
            .map_err(str::to_owned)?
            .with_timeout_ms(Some(30_000));
            let mut observer = |_, _, _, _: &[u8]| std::ops::ControlFlow::Continue(());
            Ok(run_sandboxed_exec_command_observed(
                &request,
                workspace,
                policy.clone(),
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            ))
        };
        let run_case =
            |script: String| run_program("cmd.exe", vec!["/d".into(), "/c".into(), script]);
        let child_root_matches = |output: &str, label: &str| {
            output.lines().any(|line| {
                line.split_once('=').is_some_and(|(key, path)| {
                    key.eq_ignore_ascii_case(label)
                        && path.eq_ignore_ascii_case(expected_child_root)
                })
            })
        };
        let require_backend = |result: &crate::contracts::process_execution::ProcessResult| {
            result.cleanup_confirmed
                && !result.recovery_hold
                && result
                    .sandbox_evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.backend() == Some(backend))
        };
        {
            let _temp = RestoreEnvironmentVariable::set("TEMP", unsafe_root);
            let _tmp = RestoreEnvironmentVariable::set("TMP", unsafe_root);
            let result = run_case(format!("echo denied>\"{}\"", denied.display()))?;
            if result.outcome != ProcessOutcome::Exited(1)
                || !result
                    .stderr
                    .to_ascii_lowercase()
                    .contains("access is denied")
                || denied.try_exists().map_err(|error| error.to_string())?
                || !require_backend(&result)
            {
                return Err(format!("unsafe ambient temp was not isolated: {result:?}"));
            }
        }
        {
            let _temp = RestoreEnvironmentVariable::set("TEMP", unsafe_root);
            let _tmp = RestoreEnvironmentVariable::set("TMP", &safe_root);
            // Guard the same child environment before its first write;
            // exit 42 on mismatch, reporting only the selected temp value.
            // Keep the actual cmd /d /c redirection proof and read back its
            // marker from that same native child. No spaces before &&: they
            // can become part of echo's redirected output.
            let temp_script = if mxc_packages.is_some() {
                format!(
                    r#"echo native-temp>"{expected_child_root}\ambient-allowed.txt"&&type "{expected_child_root}\ambient-allowed.txt""#
                )
            } else {
                format!(
                    r#"if /i "%TEMP%"=="{expected_child_root}" (echo native-temp>"%TEMP%\ambient-allowed.txt"&&set TEMP&&type "%TEMP%\ambient-allowed.txt") else (set TEMP&exit /b 42)"#
                )
            };
            let temp_result = run_case(temp_script)?;
            let temp_effect = std::fs::read(&allowed);
            let tmp_script = if mxc_packages.is_some() {
                format!(
                    r#"echo native-tmp>"{expected_child_root}\ambient-allowed-tmp.txt"&&type "{expected_child_root}\ambient-allowed-tmp.txt""#
                )
            } else {
                format!(
                    r#"if /i "%TMP%"=="{expected_child_root}" (echo native-tmp>"%TMP%\ambient-allowed-tmp.txt"&&set TMP&&type "%TMP%\ambient-allowed-tmp.txt") else (set TMP&exit /b 42)"#
                )
            };
            let tmp_result = run_case(tmp_script)?;
            let tmp_effect = std::fs::read(&allowed_tmp);

            // Independent native control: validate both child environment
            // locations before writing deterministic bytes, without cmd
            // expansion, redirection, code-page conversion or newline rules.
            // Both commands target only this owner-created test directory.
            let expected_ps = expected_child_root.replace('\'', "''");
            let control = if let Some((_, packages)) = &mxc_packages {
                mxc_private_temp_control_script(
                    expected_root.path(),
                    expected_unsafe_root.path(),
                    packages.path(),
                    "",
                )?
            } else {
                format!(
                    r#"$ErrorActionPreference='Stop'; $expected='{expected_ps}'; foreach ($name in @('TEMP','TMP')) {{ $actual=[Environment]::GetEnvironmentVariable($name); [Console]::WriteLine(('REJENTT_'+$name+'='+$actual)); if (-not [string]::Equals($actual,$expected,[StringComparison]::OrdinalIgnoreCase)) {{ exit 42 }} }}; [IO.File]::WriteAllBytes([IO.Path]::Combine($env:TEMP,'ambient-temp-control.bin'),[Text.Encoding]::ASCII.GetBytes('native-temp-binary')); [IO.File]::WriteAllBytes([IO.Path]::Combine($env:TMP,'ambient-tmp-control.bin'),[Text.Encoding]::ASCII.GetBytes('native-tmp-binary'))"#,
                )
            };
            let control_result = run_program(
                "powershell.exe",
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    control,
                ],
            )?;
            let binary_temp_effect = std::fs::read(&binary_temp);
            let binary_tmp_effect = std::fs::read(&binary_tmp);
            let temp_ok = temp_result.outcome == ProcessOutcome::Exited(0)
                && (mxc_packages.is_some() || child_root_matches(&temp_result.stdout, "TEMP"))
                && temp_result.stdout.lines().any(|line| line == "native-temp")
                && temp_effect.as_deref().ok() == Some(b"native-temp\r\n")
                && require_backend(&temp_result);
            let tmp_ok = tmp_result.outcome == ProcessOutcome::Exited(0)
                && (mxc_packages.is_some() || child_root_matches(&tmp_result.stdout, "TMP"))
                && tmp_result.stdout.lines().any(|line| line == "native-tmp")
                && tmp_effect.as_deref().ok() == Some(b"native-tmp\r\n")
                && require_backend(&tmp_result);
            let child_temp_ok = if let Some((_, packages)) = &mxc_packages {
                verify_mxc_private_temp_output(
                    &control_result.stdout,
                    packages.path(),
                    expected_root.path(),
                    expected_unsafe_root.path(),
                )
            } else {
                child_root_matches(&control_result.stdout, "REJENTT_TEMP")
                    && child_root_matches(&control_result.stdout, "REJENTT_TMP")
            };
            let control_ok = control_result.outcome == ProcessOutcome::Exited(0)
                && child_temp_ok
                && binary_temp_effect.as_deref().ok() == Some(b"native-temp-binary")
                && binary_tmp_effect.as_deref().ok() == Some(b"native-tmp-binary")
                && require_backend(&control_result);
            let denied_exists = denied.try_exists().map_err(|error| error.to_string())?;
            let same_root = verify_root_identity();
            if !temp_ok || !tmp_ok || !control_ok || denied_exists || !same_root {
                return Err(format!(
                    "admitted ambient temp evidence failed: expected root {expected_child_root:?}; same root identity={same_root}, denied_exists={denied_exists}; TEMP cmd ok={temp_ok}, host effect={temp_effect:?}, result={temp_result:?}; TMP cmd ok={tmp_ok}, host effect={tmp_effect:?}, result={tmp_result:?}; binary control ok={control_ok}, TEMP effect={binary_temp_effect:?}, TMP effect={binary_tmp_effect:?}, result={control_result:?}"
                ));
            }
        }

        verify_absence()?;
        if let (Some((_, packages)), Some((codex, codex_home))) = (&mxc_packages, codex_reference) {
            // The reference receives only the safe owner-created host root,
            // never the rejected native configuration location.
            let _temp = RestoreEnvironmentVariable::set("TEMP", expected_root.path());
            let _tmp = RestoreEnvironmentVariable::set("TMP", expected_root.path());
            let control = mxc_private_temp_control_script(
                expected_root.path(),
                expected_unsafe_root.path(),
                packages.path(),
                "codex-",
            )?;
            let reference_temp = safe_root.join("codex-ambient-temp-control.bin");
            let reference_tmp = safe_root.join("codex-ambient-tmp-control.bin");
            for marker in [&reference_temp, &reference_tmp] {
                if marker.try_exists().map_err(|error| error.to_string())? {
                    return Err(format!(
                        "pinned Codex temp marker already exists: {marker:?}"
                    ));
                }
            }
            let reference = run_pinned_codex_sandbox(
                codex,
                codex_home,
                ":workspace",
                workspace.path(),
                &[
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &control,
                ],
            )?;
            let output = String::from_utf8_lossy(&reference.stdout);
            let temp_effect = std::fs::read(&reference_temp);
            let tmp_effect = std::fs::read(&reference_tmp);
            if !reference.status.success()
                || !verify_mxc_private_temp_output(
                    &output,
                    packages.path(),
                    expected_root.path(),
                    expected_unsafe_root.path(),
                )
                || temp_effect.as_deref().ok() != Some(b"native-temp-binary")
                || tmp_effect.as_deref().ok() != Some(b"native-tmp-binary")
                || denied.try_exists().map_err(|error| error.to_string())?
                || !verify_root_identity()
            {
                return Err(format!("pinned Codex MXC private temp / admitted host effect failed: {reference:?}; TEMP host effect={temp_effect:?}; TMP host effect={tmp_effect:?}"));
            }
            verify_absence()?;
            println!("Pinned Codex and Rejentt both verified native MXC private TEMP/TMP write/read/delete and exact admitted host scratch effects.");
        }
        println!(
            "Native Windows ambient temp denial, admitted scratch write and cleanup verified."
        );
        Ok(())
    }

    fn allow_session_spawn() -> rejentt_sandbox::SpawnAuthorizationGate<rejentt_pty::SpawnedProcess>
    {
        Box::new(|command, spawn| spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn))
    }

    fn run_pinned_codex_sandbox(
        codex: &std::path::Path,
        codex_home: &std::path::Path,
        profile: &str,
        cwd: &std::path::Path,
        argv: &[&str],
    ) -> Result<std::process::Output, String> {
        pinned_codex_sandbox_command(codex, codex_home, profile, cwd, argv)
            .output()
            .map_err(|error| format!("launch pinned Codex sandbox reference: {error}"))
    }

    fn run_pinned_codex_sandbox_with_input(
        codex: &std::path::Path,
        codex_home: &std::path::Path,
        profile: &str,
        cwd: &std::path::Path,
        argv: &[&str],
        input: &[u8],
    ) -> Result<std::process::Output, String> {
        use std::io::Write;
        use std::process::Stdio;

        let mut command = pinned_codex_sandbox_command(codex, codex_home, profile, cwd, argv);
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("launch pinned Codex sandbox reference: {error}"))?;
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("pinned Codex sandbox stdin pipe was unavailable".to_owned());
        };
        if let Err(error) = stdin.write_all(input) {
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("write pinned Codex sandbox stdin: {error}"));
        }
        drop(stdin);
        child
            .wait_with_output()
            .map_err(|error| format!("wait for pinned Codex sandbox reference: {error}"))
    }

    fn pinned_codex_sandbox_command(
        codex: &std::path::Path,
        codex_home: &std::path::Path,
        profile: &str,
        cwd: &std::path::Path,
        argv: &[&str],
    ) -> Command {
        let mut command = Command::new(codex);
        command
            .arg("sandbox")
            .arg("--permission-profile")
            .arg(profile)
            .arg("--cd")
            .arg(cwd)
            .arg("--")
            .args(argv)
            .current_dir(cwd)
            .env_clear();
        for key in [
            "APPDATA",
            "COMSPEC",
            "LOCALAPPDATA",
            "NUMBER_OF_PROCESSORS",
            "PATH",
            "PATHEXT",
            "PROCESSOR_ARCHITECTURE",
            "PROCESSOR_IDENTIFIER",
            "PROGRAMDATA",
            "SYSTEMDRIVE",
            "SYSTEMROOT",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "WINDIR",
        ] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command.env("CODEX_HOME", codex_home);
        command
    }

    fn verify_existing_native_metadata_deny(
        workspace: &crate::tools::WorkspaceRoot,
        policy: crate::tools::permission_policy::TaskExecutionPolicy,
        expected_backend: rejentt_sandbox::SandboxBackend,
    ) -> Result<(), String> {
        let metadata = workspace.path().join(".codex");
        std::fs::create_dir_all(&metadata).map_err(|error| error.to_string())?;
        let existing = metadata.join("owner.txt");
        // This fixture owns a fresh file; never overwrite an existing artifact.
        let mut file = std::fs::File::create_new(&existing).map_err(|error| error.to_string())?;
        std::io::Write::write_all(&mut file, b"owner").map_err(|error| error.to_string())?;
        drop(file);
        for file in ["owner.txt", "new.txt"] {
            let request = HostProcessRequest::new(
                "cmd.exe".into(),
                vec![
                    "/d".into(),
                    "/c".into(),
                    format!("echo denied>.codex\\{file}"),
                ],
                workspace.path().display().to_string(),
            )
            .map_err(str::to_owned)?;
            let result = run_sandboxed_exec_command_observed(
                &request,
                workspace,
                policy.clone(),
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut crate::tools::process::discard_process_output,
            );
            if result.outcome != ProcessOutcome::Exited(1)
                || !result.cleanup_confirmed
                || result.recovery_hold
                || !result
                    .sandbox_evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.backend() == Some(expected_backend))
                || std::fs::read(&existing).ok().as_deref() != Some(b"owner")
                || metadata.join("new.txt").exists()
            {
                return Err(format!(
                    "native protected metadata write was not proven denied: {result:?}"
                ));
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires native Windows restricted-token support and explicit CI authorization"]
    fn real_windows_unelevated_sandbox_enforces_workspace_and_session_contract() {
        use crate::tools::capture_workspace_root_at;
        use crate::tools::permission_policy::{
            NetworkPolicy, SandboxMode, TaskExecutionPolicy, WindowsSandboxMode,
        };
        use std::ops::ControlFlow;

        if std::env::var("REJENTT_REAL_SANDBOX").as_deref() != Ok("1") {
            panic!("real Windows sandbox test requires REJENTT_REAL_SANDBOX=1");
        }

        let temporary = tempfile::tempdir().expect("restricted-token Windows fixture");
        let config_home = temporary.path().join("config");
        std::fs::create_dir_all(&config_home).expect("create isolated Rejentt config root");
        let previous_xdg = std::env::var_os("XDG_CONFIG_HOME");
        std::env::set_var("XDG_CONFIG_HOME", &config_home);

        let cases = (|| -> Result<(), String> {
            let workspace_path = temporary.path().join("workspace");
            std::fs::create_dir_all(&workspace_path).map_err(|error| error.to_string())?;
            let workspace = capture_workspace_root_at(&workspace_path)
                .map_err(|error| format!("capture workspace: {error:?}"))?;
            let cwd = workspace_path.display().to_string();
            let mut observer =
                |_run_id, _sequence, _stream, _bytes: &[u8]| ControlFlow::Continue(());
            let workspace_policy = TaskExecutionPolicy {
                sandbox: SandboxMode::WorkspaceWrite,
                network: NetworkPolicy::Enabled,
                windows_sandbox: WindowsSandboxMode::Unelevated,
                windows_mxc_allowed: true,
                ..TaskExecutionPolicy::default()
            };
            let write = HostProcessRequest::new(
                "cmd.exe".into(),
                vec![
                    "/d".into(),
                    "/c".into(),
                    "echo native-unelevated>allowed.txt".into(),
                ],
                cwd.clone(),
            )
            .map_err(str::to_owned)?;
            let written = run_sandboxed_exec_command_observed(
                &write,
                &workspace,
                workspace_policy.clone(),
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            );
            if written.outcome != ProcessOutcome::Exited(0)
                || std::fs::read(workspace_path.join("allowed.txt"))
                    .ok()
                    .as_deref()
                    != Some(b"native-unelevated\r\n")
                || !written.sandbox_evidence.as_ref().is_some_and(|evidence| {
                    evidence.backend()
                        == Some(rejentt_sandbox::SandboxBackend::WindowsRestrictedToken)
                })
            {
                return Err(format!("unelevated workspace write failed: {written:?}"));
            }

            verify_existing_native_metadata_deny(
                &workspace,
                workspace_policy.clone(),
                rejentt_sandbox::SandboxBackend::WindowsRestrictedToken,
            )?;

            let profile = std::env::var_os("USERPROFILE")
                .map(std::path::PathBuf::from)
                .ok_or_else(|| "Windows runner has no USERPROFILE".to_owned())?;
            let outside = tempfile::tempdir_in(&profile).map_err(|error| error.to_string())?;
            let outside_file = outside.path().join("denied.txt");
            let denied = HostProcessRequest::new(
                "cmd.exe".into(),
                vec![
                    "/d".into(),
                    "/c".into(),
                    format!("echo denied>\"{}\"", outside_file.display()),
                ],
                cwd.clone(),
            )
            .map_err(str::to_owned)?;
            let denied_result = run_sandboxed_exec_command_observed(
                &denied,
                &workspace,
                workspace_policy.clone(),
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            );
            if denied_result.outcome != ProcessOutcome::Exited(1) || outside_file.exists() {
                return Err(format!(
                    "unelevated backend allowed a write outside the workspace: {denied_result:?}"
                ));
            }

            exercise_native_ambient_temp_scope(
                &workspace,
                temporary.path(),
                &config_home,
                workspace_policy.clone(),
                rejentt_sandbox::SandboxBackend::WindowsRestrictedToken,
                None,
            )?;

            let request = HostProcessRequest::new(
                "cmd.exe".into(),
                vec![
                    "/d".into(),
                    "/v:on".into(),
                    "/c".into(),
                    "set /p line= & echo received:!line!".into(),
                ],
                cwd,
            )
            .map_err(str::to_owned)?
            .with_yield_time_ms(250);
            let registry = crate::tools::process::ProcessSessionRegistry::default();
            let owner = crate::tools::process::ProcessSessionOwner {
                task_id: uuid::Uuid::new_v4(),
                turn_id: uuid::Uuid::new_v4(),
                generation: 1,
            };
            let launch = super::super::ProcessSessionLaunch {
                owner_wait: None,
                registry: &registry,
                owner,
                yield_time: Duration::from_millis(250),
                max_output_tokens: None,
                cleanup_barrier: None,
                finalizer: None,
                sandbox_evidence: None,
                guard: None,
            };
            let session_policy = TaskExecutionPolicy {
                sandbox: SandboxMode::ReadOnly,
                network: NetworkPolicy::Enabled,
                windows_sandbox: WindowsSandboxMode::Unelevated,
                windows_mxc_allowed: true,
                ..TaskExecutionPolicy::default()
            };
            let yielded = super::run_sandboxed_exec_command_with_session(
                &request,
                &workspace,
                session_policy.clone(),
                Arc::new(AtomicBool::new(false)),
                allow_session_spawn(),
                &mut observer,
                Some(launch),
            );
            if yielded.outcome != ProcessOutcome::Running
                || !yielded.sandbox_evidence.as_ref().is_some_and(|evidence| {
                    evidence.backend()
                        == Some(rejentt_sandbox::SandboxBackend::WindowsRestrictedToken)
                })
            {
                return Err(format!("unelevated session did not yield: {yielded:?}"));
            }
            let process_id = yielded
                .session_id
                .ok_or_else(|| format!("unelevated session omitted its ID: {yielded:?}"))?;
            let completed = registry
                .poll(
                    crate::tools::process::ProcessSessionPoll {
                        process_id,
                        owner,
                        input: Some(b"unelevated-resume\r\n"),
                        close_stdin: false,
                        yield_time: Some(Duration::from_secs(2)),
                        max_output_tokens: None,
                        initial_exec: false,
                        empty_poll: false,
                    },
                    &mut observer,
                )
                .map_err(|outcome| format!("resume unelevated session: {outcome:?}"))?;
            if completed.outcome != ProcessOutcome::Exited(0)
                || !completed.stdout.contains("received:unelevated-resume")
                || !completed.cleanup_confirmed
                || !completed.sandbox_evidence.as_ref().is_some_and(|evidence| {
                    evidence.backend()
                        == Some(rejentt_sandbox::SandboxBackend::WindowsRestrictedToken)
                })
            {
                return Err(format!(
                    "unelevated session failed to resume: {completed:?}"
                ));
            }
            let expiring = super::run_sandboxed_exec_command_with_session(
                &request,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::WorkspaceWrite,
                    ..session_policy
                },
                Arc::new(AtomicBool::new(false)),
                allow_session_spawn(),
                &mut observer,
                Some(super::super::ProcessSessionLaunch {
                    owner_wait: None,
                    registry: &registry,
                    owner,
                    yield_time: Duration::from_millis(250),
                    max_output_tokens: None,
                    cleanup_barrier: None,
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                }),
            );
            registry.verify_native_retention_expiry(
                owner,
                expiring,
                rejentt_sandbox::SandboxBackend::WindowsRestrictedToken,
            )?;

            verify_native_job_limits(&workspace, &workspace_path, WindowsSandboxMode::Unelevated)?;
            Ok(())
        })();

        if let Some(previous_xdg) = previous_xdg {
            std::env::set_var("XDG_CONFIG_HOME", previous_xdg);
        } else {
            std::env::remove_var("XDG_CONFIG_HOME");
        }
        cases.expect("native Windows unelevated sandbox enforcement");
    }

    #[test]
    fn windows_sandbox_cwd_check_respects_directory_boundaries() {
        let root = std::env::temp_dir().join("rejentt-workspace");
        assert!(path_within_windows_root(&root, &root));
        assert!(path_within_windows_root(&root.join("src"), &root));
        assert!(!path_within_windows_root(
            &std::env::temp_dir().join("rejentt-workspace-escape"),
            &root
        ));
    }

    #[test]
    fn windows_sandbox_cwd_check_normalizes_extended_path_prefixes() {
        let root = std::path::Path::new(r"D:\a\runner\workspace");
        let extended_child = std::path::Path::new(r"\\?\D:\a\runner\workspace\src");
        assert!(path_within_windows_root(extended_child, root));
        assert_eq!(
            normalize_windows_process_path(extended_child),
            std::path::PathBuf::from(r"D:\a\runner\workspace\src")
        );

        let unc_root = std::path::Path::new(r"\\server\share\workspace");
        let extended_unc_child = std::path::Path::new(r"\\?\UNC\server\share\workspace\src");
        assert!(path_within_windows_root(extended_unc_child, unc_root));
        assert_eq!(
            normalize_windows_process_path(extended_unc_child),
            std::path::PathBuf::from(r"\\server\share\workspace\src")
        );
        assert!(!path_within_windows_root(
            std::path::Path::new(r"\\?\D:\a\runner\workspace-escape"),
            root
        ));
    }

    fn verify_native_spawn_gate_denial(
        workspace: &crate::tools::WorkspaceRoot,
        backend: crate::tools::permission_policy::WindowsSandboxMode,
    ) -> Result<(), String> {
        use crate::tools::permission_policy::{
            NetworkPolicy, SandboxMode, TaskExecutionPolicy, WindowsSandboxMode,
        };
        use std::ops::ControlFlow;
        use std::sync::atomic::AtomicUsize;

        let marker = workspace.path().join("native-gate-must-not-run.txt");
        if marker.try_exists().map_err(|error| error.to_string())? {
            return Err("native sandbox authorization fixture marker already exists".into());
        }
        let request = HostProcessRequest::new(
            "cmd.exe".into(),
            vec![
                "/d".into(),
                "/c".into(),
                "echo must-not-run&echo must-not-run>native-gate-must-not-run.txt".into(),
            ],
            workspace.path().display().to_string(),
        )
        .map_err(str::to_owned)?;
        let mut observer = |_run_id, _sequence, _stream, _bytes: &[u8]| ControlFlow::Continue(());
        let gate_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&gate_calls);
        let gate: rejentt_sandbox::SpawnAuthorizationGate<rejentt_pty::SpawnedProcess> =
            Box::new(move |command, _spawn| {
                calls.fetch_add(1, Ordering::SeqCst);
                // Verify that the real selected backend reached the product
                // effect gate. Never invoke the supplied native spawn action.
                let selected = match backend {
                    WindowsSandboxMode::Unelevated => {
                        command.get_program()
                            == std::ffi::OsStr::new(
                                "rejentt-windows-unelevated-native-sandbox-session",
                            )
                            && command.get_args().next().is_none()
                    }
                    WindowsSandboxMode::Mxc => {
                        std::path::Path::new(command.get_program())
                            .file_name()
                            .and_then(std::ffi::OsStr::to_str)
                            .is_some_and(|name| name.eq_ignore_ascii_case("rejentt.exe"))
                            && command.get_args().eq(std::iter::once(std::ffi::OsStr::new(
                                rejentt_windows_mxc_sandbox::REJENTT_WINDOWS_MXC_ARG1,
                            )))
                    }
                    _ => false,
                };
                if !selected {
                    return Err(SpawnGateError::Spawn(std::io::Error::other(
                        "unexpected backend reached the native authorization fixture",
                    )));
                }
                Err(SpawnGateError::Denied)
            });

        let result = run_sandboxed_exec_command_observed(
            &request,
            workspace,
            TaskExecutionPolicy {
                sandbox: SandboxMode::ReadOnly,
                network: NetworkPolicy::Enabled,
                windows_sandbox: backend,
                // The ordinary fixture specifically exercises the legacy
                // final gate, without probing a different host backend.
                windows_mxc_allowed: backend == WindowsSandboxMode::Mxc,
                ..TaskExecutionPolicy::default()
            },
            Arc::new(AtomicBool::new(false)),
            gate,
            &mut observer,
        );
        let calls = gate_calls.load(Ordering::SeqCst);
        let marker_exists = marker.try_exists().map_err(|error| error.to_string())?;
        if result.outcome != ProcessOutcome::Denied
            || calls != 1
            || !result.stdout.is_empty()
            || !result.stderr.is_empty()
            || !result.cleanup_confirmed
            || result.recovery_hold
            || result.session_id.is_some()
            || result.sandbox_evidence.is_some()
            || marker_exists
        {
            return Err(format!(
                "native sandbox authorization denial ({backend:?}): gate calls={calls}, marker exists={marker_exists}, result={result:?}"
            ));
        }
        Ok(())
    }

    #[test]
    fn native_read_denies_cover_the_owner_loader_and_nested_provider_records() {
        use crate::test_support::{lock_environment, RestoreEnvironmentVariable};
        let _guard = lock_environment();
        let fixture = tempfile::tempdir().unwrap();
        let profile = fixture.path().join("profile");
        let home = fixture.path().join("home");
        let _profile = RestoreEnvironmentVariable::set("USERPROFILE", &profile);
        let _home = RestoreEnvironmentVariable::set("HOME", &home);
        let _xdg = RestoreEnvironmentVariable::remove("XDG_CONFIG_HOME");
        let ordinary = home.join(".config").join("rejentt");
        let nested = ordinary.join("nvidia-nim");
        let native = super::resolve_rejentt_sandbox_home().unwrap();
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("credentials.json"), b"synthetic fixture").unwrap();
        let exact_deny = |path: &std::path::Path| {
            let path = super::normalize_windows_process_path(&std::fs::canonicalize(path).unwrap());
            super::windows_rejentt_secret_paths(&native)
                .unwrap()
                .iter()
                .any(|deny| deny.as_path() == path)
        };
        assert!(exact_deny(&nested.join("credentials.json")));
        let _same = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", native.parent().unwrap());
        let provider = native.join("nvidia-nim");
        std::fs::create_dir_all(&provider).unwrap();
        std::fs::write(
            provider.join("credentials.json.pending"),
            b"synthetic transaction",
        )
        .unwrap();
        assert!(exact_deny(&provider.join("credentials.json.pending")));
        let bad_config = fixture.path().join("not-a-directory");
        std::fs::write(&bad_config, b"fixture").unwrap();
        let _bad = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", &bad_config);
        assert!(super::windows_rejentt_secret_paths(&native).is_err());
    }

    #[test]
    fn windows_sandbox_spawn_gate_denial_does_not_start_unelevated_backend() {
        use crate::test_support::{lock_environment, RestoreEnvironmentVariable};
        use crate::tools::capture_workspace_root_at;
        use crate::tools::permission_policy::WindowsSandboxMode;

        // Other ordinary tests temporarily alter the process-owned settings
        // location. The legacy full-read profile is only admitted when the
        // selected settings contain no secret-file carveouts.
        let _lock = lock_environment();
        let temporary = tempfile::tempdir().expect("Windows sandbox authorization fixture");
        let home = temporary.path().join("home");
        let config = temporary.path().join("config");
        let workspace_path = temporary.path().join("workspace");
        for path in [&home, &config, &workspace_path] {
            std::fs::create_dir(path).expect("create isolated authorization fixture directory");
        }
        let _home = RestoreEnvironmentVariable::set("HOME", &home);
        let _profile = RestoreEnvironmentVariable::set("USERPROFILE", &home);
        let _config = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", &config);
        let settings_home = super::resolve_rejentt_sandbox_home().expect("isolated settings home");
        assert_eq!(settings_home, config.join("rejentt"));
        assert!(super::windows_rejentt_secret_paths(&settings_home)
            .unwrap()
            .is_empty());
        let workspace = capture_workspace_root_at(&workspace_path)
            .expect("capture Windows sandbox authorization workspace");
        verify_native_spawn_gate_denial(&workspace, WindowsSandboxMode::Unelevated)
            .expect("actual unelevated native spawn gate denies without starting backend");
    }

    fn has_mxc_controls(
        result: &crate::ProcessResult,
        status: rejentt_sandbox::SandboxEvidenceStatus,
    ) -> bool {
        result.sandbox_evidence.as_ref().is_some_and(|evidence| {
            evidence.backend() == Some(rejentt_sandbox::SandboxBackend::WindowsMxc)
                && !evidence.controls().is_empty()
                && evidence
                    .controls()
                    .iter()
                    .all(|control| control.status == status)
        })
    }

    #[test]
    fn mxc_evidence_distinguishes_wrapper_failure_from_identical_payload_exit_and_preserves_cancellation(
    ) {
        use rejentt_sandbox::SandboxEvidenceStatus::{Applied, Requested};
        use rejentt_windows_mxc_sandbox::MxcReceipt;
        let wrapper_code = 1_000_004;
        for (receipt, initial, expected, controls) in [
            (
                MxcReceipt::AwaitingWrapper,
                ProcessOutcome::Running,
                ProcessOutcome::Running,
                Requested,
            ),
            (
                MxcReceipt::Preparing,
                ProcessOutcome::Cancelled,
                ProcessOutcome::Cancelled,
                Requested,
            ),
            (
                MxcReceipt::Rejected,
                ProcessOutcome::Exited(wrapper_code),
                ProcessOutcome::SandboxSetupFailed,
                Requested,
            ),
            (
                MxcReceipt::UnverifiedMembership,
                ProcessOutcome::Exited(1),
                ProcessOutcome::OutcomeUnknown,
                Requested,
            ),
            (
                MxcReceipt::Started,
                ProcessOutcome::Running,
                ProcessOutcome::Running,
                Applied,
            ),
            (
                MxcReceipt::WaitFailed,
                ProcessOutcome::Exited(1),
                ProcessOutcome::OutcomeUnknown,
                Applied,
            ),
            (
                MxcReceipt::Exited(wrapper_code),
                ProcessOutcome::Exited(wrapper_code),
                ProcessOutcome::Exited(wrapper_code),
                Applied,
            ),
        ] {
            let mut result = crate::ProcessResult::empty_for_profile(
                initial,
                crate::ProcessExecutionProfile::SandboxedExecCommandV1,
            );
            result.stdout = "ready".into();
            result.sandbox_evidence = Some(super::windows_sandbox_evidence(
                super::SelectedWindowsSandboxBackend::Mxc,
                crate::tools::permission_policy::TaskExecutionPolicy::default(),
            ));
            super::apply_mxc_receipt(&mut result, receipt);
            assert_eq!(result.outcome, expected);
            assert!(has_mxc_controls(&result, controls));
        }
    }

    #[test]
    fn mxc_required_job_evidence_waits_for_native_admission_receipt() {
        use crate::tools::permission_policy::{
            ProcessResourceLimits, ProcessResourcePolicy, TaskExecutionPolicy,
        };
        use rejentt_sandbox::{SandboxControl, SandboxEvidenceStatus};
        use rejentt_windows_mxc_sandbox::MxcReceipt;

        let policy = TaskExecutionPolicy {
            resources: ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
                memory_bytes: Some(512 * 1024 * 1024),
                process_count: Some(3),
                ..Default::default()
            }),
            ..TaskExecutionPolicy::default()
        };
        for (receipt, status) in [
            (
                MxcReceipt::AwaitingWrapper,
                SandboxEvidenceStatus::Requested,
            ),
            (MxcReceipt::Rejected, SandboxEvidenceStatus::Requested),
            (
                MxcReceipt::UnverifiedMembership,
                SandboxEvidenceStatus::Requested,
            ),
            (MxcReceipt::Started, SandboxEvidenceStatus::Applied),
        ] {
            let mut result = crate::ProcessResult::empty_for_profile(
                ProcessOutcome::Running,
                crate::ProcessExecutionProfile::SandboxedExecCommandV1,
            );
            result.sandbox_evidence = Some(super::windows_sandbox_evidence(
                super::SelectedWindowsSandboxBackend::Mxc,
                policy.clone(),
            ));
            super::apply_mxc_receipt(&mut result, receipt);
            for control in [SandboxControl::MemoryLimit, SandboxControl::ProcessLimit] {
                assert!(result
                    .sandbox_evidence
                    .as_ref()
                    .unwrap()
                    .controls()
                    .iter()
                    .any(|record| record.control == control && record.status == status));
            }
        }
    }

    #[test]
    #[ignore = "requires native Windows ProcessContainer support and explicit CI authorization"]
    fn real_windows_sandbox_enforces_filesystem_network_and_cleanup() {
        use crate::tools::capture_workspace_root_at;
        use crate::tools::permission_policy::{
            NetworkPolicy, ProcessResourceLimits, ProcessResourcePolicy, SandboxMode,
            TaskExecutionPolicy,
        };
        use base64::Engine as _;
        use std::net::{TcpListener, TcpStream, UdpSocket};
        use std::ops::ControlFlow;

        if std::env::var("REJENTT_REAL_SANDBOX").as_deref() != Ok("1") {
            panic!("real Windows sandbox test requires REJENTT_REAL_SANDBOX=1");
        }
        let codex_reference =
            std::env::var_os("REJENTT_CODEX_REFERENCE_BINARY").map(std::path::PathBuf::from);
        if std::env::var("REJENTT_REQUIRE_CODEX_REFERENCE").as_deref() == Ok("1")
            && codex_reference.is_none()
        {
            panic!("full Windows parity verification requires the pinned Codex binary");
        }
        if super::native_crash_probe::is_controller() {
            super::native_crash_probe::run_controller();
            return;
        }

        // Read-only diagnostics on the authorized, disposable native CI runner.
        // The original final snapshot/cleanup gate remains the only acceptance
        // evidence; a failed or timed-out sample is explicitly inconclusive.
        fn wfp_checkpoint(phase: &'static str) {
            use std::path::PathBuf;
            use std::process::{Command, Stdio};
            if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
                || std::env::var("REJENTT_WFP_DIAGNOSTIC_CHECKPOINTS").as_deref() != Ok("1")
            {
                return;
            }
            let expected = std::env::var_os("RUNNER_TEMP")
                .map(PathBuf::from)
                .map(|root| root.join("rejentt-native-mxc-host-state"));
            let configured =
                std::env::var_os("REJENTT_WINDOWS_SANDBOX_STATE_DIR").map(PathBuf::from);
            let executable = std::env::var_os("ProgramFiles")
                .map(PathBuf::from)
                .map(|root| root.join("PowerShell\\7\\pwsh.exe"))
                .filter(|path| path.is_absolute() && path.is_file());
            let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("scripts/check-windows-native-mxc-host-state.ps1");
            let inconclusive =
                || println!("WFP diagnostic {phase} INCONCLUSIVE: sample unavailable.");
            let Some(executable) = executable else {
                inconclusive();
                return;
            };
            if expected != configured
                || !expected.as_ref().is_some_and(|path| path.is_dir())
                || !script.is_file()
            {
                inconclusive();
                return;
            }
            let Ok(mut child) = Command::new(executable)
                .args(["-NoProfile", "-NonInteractive", "-File"])
                .arg(script)
                .args(["-Action", "Checkpoint", "-Phase", phase])
                .stdin(Stdio::null())
                .spawn()
            else {
                inconclusive();
                return;
            };
            let deadline = std::time::Instant::now() + Duration::from_secs(90);
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if !status.success() {
                            inconclusive();
                        }
                        return;
                    }
                    Ok(None) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    _ => {
                        let _ = child.kill();
                        let reap_deadline = std::time::Instant::now() + Duration::from_secs(5);
                        while matches!(child.try_wait(), Ok(None))
                            && std::time::Instant::now() < reap_deadline
                        {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        // A failed OS reap is inconclusive, not proof of cleanup.
                        // Never kill unrelated processes or change the final gate.
                        inconclusive();
                        return;
                    }
                }
            }
        }

        fn start_loopback_listener() -> Result<
            (
                u16,
                std::sync::mpsc::Sender<()>,
                std::thread::JoinHandle<bool>,
            ),
            String,
        > {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
            listener
                .set_nonblocking(true)
                .map_err(|error| error.to_string())?;
            let port = listener
                .local_addr()
                .map_err(|error| error.to_string())?
                .port();
            let (stop_sender, stop_receiver) = std::sync::mpsc::channel();
            let listener_thread = std::thread::spawn(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
                loop {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            drop(stream);
                            return true;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(_) => return false,
                    }
                    if stop_receiver.try_recv().is_ok() || std::time::Instant::now() >= deadline {
                        return false;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            });
            Ok((port, stop_sender, listener_thread))
        }

        fn finish_loopback_listener(
            stop_sender: std::sync::mpsc::Sender<()>,
            listener_thread: std::thread::JoinHandle<bool>,
        ) -> Result<bool, String> {
            let _ = stop_sender.send(());
            listener_thread
                .join()
                .map_err(|_| "network listener panicked".to_owned())
        }

        let temporary = tempfile::tempdir().expect("native Windows sandbox fixture");
        let configured_test_root =
            std::env::var_os("REJENTT_WINDOWS_SANDBOX_TEST_ROOT").map(std::path::PathBuf::from);
        let fixture_root = configured_test_root.unwrap_or_else(|| temporary.path().to_path_buf());
        let test_root = fixture_root.join("native-mxc");
        if test_root.exists() {
            panic!("refusing to reuse native Windows MXC fixture directory");
        }
        let config_home = fixture_root.join("config");
        std::fs::create_dir_all(&config_home).expect("create isolated Rejentt config root");
        let previous_xdg = std::env::var_os("XDG_CONFIG_HOME");
        std::env::set_var("XDG_CONFIG_HOME", &config_home);

        let cases = (|| -> Result<(), String> {
            let workspace_path = test_root.join("workspace");
            std::fs::create_dir_all(&workspace_path).map_err(|error| error.to_string())?;
            let codex_home = test_root.join("codex-home");
            std::fs::create_dir_all(&codex_home).map_err(|error| error.to_string())?;
            std::fs::write(
                &codex_home.join("config.toml"),
                "[windows]\nallow_mxc = true\nsandbox = \"mxc\"\n\n[permissions.mxc-network-enabled]\nextends = \":workspace\"\n\n[permissions.mxc-network-enabled.network]\nenabled = true\n",
            )
            .map_err(|error| error.to_string())?;
            std::fs::write(workspace_path.join("readable.txt"), b"readable")
                .map_err(|error| error.to_string())?;
            let workspace = capture_workspace_root_at(&workspace_path)
                .map_err(|error| format!("capture workspace: {error:?}"))?;
            let cwd = workspace_path.display().to_string();
            let output_path = workspace_path.join("effect.txt");
            let mut observer =
                |_run_id, _sequence, _stream, _bytes: &[u8]| ControlFlow::Continue(());
            if let Some(codex) = &codex_reference {
                let codex_read = run_pinned_codex_sandbox(
                    codex,
                    &codex_home,
                    ":read-only",
                    &workspace_path,
                    &["cmd.exe", "/d", "/c", "type readable.txt"],
                )?;
                if !codex_read.status.success()
                    || !String::from_utf8_lossy(&codex_read.stdout).contains("readable")
                {
                    return Err(format!(
                        "pinned Codex native read-only allowed effect failed: {codex_read:?}"
                    ));
                }
                let codex_denied = run_pinned_codex_sandbox(
                    codex,
                    &codex_home,
                    ":read-only",
                    &workspace_path,
                    &["cmd.exe", "/d", "/c", "echo denied>effect.txt"],
                )?;
                if codex_denied.status.code() != Some(1) || output_path.exists() {
                    return Err(format!(
                        "pinned Codex native read-only denial failed: {codex_denied:?}"
                    ));
                }
            }
            let read = HostProcessRequest::new(
                "cmd.exe".into(),
                vec!["/d".into(), "/c".into(), "type readable.txt".into()],
                cwd.clone(),
            )
            .map_err(str::to_owned)?;
            let read_result = run_sandboxed_exec_command_observed(
                &read,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::ReadOnly,
                    ..TaskExecutionPolicy::default()
                },
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            );
            if read_result.outcome != ProcessOutcome::Exited(0)
                || !read_result.stdout.contains("readable")
                || !has_mxc_controls(
                    &read_result,
                    rejentt_sandbox::SandboxEvidenceStatus::Applied,
                )
            {
                return Err(format!("read-only allowed effect failed: {read_result:?}"));
            }
            // Use only an isolated synthetic record; prove the native deny through
            // the shared product entrypoint rather than only inspecting its path list.
            let private_dir = config_home.join("rejentt").join("nvidia-nim");
            std::fs::create_dir_all(&private_dir).map_err(|e| e.to_string())?;
            let private_file = private_dir.join(format!("synthetic-{}.txt", uuid::Uuid::new_v4()));
            let content = "synthetic-private-owner-record";
            std::fs::write(&private_file, content).map_err(|e| e.to_string())?;
            let pwsh = std::env::var_os("ProgramFiles")
                .map(std::path::PathBuf::from)
                .map(|dir| dir.join("PowerShell\\7\\pwsh.exe"))
                .filter(|p| p.is_file())
                .ok_or_else(|| "owner-private native fixture requires PowerShell 7".to_owned())?;
            let public_file = config_home.join(format!("control-{}.txt", uuid::Uuid::new_v4()));
            std::fs::write(&public_file, "public-control").map_err(|e| e.to_string())?;
            let public = public_file.to_string_lossy().replace('\'', "''");
            let escaped = private_file.to_string_lossy().replace('\'', "''");
            let probe = format!(
                "$ErrorActionPreference='Stop'; if ([IO.File]::ReadAllText('{public}') -ne 'public-control') {{exit 87}}; try {{[IO.File]::ReadAllText('{escaped}')}} catch [UnauthorizedAccessException] {{exit 23}} catch [IO.FileNotFoundException] {{exit 23}} catch [IO.DirectoryNotFoundException] {{exit 23}}; exit 0"
            );
            let private_read = HostProcessRequest::new(
                pwsh.display().to_string(),
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    probe,
                ],
                cwd.clone(),
            )
            .map_err(str::to_owned)?;
            let denied = run_sandboxed_exec_command_observed(
                &private_read,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::ReadOnly,
                    ..TaskExecutionPolicy::default()
                },
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            );
            if denied.outcome != ProcessOutcome::Exited(23)
                || denied.stdout.contains(content)
                || !has_mxc_controls(&denied, rejentt_sandbox::SandboxEvidenceStatus::Applied)
                || std::fs::read_to_string(&private_file).map_err(|e| e.to_string())? != content
            {
                return Err(format!(
                    "isolated native owner-private read was not denied: {denied:?}"
                ));
            }
            std::fs::remove_file(private_file).map_err(|e| e.to_string())?;
            std::fs::remove_file(public_file).map_err(|e| e.to_string())?;

            // A real wrapper start is not an MXC workload start. Exercise SDK
            // rejection on both transports; a zero/one convention or a wrapper
            // exit code is not an acceptable substitute for a native receipt.
            for tty in [false, true] {
                let missing = HostProcessRequest::new(
                    workspace_path
                        .join("not-installed-mxc-fixture.exe")
                        .display()
                        .to_string(),
                    vec![],
                    cwd.clone(),
                )
                .map_err(str::to_owned)?
                .with_tty(tty);
                let failed = run_sandboxed_exec_command_observed(
                    &missing,
                    &workspace,
                    TaskExecutionPolicy {
                        windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Mxc,
                        ..TaskExecutionPolicy::default()
                    },
                    Arc::new(AtomicBool::new(false)),
                    allow_sandbox_spawn(),
                    &mut observer,
                );
                if failed.outcome != ProcessOutcome::SandboxSetupFailed
                    || !failed.cleanup_confirmed
                    || !has_mxc_controls(&failed, rejentt_sandbox::SandboxEvidenceStatus::Requested)
                {
                    return Err(format!("missing native MXC payload tty={tty} reported an invalid result: {failed:?}"));
                }
            }

            // This authorized native fixture has just executed a real MXC
            // read. Now require the explicitly selected MXC launcher to
            // reach the same final gate and be denied without a child effect.
            verify_native_spawn_gate_denial(
                &workspace,
                crate::tools::permission_policy::WindowsSandboxMode::Mxc,
            )?;
            println!("Native MXC final spawn gate denial verified without starting the workload.");

            let session_request = HostProcessRequest::new(
                "cmd.exe".into(),
                vec![
                    "/d".into(),
                    "/v:on".into(),
                    "/c".into(),
                    "set /p line= & echo received:!line!".into(),
                ],
                cwd.clone(),
            )
            .map_err(str::to_owned)?
            .with_yield_time_ms(250);
            let process_registry = crate::tools::process::ProcessSessionRegistry::default();
            let session_owner = crate::tools::process::ProcessSessionOwner {
                task_id: uuid::Uuid::new_v4(),
                turn_id: uuid::Uuid::new_v4(),
                generation: 1,
            };
            let session_launch = super::super::ProcessSessionLaunch {
                owner_wait: None,
                registry: &process_registry,
                owner: session_owner,
                yield_time: Duration::from_millis(250),
                max_output_tokens: None,
                cleanup_barrier: None,
                finalizer: None,
                sandbox_evidence: None,
                guard: None,
            };
            let yielded = super::run_sandboxed_exec_command_with_session(
                &session_request,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::ReadOnly,
                    ..TaskExecutionPolicy::default()
                },
                Arc::new(AtomicBool::new(false)),
                allow_session_spawn(),
                &mut observer,
                Some(session_launch),
            );
            if yielded.outcome != ProcessOutcome::Running
                || !yielded.sandbox_evidence.as_ref().is_some_and(|evidence| {
                    evidence.backend() == Some(rejentt_sandbox::SandboxBackend::WindowsMxc)
                })
            {
                return Err(format!(
                    "native Windows session did not yield under its sandbox: {yielded:?}"
                ));
            }
            let process_id = yielded
                .session_id
                .ok_or_else(|| format!("native Windows session omitted its ID: {yielded:?}"))?;
            let completed = process_registry
                .poll(
                    crate::tools::process::ProcessSessionPoll {
                        process_id,
                        owner: session_owner,
                        input: Some(b"native-resume\r\n"),
                        close_stdin: false,
                        yield_time: Some(Duration::from_secs(2)),
                        max_output_tokens: None,
                        initial_exec: false,
                        empty_poll: false,
                    },
                    &mut observer,
                )
                .map_err(|outcome| format!("resume native Windows session: {outcome:?}"))?;
            if completed.outcome != ProcessOutcome::Exited(0)
                || !completed.stdout.contains("received:native-resume")
                || !completed.cleanup_confirmed
                || !has_mxc_controls(&completed, rejentt_sandbox::SandboxEvidenceStatus::Applied)
            {
                return Err(format!(
                    "native Windows session failed to resume or clean up: {completed:?}"
                ));
            }

            let denied_write = HostProcessRequest::new(
                "cmd.exe".into(),
                vec!["/d".into(), "/c".into(), "echo denied>effect.txt".into()],
                cwd.clone(),
            )
            .map_err(str::to_owned)?;
            let denied_result = run_sandboxed_exec_command_observed(
                &denied_write,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::ReadOnly,
                    ..TaskExecutionPolicy::default()
                },
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            );
            if denied_result.outcome != ProcessOutcome::Exited(1) || output_path.exists() {
                return Err(format!(
                    "read-only denied effect was not enforced: {denied_result:?}"
                ));
            }

            let allowed_write = run_sandboxed_exec_command_observed(
                &denied_write,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::WorkspaceWrite,
                    ..TaskExecutionPolicy::default()
                },
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            );
            let written_effect = std::fs::read(&output_path).ok();
            if allowed_write.outcome != ProcessOutcome::Exited(0)
                || written_effect.as_deref() != Some(b"denied\r\n")
            {
                return Err(format!(
                    "workspace-write allowed effect failed: {allowed_write:?}; effect={written_effect:?}"
                ));
            }
            if let Some(codex) = &codex_reference {
                std::fs::remove_file(&output_path).map_err(|error| error.to_string())?;
                let codex_write = run_pinned_codex_sandbox(
                    codex,
                    &codex_home,
                    ":workspace",
                    &workspace_path,
                    &["cmd.exe", "/d", "/c", "echo denied>effect.txt"],
                )?;
                let codex_effect = std::fs::read(&output_path).ok();
                if !codex_write.status.success() || codex_effect.as_deref() != Some(b"denied\r\n") {
                    return Err(format!(
                        "pinned Codex native workspace-write effect failed: {codex_write:?}; effect={codex_effect:?}"
                    ));
                }
                std::fs::remove_file(&output_path).map_err(|error| error.to_string())?;
                println!("Pinned Codex and Rejentt both enforced read-only and workspace-write effects on this Windows host.");
            }

            verify_existing_native_metadata_deny(
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::WorkspaceWrite,
                    ..TaskExecutionPolicy::default()
                },
                rejentt_sandbox::SandboxBackend::WindowsMxc,
            )?;
            exercise_native_ambient_temp_scope(
                &workspace,
                &test_root,
                &config_home,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::WorkspaceWrite,
                    ..TaskExecutionPolicy::default()
                },
                rejentt_sandbox::SandboxBackend::WindowsMxc,
                codex_reference
                    .as_deref()
                    .map(|codex| (codex, codex_home.as_path())),
            )?;

            let terminal_request = HostProcessRequest::new(
                "cmd.exe".into(),
                vec!["/d".into(), "/c".into(), "echo native-windows-pty".into()],
                cwd.clone(),
            )
            .map_err(str::to_owned)?
            .with_timeout_ms(Some(5_000))
            .with_tty(true);
            let terminal = run_sandboxed_exec_command_observed(
                &terminal_request,
                &workspace,
                TaskExecutionPolicy::default(),
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            );
            if !terminal.succeeded() || !terminal.stdout.contains("native-windows-pty") {
                return Err(format!(
                    "native Windows sandbox ConPTY probe failed: {terminal:?}"
                ));
            }

            verify_native_job_limits(
                &workspace,
                &workspace_path,
                crate::tools::permission_policy::WindowsSandboxMode::Mxc,
            )?;
            wfp_checkpoint("AfterFilesystem");

            let host_listener =
                TcpListener::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
            let host_address = host_listener
                .local_addr()
                .map_err(|error| error.to_string())?;
            let host_connection = TcpStream::connect_timeout(&host_address, Duration::from_secs(3))
                .map_err(|error| format!("host loopback network control failed: {error}"))?;
            let (host_accepted, _) = host_listener
                .accept()
                .map_err(|error| format!("host loopback listener failed: {error}"))?;
            drop(host_connection);
            drop(host_accepted);
            let host_udp = UdpSocket::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
            host_udp
                .set_read_timeout(Some(Duration::from_secs(3)))
                .map_err(|error| error.to_string())?;
            let host_udp_address = host_udp.local_addr().map_err(|error| error.to_string())?;
            host_udp
                .send_to(b"host-udp-control", host_udp_address)
                .map_err(|error| format!("host UDP loopback control send failed: {error}"))?;
            let mut host_udp_control = [0_u8; 32];
            let (host_udp_length, _) = host_udp
                .recv_from(&mut host_udp_control)
                .map_err(|error| format!("host UDP loopback control receive failed: {error}"))?;
            if &host_udp_control[..host_udp_length] != b"host-udp-control" {
                return Err("host UDP loopback control returned unexpected bytes".to_owned());
            }
            drop(host_udp);
            drop(host_listener);
            wfp_checkpoint("AfterHostNetworkControl");

            let (port, stop_listener, listener_thread) = start_loopback_listener()?;
            let probe_script = format!(
                "$client=New-Object Net.Sockets.TcpClient; try {{$client.Connect('127.0.0.1',{port}); exit 0}} catch {{[Console]::Error.WriteLine($_.Exception.ToString()); exit 1}} finally {{$client.Dispose()}}"
            );
            if let Some(codex) = &codex_reference {
                let codex_network = run_pinned_codex_sandbox(
                    codex,
                    &codex_home,
                    ":workspace",
                    &workspace_path,
                    &[
                        "powershell.exe",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        &probe_script,
                    ],
                )?;
                let accepted = finish_loopback_listener(stop_listener, listener_thread)?;
                if codex_network.status.code() != Some(1)
                    || accepted
                    || !String::from_utf8_lossy(&codex_network.stderr).contains("SocketException")
                {
                    return Err(format!(
                        "pinned Codex native restricted-network effect failed: {codex_network:?}, accepted={accepted}"
                    ));
                }
                println!("Pinned Codex and Rejentt both denied host-loopback network access on this Windows host.");
            } else {
                let _ = finish_loopback_listener(stop_listener, listener_thread)?;
            }

            let start_udp_listener = || -> Result<
                (
                    u16,
                    std::sync::mpsc::Sender<()>,
                    std::thread::JoinHandle<bool>,
                ),
                String,
            > {
                let socket = UdpSocket::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
                socket
                    .set_read_timeout(Some(Duration::from_millis(100)))
                    .map_err(|error| error.to_string())?;
                let port = socket
                    .local_addr()
                    .map_err(|error| error.to_string())?
                    .port();
                let (stop_sender, stop_receiver) = std::sync::mpsc::channel();
                let thread = std::thread::spawn(move || {
                    let mut request = [0_u8; 128];
                    let deadline = std::time::Instant::now() + Duration::from_secs(120);
                    loop {
                        match socket.recv_from(&mut request) {
                            Ok((length, peer)) => {
                                return &request[..length] == b"rejentt-native-udp-probe"
                                    && socket.send_to(b"ack", peer).is_ok();
                            }
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    std::io::ErrorKind::WouldBlock
                                        | std::io::ErrorKind::TimedOut
                                ) => {}
                            Err(_) => return false,
                        }
                        if stop_receiver.try_recv().is_ok()
                            || std::time::Instant::now() >= deadline
                        {
                            return false;
                        }
                    }
                });
                Ok((port, stop_sender, thread))
            };
            let finish_udp_listener =
                |stop_sender: std::sync::mpsc::Sender<()>,
                 listener_thread: std::thread::JoinHandle<bool>| {
                    let _ = stop_sender.send(());
                    listener_thread
                        .join()
                        .map_err(|_| "UDP listener panicked".to_owned())
                };
            let udp_probe_script = |port: u16| {
                format!(
                    "$client=New-Object Net.Sockets.UdpClient; $client.Client.ReceiveTimeout=2000; $peer=New-Object Net.IPEndPoint([Net.IPAddress]::Any,0); try {{$bytes=[Text.Encoding]::UTF8.GetBytes('rejentt-native-udp-probe'); [void]$client.Send($bytes,$bytes.Length,'127.0.0.1',{port}); $reply=$client.Receive([ref]$peer); if ([Text.Encoding]::UTF8.GetString($reply) -ne 'ack') {{ exit 2 }}; exit 0}} catch {{[Console]::Error.WriteLine($_.Exception.ToString()); exit 1}} finally {{$client.Dispose()}}"
                )
            };

            if let Some(codex) = &codex_reference {
                let (port, stop_listener, listener_thread) = start_udp_listener()?;
                let codex_udp = run_pinned_codex_sandbox(
                    codex,
                    &codex_home,
                    ":workspace",
                    &workspace_path,
                    &[
                        "powershell.exe",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        &udp_probe_script(port),
                    ],
                );
                let reached_host = finish_udp_listener(stop_listener, listener_thread)?;
                let codex_udp = codex_udp?;
                if codex_udp.status.code() != Some(1) || reached_host {
                    return Err(format!(
                        "pinned Codex restricted UDP effect was not denied: {codex_udp:?}, reached_host={reached_host}"
                    ));
                }

                let (port, stop_listener, listener_thread) = start_udp_listener()?;
                let codex_udp_enabled = run_pinned_codex_sandbox(
                    codex,
                    &codex_home,
                    "mxc-network-enabled",
                    &workspace_path,
                    &[
                        "powershell.exe",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        &udp_probe_script(port),
                    ],
                );
                let reached_host = finish_udp_listener(stop_listener, listener_thread)?;
                let codex_udp_enabled = codex_udp_enabled?;
                if !codex_udp_enabled.status.success() || !reached_host {
                    return Err(format!(
                        "pinned Codex enabled UDP effect failed: {codex_udp_enabled:?}, reached_host={reached_host}"
                    ));
                }
            }

            let (port, stop_listener, listener_thread) = start_loopback_listener()?;
            let probe_script = format!(
                "$client=New-Object Net.Sockets.TcpClient; try {{$client.Connect('127.0.0.1',{port}); exit 0}} catch {{[Console]::Error.WriteLine($_.Exception.ToString()); exit 1}} finally {{$client.Dispose()}}"
            );
            if let Some(codex) = &codex_reference {
                let codex_enabled_network = run_pinned_codex_sandbox(
                    codex,
                    &codex_home,
                    "mxc-network-enabled",
                    &workspace_path,
                    &[
                        "powershell.exe",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        &probe_script,
                    ],
                )?;
                let accepted = finish_loopback_listener(stop_listener, listener_thread)?;
                if !codex_enabled_network.status.success() || !accepted {
                    return Err(format!(
                        "pinned Codex enabled TCP loopback effect failed: {codex_enabled_network:?}, accepted={accepted}"
                    ));
                }
                wfp_checkpoint("AfterReferenceNetwork");
            } else {
                let _ = finish_loopback_listener(stop_listener, listener_thread)?;
            }

            let (port, stop_listener, listener_thread) = start_loopback_listener()?;
            let probe_script = format!(
                "$client=New-Object Net.Sockets.TcpClient; try {{$client.Connect('127.0.0.1',{port}); exit 0}} catch {{[Console]::Error.WriteLine($_.Exception.ToString()); exit 1}} finally {{$client.Dispose()}}"
            );
            let network_probe = HostProcessRequest::new(
                "powershell.exe".into(),
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    probe_script,
                ],
                cwd.clone(),
            )
            .map_err(str::to_owned)?;
            let restricted = run_sandboxed_exec_command_observed(
                &network_probe,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::WorkspaceWrite,
                    network: NetworkPolicy::Restricted,
                    ..TaskExecutionPolicy::default()
                },
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            );
            let accepted = finish_loopback_listener(stop_listener, listener_thread)?;
            if restricted.outcome != ProcessOutcome::Exited(1)
                || accepted
                || !restricted.stderr.contains("SocketException")
            {
                return Err(format!(
                    "restricted Windows network effect was not denied: {restricted:?}, accepted={accepted}"
                ));
            }

            let (port, stop_listener, listener_thread) = start_udp_listener()?;
            let restricted_udp_request = HostProcessRequest::new(
                "powershell.exe".into(),
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    udp_probe_script(port),
                ],
                workspace_path.display().to_string(),
            )
            .map_err(str::to_owned)?;
            let restricted_udp = run_sandboxed_exec_command_observed(
                &restricted_udp_request,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::WorkspaceWrite,
                    network: NetworkPolicy::Restricted,
                    ..TaskExecutionPolicy::default()
                },
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            );
            let reached_host = finish_udp_listener(stop_listener, listener_thread)?;
            if restricted_udp.outcome != ProcessOutcome::Exited(1) || reached_host {
                return Err(format!(
                    "restricted Windows UDP effect was not denied: {restricted_udp:?}, reached_host={reached_host}"
                ));
            }
            wfp_checkpoint("AfterRestrictedNetwork");

            let (port, stop_listener, listener_thread) = start_loopback_listener()?;
            let probe_script = format!(
                "$client=New-Object Net.Sockets.TcpClient; try {{$client.Connect('127.0.0.1',{port}); exit 0}} catch {{[Console]::Error.WriteLine($_.Exception.ToString()); exit 1}} finally {{$client.Dispose()}}"
            );
            let enabled_probe = HostProcessRequest::new(
                "powershell.exe".into(),
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    probe_script,
                ],
                workspace_path.display().to_string(),
            )
            .map_err(str::to_owned)?;
            let enabled = run_sandboxed_exec_command_observed(
                &enabled_probe,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::WorkspaceWrite,
                    network: NetworkPolicy::Enabled,
                    ..TaskExecutionPolicy::default()
                },
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            );
            let accepted = finish_loopback_listener(stop_listener, listener_thread)?;
            if enabled.outcome != ProcessOutcome::Exited(0) || !accepted {
                return Err(format!(
                    "enabled Windows network effect was not allowed: {enabled:?}, accepted={accepted}"
                ));
            }
            wfp_checkpoint("AfterEnabledTcp");

            let (port, stop_listener, listener_thread) = start_udp_listener()?;
            let enabled_udp_request = HostProcessRequest::new(
                "powershell.exe".into(),
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    udp_probe_script(port),
                ],
                workspace_path.display().to_string(),
            )
            .map_err(str::to_owned)?;
            let enabled_udp = run_sandboxed_exec_command_observed(
                &enabled_udp_request,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::WorkspaceWrite,
                    network: NetworkPolicy::Enabled,
                    ..TaskExecutionPolicy::default()
                },
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            );
            let reached_host = finish_udp_listener(stop_listener, listener_thread)?;
            if enabled_udp.outcome != ProcessOutcome::Exited(0) || !reached_host {
                return Err(format!(
                    "enabled Windows UDP effect failed: {enabled_udp:?}, reached_host={reached_host}"
                ));
            }
            if codex_reference.is_some() {
                println!("Pinned Codex and Rejentt matched restricted and enabled Windows UDP loopback effects.");
            }

            wfp_checkpoint("AfterNetwork");

            let session_command =
                "set /p line= & echo received:!line! & echo process-stderr-marker 1>&2";
            let session_request = HostProcessRequest::new(
                "cmd.exe".into(),
                vec![
                    "/d".into(),
                    "/v:on".into(),
                    "/c".into(),
                    session_command.into(),
                ],
                cwd.clone(),
            )
            .map_err(str::to_owned)?
            .with_yield_time_ms(250);
            let session_registry = crate::tools::process::ProcessSessionRegistry::default();
            let session_owner = crate::tools::process::ProcessSessionOwner {
                task_id: uuid::Uuid::new_v4(),
                turn_id: uuid::Uuid::new_v4(),
                generation: 1,
            };
            let session_launch = super::super::ProcessSessionLaunch {
                owner_wait: None,
                registry: &session_registry,
                owner: session_owner,
                yield_time: Duration::from_millis(250),
                max_output_tokens: None,
                cleanup_barrier: None,
                finalizer: None,
                sandbox_evidence: None,
                guard: None,
            };
            let session_policy = TaskExecutionPolicy {
                sandbox: SandboxMode::ReadOnly,
                network: NetworkPolicy::Restricted,
                windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
                windows_mxc_allowed: true,
                ..TaskExecutionPolicy::default()
            };
            let yielded_session = super::run_sandboxed_exec_command_with_session(
                &session_request,
                &workspace,
                session_policy.clone(),
                Arc::new(AtomicBool::new(false)),
                allow_session_spawn(),
                &mut observer,
                Some(session_launch),
            );
            let Some(process_id) = yielded_session.session_id else {
                return Err(format!(
                    "native Windows session did not yield: {yielded_session:?}"
                ));
            };
            if yielded_session.outcome != ProcessOutcome::Running
                || !yielded_session
                    .sandbox_evidence
                    .as_ref()
                    .is_some_and(|evidence| {
                        evidence.backend() == Some(rejentt_sandbox::SandboxBackend::WindowsMxc)
                    })
            {
                return Err(format!(
                    "native Windows session did not use MXC: {yielded_session:?}"
                ));
            }
            let resumed_session = session_registry
                .poll(
                    crate::tools::process::ProcessSessionPoll {
                        process_id,
                        owner: session_owner,
                        input: Some(b"windows-session-parity\r\n"),
                        close_stdin: false,
                        yield_time: Some(Duration::from_secs(2)),
                        max_output_tokens: None,
                        initial_exec: false,
                        empty_poll: false,
                    },
                    &mut observer,
                )
                .map_err(|outcome| format!("resume native Windows session: {outcome:?}"))?;
            if resumed_session.outcome != ProcessOutcome::Exited(0)
                || !resumed_session
                    .stdout
                    .contains("received:windows-session-parity")
                || !resumed_session.stderr.contains("process-stderr-marker")
                || !resumed_session.cleanup_confirmed
                || !resumed_session
                    .sandbox_evidence
                    .as_ref()
                    .is_some_and(|evidence| {
                        evidence.backend() == Some(rejentt_sandbox::SandboxBackend::WindowsMxc)
                    })
            {
                return Err(format!(
                    "native Windows session did not resume cleanly: {resumed_session:?}"
                ));
            }
            let expiring = super::run_sandboxed_exec_command_with_session(
                &session_request,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::WorkspaceWrite,
                    ..session_policy
                },
                Arc::new(AtomicBool::new(false)),
                allow_session_spawn(),
                &mut observer,
                Some(super::super::ProcessSessionLaunch {
                    owner_wait: None,
                    registry: &session_registry,
                    owner: session_owner,
                    yield_time: Duration::from_millis(250),
                    max_output_tokens: None,
                    cleanup_barrier: None,
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                }),
            );
            session_registry.verify_native_retention_expiry(
                session_owner,
                expiring,
                rejentt_sandbox::SandboxBackend::WindowsMxc,
            )?;
            if let Some(codex) = &codex_reference {
                let codex_session = run_pinned_codex_sandbox_with_input(
                    codex,
                    &codex_home,
                    ":read-only",
                    &workspace_path,
                    &["cmd.exe", "/d", "/v:on", "/c", session_command],
                    b"windows-session-parity\r\n",
                )?;
                if !codex_session.status.success()
                    || !String::from_utf8_lossy(&codex_session.stdout)
                        .contains("received:windows-session-parity")
                    || !String::from_utf8_lossy(&codex_session.stderr)
                        .contains("process-stderr-marker")
                {
                    return Err(format!(
                        "pinned Codex process I/O did not match the resumed Windows MXC session: {codex_session:?}; Rejentt={resumed_session:?}"
                    ));
                }
                println!(
                    "Pinned Codex and Rejentt matched Windows MXC process stdin/stdout/stderr across a yielded Rejentt session."
                );
            }

            let pwsh = std::env::var_os("ProgramFiles")
                .map(std::path::PathBuf::from)
                .map(|program_files| program_files.join("PowerShell\\7\\pwsh.exe"))
                .filter(|path| path.is_file())
                .ok_or_else(|| "Codex-parity process checks require PowerShell 7".to_owned())?;
            let timeout_request = HostProcessRequest::new(
                pwsh.display().to_string(),
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    "Start-Sleep -Seconds 60".into(),
                ],
                workspace_path.display().to_string(),
            )
            .map_err(str::to_owned)?
            .with_timeout_ms(Some(500));
            let timeout = run_sandboxed_exec_command_observed(
                &timeout_request,
                &workspace,
                TaskExecutionPolicy::default(),
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            );
            if timeout.outcome != ProcessOutcome::TimedOut || !timeout.cleanup_confirmed {
                return Err(format!(
                    "timed Windows sandbox command did not terminate and confirm cleanup: {timeout:?}"
                ));
            }

            // Match Codex's Windows cancellation fixture: the root PowerShell starts a
            // descendant, and cancellation begins only after the descendant publishes its PID.
            let descendant_ready = workspace_path.join("descendant-started");
            let descendant_survived = workspace_path.join("descendant-survived");
            let quote_powershell =
                |path: &std::path::Path| path.to_string_lossy().replace('\'', "''");
            let descendant_script = format!(
                "Set-Content -LiteralPath '{}' -Value $PID; Start-Sleep -Seconds 1; Set-Content -LiteralPath '{}' -Value survived",
                quote_powershell(&descendant_ready),
                quote_powershell(&descendant_survived),
            );
            let descendant_script_utf16 = descendant_script
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>();
            let encoded_descendant_script =
                base64::engine::general_purpose::STANDARD.encode(descendant_script_utf16);
            let parent_script = format!(
                "Start-Process -WindowStyle Hidden -FilePath '{pwsh}' -ArgumentList '-NoProfile','-EncodedCommand','{encoded_descendant_script}' -RedirectStandardOutput '{stdout}' -RedirectStandardError '{stderr}'; $deadline=(Get-Date).AddSeconds(10); while (!(Test-Path -LiteralPath '{ready}') -and (Get-Date) -lt $deadline) {{ Start-Sleep -Milliseconds 10 }}; if (!(Test-Path -LiteralPath '{ready}')) {{ throw 'descendant did not start' }}; Start-Sleep -Seconds 30",
                pwsh = quote_powershell(&pwsh),
                ready = quote_powershell(&descendant_ready),
                stdout = quote_powershell(&workspace_path.join("descendant.stdout")),
                stderr = quote_powershell(&workspace_path.join("descendant.stderr")),
            );
            let cancellation_request = HostProcessRequest::new(
                pwsh.display().to_string(),
                vec!["-NoProfile".into(), "-Command".into(), parent_script],
                workspace_path.display().to_string(),
            )
            .map_err(str::to_owned)?
            .with_timeout_ms(Some(30_000));
            let cancelled = Arc::new(AtomicBool::new(false));
            let cancellation_monitor_done = Arc::new(AtomicBool::new(false));
            let ready_for_monitor = descendant_ready.clone();
            let signal_for_monitor = Arc::clone(&cancelled);
            let done_for_monitor = Arc::clone(&cancellation_monitor_done);
            let cancellation_monitor = std::thread::spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while !done_for_monitor.load(Ordering::SeqCst)
                    && std::time::Instant::now() < deadline
                {
                    if ready_for_monitor.is_file() {
                        signal_for_monitor.store(true, Ordering::SeqCst);
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            });
            let mut no_output_observer =
                |_run_id, _sequence, _stream, _bytes: &[u8]| ControlFlow::Continue(());
            let cancelled_result = run_sandboxed_exec_command_observed(
                &cancellation_request,
                &workspace,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::WorkspaceWrite,
                    ..TaskExecutionPolicy::default()
                },
                Arc::clone(&cancelled),
                allow_sandbox_spawn(),
                &mut no_output_observer,
            );
            cancellation_monitor_done.store(true, Ordering::SeqCst);
            let _ = cancellation_monitor.join();
            if cancelled_result.outcome != ProcessOutcome::Cancelled
                || !cancelled_result.cleanup_confirmed
            {
                return Err(format!(
                    "cancelled Windows sandbox command did not terminate and confirm cleanup: {cancelled_result:?}"
                ));
            }
            std::thread::sleep(Duration::from_millis(1_100));
            if descendant_survived.exists() {
                return Err(
                    "Windows sandbox descendant survived cancellation and wrote its marker"
                        .to_owned(),
                );
            }
            wfp_checkpoint("BeforeControllerCrash");
            super::native_crash_probe::verify_controller_crash(&test_root)?;
            wfp_checkpoint("AfterControllerCrash");

            let output_request = HostProcessRequest::new(
                "cmd.exe".into(),
                vec![
                    "/d".into(),
                    "/c".into(),
                    "for /L %i in (1,1,10000) do @echo 1234567890".into(),
                ],
                workspace_path.display().to_string(),
            )
            .map_err(str::to_owned)?;
            let output_limited = run_sandboxed_exec_command_observed(
                &output_request,
                &workspace,
                TaskExecutionPolicy {
                    resources: ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
                        output_bytes: Some(4096),
                        ..ProcessResourceLimits::default()
                    }),
                    ..TaskExecutionPolicy::default()
                },
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut observer,
            );
            if output_limited.outcome != ProcessOutcome::Exited(0)
                || !output_limited.truncated
                || output_limited.output_bytes > 4096
                || output_limited.stdout.len() + output_limited.stderr.len() > 4096
                || !output_limited.cleanup_confirmed
            {
                return Err(format!(
                    "Windows sandbox output bound or cleanup failed: {output_limited:?}"
                ));
            }
            Ok(())
        })();

        if let Some(value) = previous_xdg {
            std::env::set_var("XDG_CONFIG_HOME", value);
        } else {
            std::env::remove_var("XDG_CONFIG_HOME");
        }
        if let Err(error) = &cases {
            eprintln!("Windows native MXC sandbox probe failed: {error}");
        }
        std::fs::remove_dir_all(&test_root).expect("remove native Windows sandbox fixture");
        cases.expect("native Windows sandbox boundaries");
    }

    #[test]
    #[ignore = "requires cleanup of temporary native Windows sandbox state"]
    fn clean_up_native_windows_sandbox_test_state() {
        if std::env::var("REJENTT_REAL_SANDBOX").as_deref() != Ok("1") {
            panic!("native Windows sandbox cleanup requires REJENTT_REAL_SANDBOX=1");
        }
        let fixture_root = std::env::var_os("REJENTT_WINDOWS_SANDBOX_TEST_ROOT")
            .map(std::path::PathBuf::from)
            .expect("authorized CI cleanup needs its isolated fixture root");
        let rejentt_home = fixture_root.join("config").join("rejentt");
        rejentt_sandbox::clean_up_windows_sandbox(
            Some(&rejentt_home),
            |message| eprintln!("native Windows sandbox cleanup: {message}"),
            || Ok(()),
        )
        .expect("remove exact packaged Rejentt sandbox state");
        if fixture_root.exists() {
            std::fs::remove_dir_all(&fixture_root)
                .expect("remove the isolated native Windows fixture directory");
        }
        assert!(
            !fixture_root.exists(),
            "temporary native Windows fixture directory remains after cleanup"
        );
    }

    #[test]
    fn windows_full_access_exec_runs_and_confirms_job_cleanup() {
        let request = cmd_request(vec!["/d".into(), "/c".into(), "echo rejentt-win32".into()]);
        let result = run(&request, Arc::new(AtomicBool::new(false)), allow_spawn());

        assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
        assert!(result.stdout.contains("rejentt-win32"), "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(result.succeeded(), "{result:?}");
    }

    fn run_job_fixture(
        profile: crate::ProcessExecutionProfile,
        payload: &str,
        resources: crate::tools::permission_policy::ProcessResourcePolicy,
    ) -> crate::contracts::process_execution::ProcessResult {
        let executable = std::env::current_exe().expect("test executable");
        let request = HostProcessRequest::new(
            executable.to_str().expect("UTF-8 test executable").into(),
            vec![
                "--ignored".into(),
                "--exact".into(),
                job_probe_test_name(payload),
                "--nocapture".into(),
                "--test-threads=1".into(),
            ],
            std::env::temp_dir().display().to_string(),
        )
        .expect("bounded Windows job fixture request");
        let cancelled = Arc::new(AtomicBool::new(false));
        match profile {
            crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1 => {
                super::super::run_observed(
                    &request,
                    resources,
                    cancelled,
                    allow_spawn(),
                    &mut crate::tools::process::discard_process_output,
                )
            }
            crate::ProcessExecutionProfile::ExternalSandboxExecCommandV1 => {
                super::super::run_external_sandbox_exec_command_observed(
                    &request,
                    resources,
                    cancelled,
                    allow_spawn(),
                    &mut crate::tools::process::discard_process_output,
                )
            }
            _ => unreachable!(),
        }
    }

    #[test]
    #[ignore = "child payload invoked only by the Windows active-process host fixture"]
    fn windows_job_process_count_child_payload() {
        println!("JOB_COUNT_CHILD_RAN");
    }

    #[test]
    #[ignore = "parent payload invoked only by the Windows active-process host fixture"]
    fn windows_job_process_count_parent_payload() {
        println!("JOB_COUNT_PARENT_RAN");
        // Direct argv on the same test executable: no shell quoting, external tool or
        // executable search assumptions can account for an apparent denial.
        let child = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--ignored",
                "--exact",
                &job_probe_test_name("windows_job_process_count_child_payload"),
                "--nocapture",
                "--test-threads=1",
            ])
            .output();
        match child {
            Ok(output) => {
                print!("{}", String::from_utf8_lossy(&output.stdout));
                if !output.status.success() {
                    println!("JOB_COUNT_CHILD_NOT_ADMITTED");
                }
            }
            Err(_) => println!("JOB_COUNT_CHILD_NOT_ADMITTED"),
        }
    }

    #[test]
    fn windows_host_required_resource_limits_control_harmless_child_execution() {
        use crate::tools::permission_policy::{ProcessResourceLimits, ProcessResourcePolicy};
        use crate::ProcessExecutionProfile;

        // A neutral workload demonstrates actual process-count enforcement rather than
        // just the presence of a Job Object or success from SetInformationJobObject.
        for profile in [
            ProcessExecutionProfile::DangerFullAccessExecCommandV1,
            ProcessExecutionProfile::ExternalSandboxExecCommandV1,
        ] {
            for count in [2, 1] {
                let resources = ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
                    memory_bytes: Some(512 * 1024 * 1024),
                    process_count: Some(count),
                    timeout_ms: Some(30_000),
                    ..Default::default()
                });
                let result = run_job_fixture(
                    profile,
                    "windows_job_process_count_parent_payload",
                    resources,
                );
                assert_eq!(result.profile, profile, "{result:?}");
                assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
                assert!(result.cleanup_confirmed, "{result:?}");
                assert!(!result.recovery_hold, "{result:?}");
                assert!(result.stdout.contains("JOB_COUNT_PARENT_RAN"), "{result:?}");
                assert_eq!(
                    result.stdout.contains("JOB_COUNT_CHILD_RAN"),
                    count == 2,
                    "{result:?}"
                );
                assert_eq!(
                    result.stdout.contains("JOB_COUNT_CHILD_NOT_ADMITTED"),
                    count == 1,
                    "{result:?}"
                );
            }
        }
    }

    // Invoked only inside the existing provisioned MXC/WFP qualification;
    // all cases execute actual neutral payloads under the same trusted gate.
    fn verify_native_job_limits(
        workspace: &crate::tools::WorkspaceRoot,
        workspace_path: &std::path::Path,
        mode: crate::tools::permission_policy::WindowsSandboxMode,
    ) -> Result<(), String> {
        use crate::tools::permission_policy::{
            NetworkPolicy, ProcessResourceLimits, ProcessResourcePolicy, SandboxMode,
            TaskExecutionPolicy, WindowsSandboxMode,
        };
        use rejentt_sandbox::{SandboxBackend, SandboxControl, SandboxEvidenceStatus};

        let (expected_backend, network, child_slots) = match mode {
            WindowsSandboxMode::Mxc => (SandboxBackend::WindowsMxc, NetworkPolicy::Restricted, 3),
            WindowsSandboxMode::Unelevated => (
                SandboxBackend::WindowsRestrictedToken,
                NetworkPolicy::Enabled,
                2,
            ),
            _ => return Err("unsupported native resource fixture backend".into()),
        };
        let executable = workspace_path.join("native-resource-probe.exe");
        std::fs::copy(
            std::env::current_exe().map_err(|e| e.to_string())?,
            &executable,
        )
        .map_err(|e| format!("copy native resource probe: {e}"))?;
        let run_case = |payload: &str, limits: ProcessResourceLimits, tty: bool| {
            let request = HostProcessRequest::new(
                executable.display().to_string(),
                vec![
                    "--ignored".into(),
                    "--exact".into(),
                    job_probe_test_name(payload),
                    "--nocapture".into(),
                    "--test-threads=1".into(),
                ],
                workspace_path.display().to_string(),
            )
            .map_err(str::to_owned)?
            .with_tty(tty);
            let result = run_sandboxed_exec_command_observed(
                &request,
                workspace,
                TaskExecutionPolicy {
                    windows_sandbox: mode,
                    network: network.clone(),
                    sandbox: if payload.starts_with("windows_job_tree_") {
                        SandboxMode::WorkspaceWrite
                    } else {
                        SandboxMode::ReadOnly
                    },
                    resources: ProcessResourcePolicy::HostSelected(limits),
                    ..TaskExecutionPolicy::default()
                },
                Arc::new(AtomicBool::new(false)),
                allow_sandbox_spawn(),
                &mut crate::tools::process::discard_process_output,
            );
            if result.outcome != ProcessOutcome::Exited(0)
                || !result.cleanup_confirmed
                || result.recovery_hold
            {
                return Err(format!(
                    "native resource fixture did not complete and clean up: {result:?}"
                ));
            }
            let evidence = result
                .sandbox_evidence
                .as_ref()
                .ok_or_else(|| "missing MXC resource evidence".to_owned())?;
            if evidence.backend() != Some(expected_backend)
                || evidence.controls().is_empty()
                || !evidence
                    .controls()
                    .iter()
                    .all(|record| record.status == SandboxEvidenceStatus::Applied)
            {
                return Err("native resource fixture used unexpected or unverified backend".into());
            }
            for (control, requested) in [
                (SandboxControl::MemoryLimit, limits.memory_bytes.is_some()),
                (SandboxControl::ProcessLimit, limits.process_count.is_some()),
            ] {
                if evidence.controls().iter().any(|record| {
                    record.control == control && record.status == SandboxEvidenceStatus::Applied
                }) != requested
                {
                    return Err(format!("incorrect MXC Job control evidence: {result:?}"));
                }
            }
            println!("native {mode:?} resource fixture {payload}, tty={tty}, limits={limits:?}: elapsed_ms={}", result.elapsed_ms);
            Ok(result.stdout)
        };
        for tty in [false, true] {
            // MXC counts the wrapper whereas restricted-token creation
            // starts the payload directly in the prepared Job.
            for count in [None, Some(child_slots), Some(child_slots - 1)] {
                let output = run_case(
                    "windows_job_process_count_parent_payload",
                    ProcessResourceLimits {
                        process_count: count,
                        timeout_ms: Some(30_000),
                        ..Default::default()
                    },
                    tty,
                )?;
                if !output.contains("JOB_COUNT_PARENT_RAN")
                    || output.contains("JOB_COUNT_CHILD_RAN") != (count != Some(child_slots - 1))
                    || output.contains("JOB_COUNT_CHILD_NOT_ADMITTED")
                        != (count == Some(child_slots - 1))
                {
                    return Err(format!(
                        "native aggregate process admission did not match cap {count:?}: {output}"
                    ));
                }
            }
        }
        // A single 256-MiB allocation must fit at 384 MiB; two simultaneously
        // held allocations fit at 768 MiB but not at 384 MiB. In the negative
        // case the child itself must run and report the failed reservation.
        const MIB: u64 = 1024 * 1024;
        for (payload, cap, parent, denied) in [
            ("windows_mxc_memory_child_payload", 384 * MIB, false, false),
            ("windows_mxc_memory_parent_payload", 768 * MIB, true, false),
            ("windows_mxc_memory_parent_payload", 384 * MIB, true, true),
        ] {
            let output = run_case(
                payload,
                ProcessResourceLimits {
                    memory_bytes: Some(cap),
                    process_count: Some(child_slots),
                    timeout_ms: Some(30_000),
                    ..Default::default()
                },
                false,
            )?;
            if !output.contains("MXC_MEMORY_CHILD_STARTED")
                || output.contains("MXC_MEMORY_PARENT_COMMITTED") != parent
                || output.contains("MXC_MEMORY_CHILD_DENIED") != denied
                || output.contains("MXC_MEMORY_CHILD_COMMITTED") == denied
            {
                return Err(format!(
                    "native aggregate memory effect did not match cap {cap}: {output}"
                ));
            }
        }
        // Prove an actual started descendant cannot survive the selected
        // strict resource Job when its root naturally exits. The positive
        // control waits for the identical child to write the late marker.
        let ready = workspace_path.join("native-job-tree-ready");
        let late = workspace_path.join("native-job-tree-late");
        let tree_limits = ProcessResourceLimits {
            process_count: Some(child_slots),
            timeout_ms: Some(30_000),
            ..Default::default()
        };
        for (payload, expected_late) in [
            ("windows_job_tree_wait_parent_payload", true),
            ("windows_job_tree_exit_parent_payload", false),
        ] {
            for marker in [&ready, &late] {
                if marker.exists() {
                    std::fs::remove_file(marker).map_err(|error| error.to_string())?;
                }
            }
            let output = run_case(payload, tree_limits, false)?;
            if !output.contains("JOB_TREE_CHILD_READY") || !ready.is_file() {
                return Err(format!(
                    "native resource descendant never started: {output}"
                ));
            }
            std::thread::sleep(Duration::from_millis(2_200));
            if late.is_file() != expected_late {
                return Err(format!("native resource descendant cleanup failed: expected late marker={expected_late}, {output}"));
            }
        }
        for marker in [&ready, &late] {
            if marker.exists() {
                std::fs::remove_file(marker).map_err(|error| error.to_string())?;
            }
        }
        std::fs::remove_file(executable).map_err(|e| e.to_string())?;
        Ok(())
    }

    #[test]
    #[ignore = "bounded descendant payload for the native resource Job cleanup fixture"]
    fn windows_job_tree_child_payload() {
        std::fs::write("native-job-tree-ready", b"ready").expect("descendant ready marker");
        std::thread::sleep(Duration::from_secs(2));
        std::fs::write("native-job-tree-late", b"late").expect("descendant late marker");
    }

    fn run_native_job_tree_parent(wait: bool) {
        let mut child = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--ignored",
                "--exact",
                &job_probe_test_name("windows_job_tree_child_payload"),
                "--nocapture",
                "--test-threads=1",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("start bounded descendant");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !std::path::Path::new("native-job-tree-ready").is_file() && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            std::path::Path::new("native-job-tree-ready").is_file(),
            "descendant never started"
        );
        println!("JOB_TREE_CHILD_READY");
        if wait {
            assert!(child.wait().expect("descendant exit status").success());
        }
    }

    #[test]
    #[ignore = "positive control for the native resource Job descendant fixture"]
    fn windows_job_tree_wait_parent_payload() {
        run_native_job_tree_parent(true);
    }

    #[test]
    #[ignore = "naturally exiting owner for the native resource Job descendant fixture"]
    fn windows_job_tree_exit_parent_payload() {
        run_native_job_tree_parent(false);
    }

    fn commit_mxc_memory() -> Option<Vec<u8>> {
        let mut memory = Vec::new();
        const BYTES: usize = 256 * 1024 * 1024;
        memory.try_reserve_exact(BYTES).ok()?;
        memory.resize(BYTES, 0x5a);
        std::hint::black_box(memory.as_slice());
        Some(memory)
    }

    #[test]
    #[ignore = "child payload invoked only by the native Windows MXC aggregate-memory fixture"]
    fn windows_mxc_memory_child_payload() {
        println!("MXC_MEMORY_CHILD_STARTED");
        match commit_mxc_memory() {
            Some(memory) => {
                println!("MXC_MEMORY_CHILD_COMMITTED");
                std::hint::black_box(memory);
            }
            None => println!("MXC_MEMORY_CHILD_DENIED"),
        }
    }

    #[test]
    #[ignore = "parent payload invoked only by the native Windows MXC aggregate-memory fixture"]
    fn windows_mxc_memory_parent_payload() {
        let memory = commit_mxc_memory().expect("parent allocation must fit");
        println!("MXC_MEMORY_PARENT_COMMITTED");
        let child = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--ignored",
                "--exact",
                &job_probe_test_name("windows_mxc_memory_child_payload"),
                "--nocapture",
                "--test-threads=1",
            ])
            .output()
            .expect("start memory child fixture");
        print!("{}", String::from_utf8_lossy(&child.stdout));
        std::hint::black_box(memory);
        assert!(
            child.status.success(),
            "MXC memory child failed: {}",
            String::from_utf8_lossy(&child.stderr)
        );
    }

    const JOB_MEMORY_PROBE_BYTES: usize = 96 * 1024 * 1024;
    const JOB_MEMORY_LOW_CAP: u64 = 160 * 1024 * 1024;
    const JOB_MEMORY_HIGH_CAP: u64 = 512 * 1024 * 1024;

    fn job_probe_test_name(name: &str) -> String {
        // libtest uses the module path without the crate name.
        let (_, module) = module_path!().split_once("::").expect("test module path");
        format!("{module}::{name}")
    }

    fn commit_job_memory_for_fixture() -> Option<Vec<u8>> {
        let mut memory = Vec::new();
        // Windows' process heap charges committed memory. A fallible reservation keeps the
        // fixture safe when the Job Object denies additional allocation. Initialize the
        // entire retained allocation rather than relying on virtual address reservation.
        if memory.try_reserve_exact(JOB_MEMORY_PROBE_BYTES).is_err() {
            return None;
        }
        memory.resize(JOB_MEMORY_PROBE_BYTES, 0x5a);
        std::hint::black_box(memory.as_slice());
        Some(memory)
    }

    #[test]
    #[ignore = "child payload invoked only by the Windows committed-memory host fixture"]
    fn windows_job_memory_child_payload() {
        use std::io::Write;
        println!("JOB_MEMORY_CHILD_STARTED");
        std::io::stdout().flush().expect("flush child probe marker");
        match commit_job_memory_for_fixture() {
            Some(memory) => {
                println!("JOB_MEMORY_CHILD_COMMITTED");
                std::hint::black_box(memory.as_slice());
            }
            None => println!("JOB_MEMORY_CHILD_DENIED"),
        }
    }

    #[test]
    #[ignore = "parent payload invoked only by the Windows committed-memory host fixture"]
    fn windows_job_memory_parent_payload() {
        // Hold the parent's successful allocation while its child attempts the same
        // reservation. That distinguishes an aggregate Job memory cap from a per-process
        // cap. The host's wall limit and non-breakaway Job own the entire process tree.
        let parent_memory = commit_job_memory_for_fixture().expect("parent allocation must fit");
        println!("JOB_MEMORY_PARENT_COMMITTED");
        let output = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--ignored",
                "--exact",
                &job_probe_test_name("windows_job_memory_child_payload"),
                "--nocapture",
                "--test-threads=1",
            ])
            .output()
            .expect("start memory child fixture");
        print!("{}", String::from_utf8_lossy(&output.stdout));
        std::hint::black_box(parent_memory.as_slice());
        assert!(
            output.status.success(),
            "memory child fixture did not complete: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn windows_host_required_job_memory_limit_enforces_aggregate_commit() {
        use crate::tools::permission_policy::{ProcessResourceLimits, ProcessResourcePolicy};
        use crate::ProcessExecutionProfile;

        // Every case must execute its actual payload and clean up. A startup/timeout
        // failure, ignored-test result, or unverified cleanup is not a passing denial.
        //
        // Each allocation is 96 MiB. A single allocation must succeed with 160 MiB of
        // job commit; two simultaneous allocations must succeed with 512 MiB but the
        // second must be denied with 160 MiB.
        for profile in [
            ProcessExecutionProfile::DangerFullAccessExecCommandV1,
            ProcessExecutionProfile::ExternalSandboxExecCommandV1,
        ] {
            for (payload, cap, expect_parent, expect_child_denied) in [
                (
                    "windows_job_memory_child_payload",
                    JOB_MEMORY_LOW_CAP,
                    false,
                    false,
                ),
                (
                    "windows_job_memory_parent_payload",
                    JOB_MEMORY_HIGH_CAP,
                    true,
                    false,
                ),
                (
                    "windows_job_memory_parent_payload",
                    JOB_MEMORY_LOW_CAP,
                    true,
                    true,
                ),
            ] {
                let resources = ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
                    memory_bytes: Some(cap),
                    process_count: Some(2),
                    timeout_ms: Some(30_000),
                    ..Default::default()
                });
                let result = run_job_fixture(profile, payload, resources);
                assert_eq!(result.profile, profile, "{result:?}");
                assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
                assert!(result.cleanup_confirmed, "{result:?}");
                assert!(!result.recovery_hold, "{result:?}");
                assert!(
                    result.stdout.contains("JOB_MEMORY_CHILD_STARTED"),
                    "{result:?}"
                );
                assert_eq!(
                    result.stdout.contains("JOB_MEMORY_PARENT_COMMITTED"),
                    expect_parent,
                    "{result:?}"
                );
                assert_eq!(
                    result.stdout.contains("JOB_MEMORY_CHILD_DENIED"),
                    expect_child_denied,
                    "{result:?}"
                );
                assert_eq!(
                    result.stdout.contains("JOB_MEMORY_CHILD_COMMITTED"),
                    !expect_child_denied,
                    "{result:?}"
                );
            }
        }
    }

    #[test]
    fn windows_host_invalid_required_job_limits_do_not_reach_authorized_spawn() {
        use crate::tools::permission_policy::{ProcessResourceLimits, ProcessResourcePolicy};

        let request = cmd_request(vec!["/d".into(), "/c".into(), "echo marker".into()]);
        let resources = ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
            process_count: Some(u64::from(u32::MAX) + 1),
            ..Default::default()
        });
        let result = super::super::run_observed(
            &request,
            resources,
            Arc::new(AtomicBool::new(false)),
            Box::new(|_, _| panic!("invalid required job limit reached spawn")),
            &mut crate::tools::process::discard_process_output,
        );
        assert_eq!(result.outcome, ProcessOutcome::HostExecutionUnavailable);
        assert!(result.stdout.is_empty());
        assert!(result.cleanup_confirmed);
    }

    #[test]
    fn windows_host_execution_gate_denial_does_not_resume_a_child() {
        let request = cmd_request(vec!["/d".into(), "/c".into(), "echo must-not-run".into()]);
        let gate: rejentt_sandbox::SpawnAuthorizationGate =
            Box::new(|_command: Command, _spawn: SpawnAction| Err(SpawnGateError::Denied));
        let result = run(&request, Arc::new(AtomicBool::new(false)), gate);

        assert_eq!(result.outcome, ProcessOutcome::Denied);
        assert!(result.stdout.is_empty());
        assert!(result.cleanup_confirmed);
    }

    #[test]
    fn windows_wall_limit_terminates_the_assigned_job_and_confirms_cleanup() {
        let request = cmd_request(vec![
            "/d".into(),
            "/c".into(),
            "ping -n 60 127.0.0.1 >NUL".into(),
        ]);
        let result = run_with_limits(
            &request,
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            Duration::from_millis(100),
            1024,
        );

        assert_eq!(result.outcome, ProcessOutcome::TimedOut, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(!result.recovery_hold, "{result:?}");
    }

    #[test]
    fn windows_exec_command_timeout_ms_terminates_the_assigned_job() {
        let request = cmd_request(vec![
            "/d".into(),
            "/c".into(),
            "ping -n 60 127.0.0.1 >NUL".into(),
        ])
        .with_timeout_ms(Some(100));
        let started = std::time::Instant::now();
        let result = run(&request, Arc::new(AtomicBool::new(false)), allow_spawn());

        assert_eq!(result.outcome, ProcessOutcome::TimedOut, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(!result.recovery_hold, "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn windows_task_cancellation_terminates_the_assigned_job_and_confirms_cleanup() {
        let request = cmd_request(vec![
            "/d".into(),
            "/c".into(),
            "ping -n 60 127.0.0.1 >NUL".into(),
        ]);
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_process = Arc::clone(&cancelled);
        let interrupter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            cancel_process.store(true, Ordering::SeqCst);
        });
        let result = run(&request, cancelled, allow_spawn());
        interrupter.join().expect("cancellation trigger thread");

        assert_eq!(result.outcome, ProcessOutcome::Cancelled, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(!result.recovery_hold, "{result:?}");
    }

    #[test]
    fn windows_watchdog_cancels_the_job_while_output_observer_is_blocked() {
        use super::super::run_with_limits_and_observer;
        use std::ops::ControlFlow;
        use std::sync::mpsc;

        let directory = tempfile::tempdir().expect("Windows process fixture directory");
        let marker = directory.path().join("continued-after-cancel.txt");
        let request = cmd_request(vec![
            "/d".into(),
            "/c".into(),
            format!(
                "echo first & ping -n 10 127.0.0.1 >NUL & echo continued > \"{}\"",
                marker.display()
            ),
        ]);
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let (observed_tx, observed_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let (completed_tx, completed_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut observer = |_run_id, _sequence, _stream, _bytes: &[u8]| {
                observed_tx.send(()).expect("test receiver remains open");
                resume_rx.recv().expect("test releases output observer");
                ControlFlow::Continue(())
            };
            let result = run_with_limits_and_observer(
                &request,
                worker_cancelled,
                allow_spawn(),
                Some(Duration::from_secs(5)),
                1024,
                &mut observer,
            );
            completed_tx
                .send(result)
                .expect("test receiver remains open");
        });

        observed_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("observer receives the first output chunk");
        cancelled.store(true, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(350));
        assert!(
            !marker.exists(),
            "the child continued after cancellation while the observer was blocked"
        );
        resume_tx
            .send(())
            .expect("output observer is still blocked");
        let result = completed_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("process result after observer resumes");
        worker.join().expect("process supervisor thread");

        assert_eq!(result.outcome, ProcessOutcome::Cancelled, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(!result.recovery_hold, "{result:?}");
    }

    #[test]
    fn windows_watchdog_enforces_wall_limit_while_output_observer_is_blocked() {
        use super::super::run_with_limits_and_observer;
        use std::ops::ControlFlow;
        use std::sync::mpsc;

        let directory = tempfile::tempdir().expect("Windows process fixture directory");
        let marker = directory.path().join("continued-after-timeout.txt");
        let request = cmd_request(vec![
            "/d".into(),
            "/c".into(),
            format!(
                "echo first & ping -n 10 127.0.0.1 >NUL & echo continued > \"{}\"",
                marker.display()
            ),
        ]);
        let (observed_tx, observed_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let (completed_tx, completed_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut observer = |_run_id, _sequence, _stream, _bytes: &[u8]| {
                observed_tx.send(()).expect("test receiver remains open");
                resume_rx.recv().expect("test releases output observer");
                ControlFlow::Continue(())
            };
            let result = run_with_limits_and_observer(
                &request,
                Arc::new(AtomicBool::new(false)),
                allow_spawn(),
                Some(Duration::from_secs(2)),
                1024,
                &mut observer,
            );
            completed_tx
                .send(result)
                .expect("test receiver remains open");
        });

        observed_rx
            .recv_timeout(Duration::from_secs(8))
            .expect("observer receives the first output chunk");
        std::thread::sleep(Duration::from_millis(2_200));
        assert!(
            !marker.exists(),
            "the child continued past its wall limit while the observer was blocked"
        );
        resume_tx
            .send(())
            .expect("output observer is still blocked");
        let result = completed_rx
            .recv_timeout(Duration::from_secs(8))
            .expect("process result after observer resumes");
        worker.join().expect("process supervisor thread");

        assert_eq!(result.outcome, ProcessOutcome::TimedOut, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
        assert!(!result.recovery_hold, "{result:?}");
    }

    #[test]
    fn windows_output_limit_truncates_capture_without_stopping_the_process() {
        let request = cmd_request(vec![
            "/d".into(),
            "/c".into(),
            "for /L %i in (1,1,4096) do @echo output-limit".into(),
        ]);
        let result = run_with_limits(
            &request,
            Arc::new(AtomicBool::new(false)),
            allow_spawn(),
            Duration::from_secs(10),
            1024,
        );

        assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
        assert!(result.truncated, "{result:?}");
        assert!(result.output_bytes <= 1024, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
    }
}
