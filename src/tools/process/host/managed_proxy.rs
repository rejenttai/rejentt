//! Qualification-only host-owned managed route. The normal task policy
//! selector cannot reach this capability until native qualification passes.
use super::*;
use rejentt_network_proxy::{
    compile_saved_domain_policy, ManagedProxyRouting, NetworkProxy, NetworkProxyAuditMetadata,
    NetworkProxyConfig, NetworkProxyConstraints, NetworkProxyState, Platform,
};
use rejentt_sandbox::{
    ManagedProxyFixtureCancel, ManagedProxyFixtureHost, ManagedProxyFixtureReady,
};
use std::net::SocketAddr;
use std::sync::{mpsc, Mutex};
use tokio::sync::{oneshot, watch};

pub(crate) type ManagedApprovalFactory = Box<
    dyn FnOnce(
            String,
            String,
            uuid::Uuid,
            watch::Receiver<bool>,
            Option<Instant>,
        ) -> Arc<dyn rejentt_network_proxy::NetworkPolicyDecider>
        + Send,
>;

const SETUP_WAIT: Duration = Duration::from_secs(10);
const DRAIN_WAIT: Duration = Duration::from_secs(5);

/// Immutable controller-selected policy merged with validated saved selectors.
/// No fields originate in a model's process request or its environment.
#[derive(Clone)]
pub(crate) struct ManagedPolicySnapshot {
    command_rules: rejentt_execpolicy::RequirementsExecPolicy,
    config: NetworkProxyConfig,
    constraints: NetworkProxyConstraints,
}
impl PartialEq for ManagedPolicySnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.config == other.config
            && self.constraints == other.constraints
            && self.command_rules == other.command_rules
            && self.command_rules.as_ref().host_executables()
                == other.command_rules.as_ref().host_executables()
            && self.command_rules.as_ref().network_rules()
                == other.command_rules.as_ref().network_rules()
    }
}
impl Eq for ManagedPolicySnapshot {}
impl std::fmt::Debug for ManagedPolicySnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedPolicySnapshot")
            .finish_non_exhaustive()
    }
}
impl ManagedPolicySnapshot {
    pub(crate) fn command_rules(&self) -> &rejentt_execpolicy::Policy {
        self.command_rules.as_ref()
    }
    pub(crate) fn compile(
        policy: &rejentt_execpolicy::Policy,
        config: NetworkProxyConfig,
        constraints: NetworkProxyConstraints,
    ) -> io::Result<Self> {
        policy
            .validate_compiled_network_domains()
            .map_err(io::Error::other)?;
        if !config.enabled
            || !config.enable_socks5
            || config.enable_socks5_udp
            || config.transparent_tcp
            || config.allow_local_binding()
            || config.allow_upstream_proxy
            || config.dangerously_allow_non_loopback_proxy
            || config.dangerously_allow_all_unix_sockets == Some(true)
            || config.unix_sockets.is_some()
            || config.credential_broker
            || !config.credential_providers.is_empty()
            || config.dangerously_allow_plaintext_credential_injection
            || config.mitm
            || config.mitm_ca.is_some()
            || !config.mitm_hooks.is_empty()
            || !config.review_domains.is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "managed route policy cannot be enforced by qualification backend",
            ));
        }
        let (allowed, denied) = policy.compiled_network_domains();
        let config =
            compile_saved_domain_policy(config, &constraints, allowed, &denied, Platform::native())
                .map_err(io::Error::other)?;
        Ok(Self {
            command_rules: rejentt_execpolicy::RequirementsExecPolicy::new(policy.clone()),
            config,
            constraints,
        })
    }
}

/// Host task/turn identity is from the existing session grant, never argv.
/// Each invocation gets a distinct execution id, even within a single turn.
pub(super) struct ManagedScope {
    environment: String,
    execution: String,
    run_id: uuid::Uuid,
}
impl ManagedScope {
    pub(super) fn from_launch(
        launch: Option<&ProcessSessionLaunch<'_>>,
        run_id: uuid::Uuid,
    ) -> Self {
        let nonce = run_id;
        match launch {
            Some(launch) => Self {
                environment: launch.owner.task_id.to_string(),
                execution: format!(
                    "{}:{}:{}:{}",
                    launch.owner.task_id, launch.owner.turn_id, launch.owner.generation, nonce
                ),
                run_id,
            },
            None => Self {
                environment: nonce.to_string(),
                execution: nonce.to_string(),
                run_id,
            },
        }
    }
}

pub(super) struct RouteControl {
    stop: watch::Sender<bool>,
    bootstrap: Mutex<Option<ManagedProxyFixtureCancel>>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    activated: AtomicBool,
    drained: AtomicBool,
    joined: AtomicBool,
}

impl RouteControl {
    pub(super) fn stop(&self) {
        self.stop.send_replace(true);
        if let Some(handle) = self
            .bootstrap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            handle.cancel();
        }
    }

    fn acknowledge(
        &self,
        ready: ManagedProxyFixtureReady,
        cancelled: &AtomicBool,
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        let mut handle = self
            .bootstrap
            .lock()
            .map_err(|_| io::Error::other("managed bootstrap lock poisoned"))?;
        if *self.stop.borrow()
            || cancelled.load(Ordering::SeqCst)
            || deadline.is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "managed route stopped before readiness",
            ));
        }
        // Release both duplicated socket handles before READY, otherwise the
        // trusted inner process could not observe EOF.
        if handle.take().is_none() {
            return Err(io::Error::other("managed bootstrap ownership missing"));
        }
        ready.acknowledge()?;
        self.activated.store(true, Ordering::Release);
        Ok(())
    }

    pub(super) fn activated(&self) -> bool {
        self.activated.load(Ordering::Acquire)
    }

    pub(super) fn classify_terminal_result(&self, result: &mut ProcessResult) {
        let refused_inner = matches!(result.outcome, ProcessOutcome::Exited(125))
            && result
                .stderr
                .starts_with("explicit native route fixture refused before payload:");
        if matches!(result.outcome, ProcessOutcome::Exited(_))
            && (!self.activated() || refused_inner)
        {
            result.outcome = ProcessOutcome::SandboxSetupFailed;
            result.diagnostic =
                Some("managed route readiness or trusted inner activation not confirmed".into());
        }
    }

    pub(super) fn stop_and_confirm(&self) -> bool {
        self.stop();
        if !self.joined.load(Ordering::Acquire) {
            let Ok(mut worker) = self.worker.lock() else {
                return false;
            };
            if !self.joined.load(Ordering::Acquire) {
                if let Some(handle) = worker.as_ref() {
                    if !handle.is_finished() {
                        return false;
                    }
                }
                // Serialize taking/joining the completed thread and publish
                // completion before another cleanup probe sees an empty slot.
                if let Some(handle) = worker.take() {
                    if handle.join().is_err() {
                        return false;
                    }
                    self.joined.store(true, Ordering::Release);
                }
            }
        }
        self.joined.load(Ordering::Acquire) && self.drained.load(Ordering::Acquire)
    }

    pub(super) fn wait_cleanup(&self) -> bool {
        let deadline = Instant::now() + DRAIN_WAIT;
        loop {
            if self.stop_and_confirm() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

pub(super) struct ManagedRoute {
    pub(super) control: Arc<RouteControl>,
    endpoints: (SocketAddr, SocketAddr),
    handoff: Option<oneshot::Sender<ManagedProxyFixtureHost>>,
}
impl Drop for ManagedRoute {
    fn drop(&mut self) {
        self.control.stop();
    }
}

pub(super) struct StartFailure {
    pub(super) error: io::Error,
    pub(super) cleanup_confirmed: bool,
}

impl ManagedRoute {
    pub(super) fn start(
        snapshot: ManagedPolicySnapshot,
        scope: ManagedScope,
        cancelled: Arc<AtomicBool>,
        deadline: Option<Instant>,
        approval: Option<ManagedApprovalFactory>,
    ) -> Result<Self, StartFailure> {
        let (stop, stop_rx) = watch::channel(false);
        let control = Arc::new(RouteControl {
            stop,
            bootstrap: Mutex::new(None),
            worker: Mutex::new(None),
            activated: AtomicBool::new(false),
            drained: AtomicBool::new(false),
            joined: AtomicBool::new(false),
        });
        let (handoff, handoff_rx) = oneshot::channel();
        let (endpoints, endpoint_rx) = mpsc::channel();
        let control_for_worker = Arc::clone(&control);
        let cancelled_for_worker = Arc::clone(&cancelled);
        let worker = std::thread::Builder::new()
            .name("rejentt-managed-proxy".into())
            .spawn(move || {
                let result = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .and_then(|rt| {
                        let result = rt.block_on(run_worker(
                            snapshot,
                            scope,
                            &endpoints,
                            handoff_rx,
                            stop_rx,
                            &control_for_worker,
                            cancelled_for_worker,
                            deadline,
                            approval,
                        ));
                        rt.shutdown_timeout(DRAIN_WAIT);
                        result
                    });
                if let Err(error) = result {
                    let _ = endpoints.send(Err(error));
                }
            })
            .map_err(|error| StartFailure {
                error,
                cleanup_confirmed: true,
            })?;
        *control
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(worker);
        let setup_deadline = Instant::now() + SETUP_WAIT;
        let received = loop {
            if cancelled.load(Ordering::SeqCst) || deadline.is_some_and(|d| Instant::now() >= d) {
                break Ok(Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "managed route setup cancelled",
                )));
            }
            if Instant::now() >= setup_deadline {
                break Err(mpsc::RecvTimeoutError::Timeout);
            }
            match endpoint_rx.recv_timeout(Duration::from_millis(10)) {
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                result => break result,
            }
        };
        match received {
            Ok(Ok(endpoints)) => Ok(Self {
                control,
                endpoints,
                handoff: Some(handoff),
            }),
            result => {
                drop(handoff);
                let error = match result {
                    Ok(Err(e)) => e,
                    _ => io::Error::other("managed route setup did not become ready"),
                };
                let cleanup_confirmed = control.wait_cleanup();
                Err(StartFailure {
                    error,
                    cleanup_confirmed,
                })
            }
        }
    }

    pub(super) fn build(
        &mut self,
        spec: rejentt_sandbox::LinuxExecCommandSpec,
    ) -> io::Result<Command> {
        let (http, socks) = self.endpoints;
        let (command, host) =
            rejentt_sandbox::build_linux_managed_proxy_fixture(spec, http, socks)?;
        let handle = host.cancellation_handle()?;
        *self
            .control
            .bootstrap
            .lock()
            .map_err(|_| io::Error::other("managed bootstrap lock poisoned"))? = Some(handle);
        self.handoff
            .take()
            .ok_or_else(|| io::Error::other("managed route already consumed"))?
            .send(host)
            .map_err(|_| io::Error::other("managed host supervisor stopped"))?;
        Ok(command)
    }
}

async fn stopping(
    stop: &mut watch::Receiver<bool>,
    cancelled: &AtomicBool,
    deadline: Option<Instant>,
) {
    loop {
        if *stop.borrow()
            || cancelled.load(Ordering::SeqCst)
            || deadline.is_some_and(|deadline| Instant::now() >= deadline)
        {
            return;
        }
        tokio::select! {
            _ = stop.changed() => {},
            _ = tokio::time::sleep(Duration::from_millis(10)) => {},
        }
    }
}

#[allow(clippy::too_many_arguments)] // All channels and cancellation belong to this one owned route worker.
async fn run_worker(
    snapshot: ManagedPolicySnapshot,
    scope: ManagedScope,
    endpoints: &mpsc::Sender<io::Result<(SocketAddr, SocketAddr)>>,
    handoff: oneshot::Receiver<ManagedProxyFixtureHost>,
    mut stop: watch::Receiver<bool>,
    control: &RouteControl,
    cancelled: Arc<AtomicBool>,
    deadline: Option<Instant>,
    approval: Option<ManagedApprovalFactory>,
) -> io::Result<()> {
    // A fixed controller ceiling must never enable a prompt override.
    let review_allowed = snapshot.constraints.enabled != Some(false)
        && snapshot.constraints.allowlist_expansion_enabled != Some(false)
        && (snapshot.constraints.allowed_domains.is_none()
            || snapshot.constraints.allowlist_expansion_enabled == Some(true));
    let state = NetworkProxyState::from_executor_policy(
        snapshot.config,
        snapshot.constraints,
        Platform::native(),
        NetworkProxyAuditMetadata::default(),
    )
    .map_err(io::Error::other)?;
    // The strict bridge pins the same decider Arc in its owner and
    // environment listener. One owner-bound callback for this invocation
    // refuses other execution IDs; strict base ingress remains unattributed-denied.
    let mut builder = NetworkProxy::builder()
        .state(Arc::new(state))
        .managed_proxy_routing(ManagedProxyRouting::DedicatedListeners)
        .require_execution_attribution();
    if let Some(approval) = approval.filter(|_| review_allowed) {
        builder = builder.policy_decider_arc(approval(
            scope.environment.clone(),
            scope.execution.clone(),
            scope.run_id,
            stop.clone(),
            deadline,
        ));
    }
    let proxy = builder.build().await.map_err(io::Error::other)?;
    let owner = proxy.run().await.map_err(io::Error::other)?;
    let mut bridge_drained = true;
    let result = async {
        let execution = proxy
            .for_execution(
                &scope.environment,
                &scope.execution,
                uuid::Uuid::new_v4().to_string(),
                None,
                None,
            )
            .map_err(io::Error::other)?;
        let plan = execution
            .prepare_explicit_host_bridge(&owner, Default::default())
            .await
            .map_err(io::Error::other)?;
        endpoints
            .send(Ok(plan
                .qualification_http_socks_endpoints()
                .map_err(io::Error::other)?))
            .map_err(io::Error::other)?;
        let host = tokio::select! {
            _ = stopping(&mut stop,&cancelled,deadline) => return Ok(()),
            host = handoff => host.map_err(io::Error::other)?,
        };
        let mut receiver = tokio::task::spawn_blocking(move || host.receive());
        let (listeners, ready) = tokio::select! {
            _ = stopping(&mut stop,&cancelled,deadline) => {
                control.stop();
                let _ = receiver.await;
                return Ok(())
            },
            received = &mut receiver => received.map_err(io::Error::other)??,
        };
        let (_environment, bridge) = plan.activate(listeners).map_err(io::Error::other)?;
        let result = control.acknowledge(ready, &cancelled, deadline);
        if result.is_ok() {
            stopping(&mut stop, &cancelled, deadline).await;
        }
        bridge_drained = tokio::time::timeout(DRAIN_WAIT, bridge.shutdown())
            .await
            .is_ok();
        result
    }
    .await;
    drop(proxy);
    let owner_drained = tokio::time::timeout(DRAIN_WAIT, owner.shutdown())
        .await
        .is_ok_and(|result| result.is_ok());
    control
        .drained
        .store(bridge_drained && owner_drained, Ordering::Release);
    result
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    pub(crate) fn snapshot() -> ManagedPolicySnapshot {
        let mut parser = rejentt_execpolicy::PolicyParser::new();
        parser
            .parse(
                "managed.rules",
                r#"network_rule(host = "127.0.0.1", protocol = "http", decision = "allow")
network_rule(host = "127.0.0.2", protocol = "socks5_tcp", decision = "deny")"#,
            )
            .unwrap();
        let config = NetworkProxyConfig {
            enabled: true,
            enable_socks5: true,
            enable_socks5_udp: false,
            allow_upstream_proxy: false,
            mode: rejentt_network_proxy::NetworkMode::Full,
            ..Default::default()
        };
        ManagedPolicySnapshot::compile(&parser.build(), config, NetworkProxyConstraints::default())
            .unwrap()
    }

    #[test]
    fn managed_snapshot_refuses_controller_authority_not_represented_by_backend() {
        let mut parser = rejentt_execpolicy::PolicyParser::new();
        parser
            .parse(
                "managed.rules",
                r#"network_rule(host = "127.0.0.1", protocol = "http", decision = "allow")"#,
            )
            .unwrap();
        let mut config = NetworkProxyConfig {
            enabled: true,
            enable_socks5: true,
            enable_socks5_udp: false,
            allow_upstream_proxy: false,
            mode: rejentt_network_proxy::NetworkMode::Full,
            ..Default::default()
        };
        let policy = parser.build();
        config.transparent_tcp = true;
        assert!(ManagedPolicySnapshot::compile(
            &policy,
            config.clone(),
            NetworkProxyConstraints::default()
        )
        .is_err());
        config.transparent_tcp = false;
        config.dangerously_allow_plaintext_credential_injection = true;
        assert!(ManagedPolicySnapshot::compile(
            &policy,
            config,
            NetworkProxyConstraints::default()
        )
        .is_err());
    }

    /// Deliberately delay transport drain beyond the host cleanup probe's
    /// 500ms budget; recovery must keep ownership until this worker joins.
    pub(crate) fn delayed_route_control() -> (Arc<RouteControl>, Arc<AtomicBool>) {
        let (stop, mut stop_rx) = watch::channel(false);
        let control = Arc::new(RouteControl {
            stop,
            bootstrap: Mutex::new(None),
            worker: Mutex::new(None),
            activated: AtomicBool::new(true),
            drained: AtomicBool::new(false),
            joined: AtomicBool::new(false),
        });
        let release = Arc::new(AtomicBool::new(false));
        let release_for_worker = Arc::clone(&release);
        let control_for_worker = Arc::clone(&control);
        let worker = std::thread::spawn(move || {
            while !*stop_rx.borrow_and_update() {
                std::thread::sleep(Duration::from_millis(10));
            }
            while !release_for_worker.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
            control_for_worker.drained.store(true, Ordering::Release);
        });
        *control.worker.lock().unwrap() = Some(worker);
        (control, release)
    }

    #[test]
    fn delayed_route_cleanup_not_confirmed_before_worker_join() {
        let (control, release) = delayed_route_control();
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut premature = false;
        loop {
            premature |= control.stop_and_confirm();
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        // Release even when the assertion would fail.
        release.store(true, Ordering::SeqCst);
        let recovered = control.wait_cleanup();
        assert!(
            !premature,
            "reported cleanup before delayed transport drain"
        );
        assert!(
            recovered,
            "delayed route must recover after worker drain and join"
        );
    }

    #[test]
    fn retained_session_recovers_only_after_delayed_managed_route_drain() {
        use crate::tools::process::{
            ProcessSessionInsert, ProcessSessionOwner, ProcessSessionRegistry,
        };
        use std::os::unix::process::CommandExt;
        struct ReleaseOnDrop(Arc<AtomicBool>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        struct LeaseProbe(Arc<AtomicBool>);
        impl Drop for LeaseProbe {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let (stop, mut stop_rx) = watch::channel(false);
        let control = Arc::new(RouteControl {
            stop,
            bootstrap: Mutex::new(None),
            worker: Mutex::new(None),
            activated: AtomicBool::new(true),
            drained: AtomicBool::new(false),
            joined: AtomicBool::new(false),
        });
        let release = Arc::new(AtomicBool::new(false));
        let _release_on_failure = ReleaseOnDrop(Arc::clone(&release));
        let release_for_worker = Arc::clone(&release);
        let control_for_worker = Arc::clone(&control);
        let worker = std::thread::spawn(move || {
            while !*stop_rx.borrow_and_update() {
                std::thread::sleep(Duration::from_millis(10));
            }
            // Hold the route worker beyond both the host's 500ms probe and
            // registry's 2s settlement deadline until explicit recovery.
            while !release_for_worker.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
            control_for_worker.drained.store(true, Ordering::Release);
        });
        *control.worker.lock().unwrap() = Some(worker);
        let child = Command::new("/bin/sh")
            .args(["-c", "printf 'managed-cleanup-evidence'"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let process_group = -(child.id() as i32);
        let spawned = rejentt_pty::spawn_from_std_child_blocking(
            child,
            Box::new(move || {
                // SAFETY: kill takes scalar PID/signal values; the fixture's
                // own process group was created by process_group(0).
                unsafe {
                    libc::kill(process_group, libc::SIGKILL);
                }
            }),
            false,
        )
        .unwrap();
        let registry = ProcessSessionRegistry::default();
        let owner = ProcessSessionOwner {
            task_id: uuid::Uuid::new_v4(),
            turn_id: uuid::Uuid::new_v4(),
            generation: 1,
        };
        let lease_released = Arc::new(AtomicBool::new(false));
        let probe = Arc::clone(&control);
        let process_id = registry
            .insert(
                spawned,
                ProcessSessionInsert {
                    owner,
                    profile: crate::ProcessExecutionProfile::SandboxedExecCommandV1,
                    run_id: uuid::Uuid::new_v4(),
                    output_limit: 1024,
                    timeout: None,
                    cancelled: Arc::new(AtomicBool::new(false)),
                    cleanup_probe: Arc::new(move || probe.stop_and_confirm()),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: Some(Box::new((
                        LeaseProbe(Arc::clone(&lease_released)),
                        Arc::clone(&control),
                    ))),
                },
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let held = registry.settle_turn(owner.task_id, owner.turn_id).unwrap();
        let retained = registry.has_unsettled() && registry.contains(process_id, owner);
        let lease_held = !lease_released.load(Ordering::SeqCst);
        // Always release the controlled worker before asserting.
        release.store(true, Ordering::SeqCst);
        assert!(control.wait_cleanup());
        let recovered = registry.settle_turn(owner.task_id, owner.turn_id).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].outcome, ProcessOutcome::OutcomeUnknown);
        assert!(!held[0].cleanup_confirmed && held[0].recovery_hold);
        assert_eq!(held[0].stdout, "managed-cleanup-evidence");
        assert!(
            retained && lease_held,
            "unconfirmed route must retain original lease and registry entry"
        );
        assert_eq!(recovered.len(), 1);
        assert!(recovered[0].cleanup_confirmed);
        assert_eq!(recovered[0].outcome, ProcessOutcome::OutcomeUnknown);
        assert!(!registry.has_unsettled() && lease_released.load(Ordering::SeqCst));
    }

    #[test]
    fn managed_owner_attempt_decider_keeps_strict_bridge_identity() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let scope = ManagedScope::from_launch(None, uuid::Uuid::new_v4());
        let expected_environment = scope.environment.clone();
        let expected_execution = scope.execution.clone();
        let installed = Arc::new(AtomicBool::new(false));
        let was_installed = Arc::clone(&installed);
        let factory: ManagedApprovalFactory = Box::new(move |environment, execution, _, _, _| {
            assert_eq!(environment, expected_environment);
            assert_eq!(execution, expected_execution);
            was_installed.store(true, Ordering::SeqCst);
            Arc::new(|_: rejentt_network_proxy::NetworkPolicyRequest| async {
                rejentt_network_proxy::NetworkDecision::deny("test-owned review")
            })
        });
        let route = ManagedRoute::start(
            snapshot(),
            scope,
            Arc::clone(&cancelled),
            None,
            Some(factory),
        )
        .unwrap_or_else(|failure| panic!("managed startup failed: {}", failure.error));
        assert!(installed.load(Ordering::SeqCst));
        // Real listener plan prepared with exact owner/scoped callback identity;
        // no native handoff made in this controlled fixture.
        cancelled.store(true, Ordering::SeqCst);
        assert!(route.control.wait_cleanup());
        assert!(!route.control.activated());
    }

    #[test]
    fn managed_owner_fixed_allowlist_never_installs_attempt_decider() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut fixed = snapshot();
        fixed.constraints.allowed_domains = Some(vec!["127.0.0.1".into()]);
        fixed.constraints.allowlist_expansion_enabled = Some(false);
        let factory: ManagedApprovalFactory =
            Box::new(|_, _, _, _, _| panic!("fixed ceiling must not install review callback"));
        let route = ManagedRoute::start(
            fixed,
            ManagedScope::from_launch(None, uuid::Uuid::new_v4()),
            Arc::clone(&cancelled),
            None,
            Some(factory),
        )
        .unwrap_or_else(|failure| panic!("fixed managed startup failed: {}", failure.error));
        cancelled.store(true, Ordering::SeqCst);
        assert!(route.control.wait_cleanup());
        assert!(!route.control.activated());
    }

    #[test]
    fn managed_owner_cancels_before_native_handoff_and_confirms_joined_cleanup() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let route = ManagedRoute::start(
            snapshot(),
            ManagedScope::from_launch(None, uuid::Uuid::new_v4()),
            Arc::clone(&cancelled),
            None,
            None,
        )
        .unwrap_or_else(|failure| panic!("managed startup failed: {}", failure.error));
        cancelled.store(true, Ordering::SeqCst);
        assert!(route.control.wait_cleanup());
        assert!(!route.control.activated());
        for endpoint in [route.endpoints.0, route.endpoints.1] {
            assert!(
                std::net::TcpStream::connect_timeout(&endpoint, Duration::from_secs(1)).is_err()
            );
        }
    }
}
