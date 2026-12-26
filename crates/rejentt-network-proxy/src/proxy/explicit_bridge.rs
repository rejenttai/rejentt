// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962,
// linux-sandbox/src/proxy_routing.rs (Apache-2.0), explicit plan, host bridge,
// attribution preface, bounded per-listener connections and bidirectional half-close.
// Rejentt uses the existing proxy's owned asynchronous shutdown lifecycle.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener as AsyncListener, TcpStream};
use tokio::task::JoinSet;

fn same_decider(
    left: &Option<Arc<dyn NetworkPolicyDecider>>,
    right: &Option<Arc<dyn NetworkPolicyDecider>>,
) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => Arc::ptr_eq(left, right),
        (None, None) => true,
        _ => false,
    }
}

/// Host-owned plan made from the actual execution-scoped managed proxy.
/// No process environment is returned until every trusted listener is supplied.
#[doc(hidden)]
pub struct PreparedExplicitHostBridge<'owner> {
    env: HashMap<String, String>,
    routes: BTreeMap<String, SocketAddr>,
    scope: Arc<ExecutionScope>,
    pins: Arc<Vec<StdTcpListener>>,
    owner: &'owner NetworkProxyHandle,
}

/// Owns the private-namespace listeners and all accepted connections.
/// Native launch must call shutdown after the command tree is settled.
#[doc(hidden)]
pub struct ExplicitHostBridge<'owner> {
    listeners: ProxyListeners,
    _scope: Arc<ExecutionScope>,
    _pins: Arc<Vec<StdTcpListener>>,
    _owner: &'owner NetworkProxyHandle,
}

impl NetworkProxy {
    /// Stage explicit TCP routing only. The caller must keep the managed proxy
    /// handle alive and prove the OS listener handoff via the trusted native
    /// runner. This method does not select or grant a sandbox policy.
    #[doc(hidden)]
    pub async fn prepare_explicit_host_bridge<'owner>(
        &self,
        owner: &'owner NetworkProxyHandle,
        mut env: HashMap<String, String>,
    ) -> Result<PreparedExplicitHostBridge<'owner>> {
        let parent = owner
            .proxy()
            .context("host bridge requires a running proxy handle")?;
        let local = self.require_local_runtime()?;
        anyhow::ensure!(
            Arc::ptr_eq(
                self.local_runtime
                    .as_ref()
                    .context("missing proxy runtime")?,
                parent
                    .local_runtime
                    .as_ref()
                    .context("missing owner runtime")?
            ) && Arc::ptr_eq(&self.state, &parent.state)
                && self.state.enabled().await?,
            "host bridge requires the same enabled runtime owner"
        );
        let scope = self
            .execution_scope
            .as_ref()
            .context("host bridge requires an execution scope")?;
        anyhow::ensure!(
            self.state
                .for_execution_token(&scope.attribution_token)
                .is_some(),
            "host bridge requires live execution attribution"
        );
        // The pinned local transport has not yet applied attachment-specific
        // policy overrides. Reusing an environment listener must not retain
        // a preceding execution's fallback review callback.
        anyhow::ensure!(
            local.strict_execution_attribution
                && scope.environment_policy.is_none()
                && same_decider(&self.policy_decider, &parent.policy_decider)
                && !local.socks5_udp_enabled,
            "explicit client-only bridge cannot enforce the selected attachment, review or UDP policy"
        );
        // Only the host bridge can hold the attribution token, including when
        // the caller supplied a conflicting case alias.
        env.retain(|key, _| !key.eq_ignore_ascii_case(PROXY_ATTRIBUTION_TOKEN_ENV_KEY));
        let PreparedManagedNetwork {
            env,
            sandbox_context,
        } = self.prepare_for_optional_environment(env, Some(&scope.environment_id))?;
        anyhow::ensure!(
            !env.keys()
                .any(|key| key.eq_ignore_ascii_case(PROXY_ATTRIBUTION_TOKEN_ENV_KEY)),
            "managed proxy attribution mismatch"
        );
        let context = sandbox_context.portable;
        anyhow::ensure!(
            !context.transparent_tcp
                && !context.allow_local_binding
                && context.allow_unix_sockets.is_empty()
                && !context.dangerously_allow_all_unix_sockets,
            "explicit client-only bridge cannot represent the selected native network policy"
        );
        let addrs = self.environment_proxy_addrs(
            local,
            &scope.environment_id,
            EnvironmentProxyClient::SandboxedProcess,
        )?;
        let authorized: BTreeSet<_> = [
            Some(addrs.http_addr),
            local.socks_enabled.then_some(addrs.socks_addr),
        ]
        .into_iter()
        .flatten()
        .collect();
        anyhow::ensure!(
            !authorized.is_empty()
                && authorized
                    .iter()
                    .all(|a| a.ip().is_loopback() && a.port() != 0),
            "managed listener is not exclusively loopback"
        );
        let mut routes = BTreeMap::new();
        for (key, value) in &env {
            if !PROXY_URL_ENV_KEYS
                .iter()
                .any(|known| key.eq_ignore_ascii_case(known))
            {
                continue;
            }
            // Pinned Codex nominates only the exact aliases overwritten by the
            // managed setup. Reject caller-supplied aliases or invalid endpoints.
            anyhow::ensure!(
                PROXY_ENV_KEYS.contains(&key.as_str()),
                "unmanaged proxy environment alias"
            );
            let url = url::Url::parse(value).context("invalid managed proxy endpoint")?;
            let host = url.host_str().context("missing managed proxy host")?;
            let ip: IpAddr = host
                .trim_matches(['[', ']'])
                .parse()
                .context("nonliteral managed proxy host")?;
            let port = url
                .port_or_known_default()
                .context("missing managed proxy port")?;
            let endpoint = SocketAddr::new(ip, port);
            anyhow::ensure!(
                matches!(url.scheme(), "http" | "socks5h")
                    && url.username().is_empty()
                    && url.password().is_none()
                    && authorized.contains(&endpoint)
                    && context.loopback_ports.contains(&port),
                "proxy endpoint outside the exact managed listener set"
            );
            routes.insert(key.clone(), endpoint);
        }
        anyhow::ensure!(
            routes.values().copied().collect::<BTreeSet<_>>() == authorized,
            "managed network has no complete explicit listener plan"
        );
        let pins = {
            let proxies = local
                .environment_proxies
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let route = proxies
                .get(&scope.environment_id)
                .context("managed route disappeared")?;
            anyhow::ensure!(
                route.addrs == addrs && same_decider(&route.policy_decider, &self.policy_decider),
                "managed route identity or review authority changed"
            );
            Arc::clone(&route.binding_pins)
        };
        anyhow::ensure!(
            pins.iter()
                .map(StdTcpListener::local_addr)
                .collect::<io::Result<BTreeSet<_>>>()?
                == authorized,
            "managed listener pins do not match exact endpoints"
        );
        Ok(PreparedExplicitHostBridge {
            env,
            routes,
            scope: Arc::clone(scope),
            pins,
            owner,
        })
    }
}

impl<'owner> PreparedExplicitHostBridge<'owner> {
    /// Deduplicated actual host endpoints; not payload-supplied loopback grants.
    pub fn endpoints(&self) -> BTreeSet<SocketAddr> {
        self.routes.values().copied().collect()
    }

    /// Use only the actual scoped plan's HTTP and SOCKS listeners; no payload
    /// environment is consulted. The qualification requires both protocols.
    #[doc(hidden)]
    pub fn qualification_http_socks_endpoints(&self) -> Result<(SocketAddr, SocketAddr)> {
        let http = *self
            .routes
            .get("HTTP_PROXY")
            .context("missing managed HTTP route")?;
        let socks = *self
            .routes
            .get("ALL_PROXY")
            .context("missing managed SOCKS route")?;
        anyhow::ensure!(
            self.env
                .get("HTTP_PROXY")
                .is_some_and(|value| value.starts_with("http://"))
                && self
                    .env
                    .get("ALL_PROXY")
                    .is_some_and(|value| value.starts_with("socks5h://"))
                && http != socks
                && self.endpoints() == BTreeSet::from([http, socks]),
            "qualification requires distinct HTTP and SOCKS routes"
        );
        Ok((http, socks))
    }

    /// Qualification-only macOS route: Seatbelt shares the host network rather
    /// than receiving a separate netns listener. Bind dedicated host-owned
    /// IPv4 loopback relays here, not from child input, to keep attribution
    /// tokens off the child and separate the actual managed proxy ingress.
    /// This does not prove that Seatbelt restricts protocol/address family or
    /// authenticate an unsandboxed process on the trusted host.
    #[cfg(feature = "macos-host-fixture")]
    #[doc(hidden)]
    pub fn activate_macos_host_loopback_qualification(
        self,
    ) -> Result<(
        HashMap<String, String>,
        ExplicitHostBridge<'owner>,
        [SocketAddr; 2],
    )> {
        let (http, socks) = self.qualification_http_socks_endpoints()?;
        let http_listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let socks_listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addresses = [http_listener.local_addr()?, socks_listener.local_addr()?];
        let (env, bridge) = self.activate(BTreeMap::from([
            (http, http_listener),
            (socks, socks_listener),
        ]))?;
        Ok((env, bridge, addresses))
    }

    /// Consume exactly the authenticated listeners received from the pinned
    /// native runner. The caller is responsible for the OS namespace/image proof;
    /// the proxy does not accept a model-configured or arbitrary environment route.
    pub fn activate(
        mut self,
        received: BTreeMap<SocketAddr, StdTcpListener>,
    ) -> Result<(HashMap<String, String>, ExplicitHostBridge<'owner>)> {
        anyhow::ensure!(
            received.keys().copied().collect::<BTreeSet<_>>() == self.endpoints(),
            "incomplete or foreign explicit listener handoff"
        );
        tokio::runtime::Handle::try_current()
            .context("explicit host bridge requires its runtime")?;
        let mut host_ports = BTreeMap::new();
        let mut inner_ports = BTreeSet::new();
        let mut actual = Vec::new();
        // Validate and transfer all descriptors before starting any relay.
        for (endpoint, listener) in received {
            let addr = listener.local_addr()?;
            anyhow::ensure!(
                addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST)
                    && addr.port() != 0
                    && inner_ports.insert(addr.port()),
                "invalid or duplicate inner loopback listener"
            );
            listener.set_nonblocking(true)?;
            actual.push((endpoint, AsyncListener::from_std(listener)?));
            host_ports.insert(endpoint, addr.port());
        }
        for (key, endpoint) in self.routes {
            let old = self
                .env
                .get_mut(&key)
                .context("managed alias disappeared")?;
            let mut url = url::Url::parse(old)?;
            url.set_host(Some("127.0.0.1"))
                .map_err(|_| anyhow::anyhow!("invalid loopback rewrite"))?;
            url.set_port(Some(host_ports[&endpoint]))
                .map_err(|_| anyhow::anyhow!("invalid loopback port"))?;
            *old = url.to_string().trim_end_matches('/').to_string();
        }
        #[cfg(target_os = "macos")]
        if self
            .env
            .get(PROXY_GIT_SSH_COMMAND_ENV_KEY)
            .is_some_and(|command| is_codex_proxy_git_ssh_command(command))
        {
            // Reuse the pinned platform fallback with the actual relay SOCKS endpoint.
            // Otherwise the generated command would point at the ungranted host ingress.
            let socks = self.env.get("ALL_PROXY").context("missing SOCKS alias")?;
            let endpoint = socks
                .strip_prefix("socks5h://")
                .context("managed Git SSH requires SOCKS")?
                .parse()?;
            let rewritten = codex_proxy_git_ssh_command(endpoint);
            self.env
                .insert(PROXY_GIT_SSH_COMMAND_ENV_KEY.to_owned(), rewritten);
        }
        // Validate and assemble the exact source-derived frame once. Never
        // place it in the process's environment, arguments, or output.
        let mut frame = Vec::new();
        crate::write_attribution_frame(&mut frame, &self.scope.attribution_token)?;
        let frame: Arc<[u8]> = frame.into();
        let mut listeners = ProxyListeners::new();
        for (endpoint, listener) in actual {
            let frame = Arc::clone(&frame);
            listeners.spawn(move |guard| async move {
                let mut workers = JoinSet::new();
                loop {
                    tokio::select! {
                        biased;
                        _ = guard.cancelled() => break,
                        _ = workers.join_next(), if !workers.is_empty() => {},
                        accepted = listener.accept() => {
                            let (mut client, _) = match accepted {
                                Ok(client) => client,
                                Err(err) if matches!(err.raw_os_error(), Some(libc::EMFILE) | Some(libc::ENFILE)) => {
                                    tokio::time::sleep(Duration::from_millis(100)).await;
                                    continue;
                                }
                                Err(err) => return Err(err.into()),
                            };
                            // Pinned explicit routing drops surplus connections
                            // before allocating an upstream socket.
                            if workers.len() >= 128 {
                                continue;
                            }
                            let guard = guard.clone();
                            let frame = Arc::clone(&frame);
                            workers.spawn(async move {
                                tokio::select! {
                                    biased;
                                    _ = guard.cancelled() => {},
                                    _ = async {
                                        let mut upstream = TcpStream::connect(endpoint).await?;
                                        upstream.write_all(&frame).await?;
                                        tokio::io::copy_bidirectional(&mut upstream, &mut client).await?;
                                        Ok::<(), io::Error>(())
                                    } => {},
                                }
                            });
                        }
                    }
                }
                workers.shutdown().await;
                Ok(())
            });
        }
        Ok((
            self.env,
            ExplicitHostBridge {
                listeners,
                _scope: self.scope,
                _pins: self.pins,
                _owner: self.owner,
            },
        ))
    }
}

impl ExplicitHostBridge<'_> {
    /// Drain cancellation and accepted connection tasks under the same owner.
    pub async fn shutdown(self) {
        self.listeners.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::network_proxy_state_for_policy;
    use crate::{NetworkMode, NetworkProxyConfig};
    use tokio::io::AsyncReadExt;

    async fn managed_proxy() -> Result<(NetworkProxy, NetworkProxyHandle)> {
        managed_proxy_with_udp(false).await
    }

    async fn managed_proxy_with_udp(
        enable_socks5_udp: bool,
    ) -> Result<(NetworkProxy, NetworkProxyHandle)> {
        let mut config = NetworkProxyConfig {
            enabled: true,
            mode: NetworkMode::Full,
            enable_socks5_udp,
            allow_upstream_proxy: false,
            ..Default::default()
        };
        config.set_allowed_domains(vec!["127.0.0.1".to_owned()]);
        config.set_denied_domains(vec!["127.0.0.2".to_owned()]);
        let proxy = NetworkProxy::builder()
            .state(Arc::new(network_proxy_state_for_policy(config)))
            .managed_proxy_routing(ManagedProxyRouting::DedicatedListeners)
            .require_execution_attribution()
            .build()
            .await?;
        let handle = proxy.run().await?;
        let scope = proxy.for_execution(
            "bridge-test",
            "bridge-exec",
            "host-only-test-token".to_owned(),
            None,
            None,
        )?;
        Ok((scope, handle))
    }

    #[tokio::test]
    async fn host_bridge_forwards_attributed_http_socks_and_drains() -> Result<()> {
        let origin = AsyncListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let origin_port = origin.local_addr()?.port();
        let origin_task = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await?;
            let mut request = Vec::new();
            loop {
                anyhow::ensure!(request.len() < 8192, "HTTP fixture header too large");
                request.push(stream.read_u8().await?);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            assert!(request.starts_with(b"GET /"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await?;
            stream.flush().await?;
            stream.shutdown().await?;
            drop(stream);
            let (mut stream, _) = origin.accept().await?;
            let mut payload = [0; 4];
            stream.read_exact(&mut payload).await?;
            assert_eq!(&payload, b"ping");
            stream.write_all(b"pong").await?;
            stream.flush().await?;
            stream.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        });
        let (proxy, handle) = managed_proxy().await?;
        let plan = proxy
            .prepare_explicit_host_bridge(
                &handle,
                HashMap::from([
                    ("HTTP_PROXY".to_owned(), "http://192.0.2.1:9".to_owned()),
                    (
                        "rejentt_network_proxy_attribution".to_owned(),
                        "foreign-token".to_owned(),
                    ),
                ]),
            )
            .await?;
        assert_eq!(plan.endpoints().len(), 2);
        let received = plan
            .endpoints()
            .into_iter()
            .map(|endpoint| Ok((endpoint, StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0))?)))
            .collect::<io::Result<BTreeMap<_, _>>>()?;
        let (env, bridge) = plan.activate(received)?;
        assert!(
            !env.keys()
                .any(|key| key.eq_ignore_ascii_case(PROXY_ATTRIBUTION_TOKEN_ENV_KEY))
        );
        assert!(
            !env.values()
                .any(|value| value.contains("host-only-test-token")
                    || value.contains("foreign-token"))
        );
        let http: SocketAddr = env["HTTP_PROXY"].trim_start_matches("http://").parse()?;
        let socks: SocketAddr = env["ALL_PROXY"].trim_start_matches("socks5h://").parse()?;
        assert_eq!(env["https_proxy"], env["HTTP_PROXY"]);
        assert_ne!(http, socks);
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = TcpStream::connect(http).await?;
            stream.write_all(format!(
                "GET http://127.0.0.1:{origin_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
            ).as_bytes()).await?;
            let mut response = String::new();
            stream.read_to_string(&mut response).await?;
            assert_eq!(response.split_whitespace().nth(1), Some("200"));
            assert!(response.ends_with("ok"));
            let mut stream = TcpStream::connect(http).await?;
            stream.write_all(b"GET http://127.0.0.2:9/ HTTP/1.1\r\nHost: 127.0.0.2:9\r\nConnection: close\r\n\r\n").await?;
            let mut response = String::new();
            stream.read_to_string(&mut response).await?;
            assert_eq!(response.split_whitespace().nth(1), Some("403"));

            // Actual SOCKS transport carries application bytes to the allowed origin.
            let mut allowed = TcpStream::connect(socks).await?;
            allowed.write_all(&[5, 1, 0]).await?;
            let mut greeting = [0u8; 2];
            allowed.read_exact(&mut greeting).await?;
            assert_eq!(greeting, [5, 0]);
            let mut command = vec![5, 1, 0, 1, 127, 0, 0, 1];
            command.extend_from_slice(&origin_port.to_be_bytes());
            allowed.write_all(&command).await?;
            let mut head = [0u8; 4];
            allowed.read_exact(&mut head).await?;
            assert_eq!(head[1], 0);
            let address_len = match head[3] { 1 => 4, 4 => 16, other => panic!("unexpected SOCKS address type {other}") };
            let mut rest = vec![0; address_len + 2];
            allowed.read_exact(&mut rest).await?;
            allowed.write_all(b"ping").await?;
            let mut reply = [0u8; 4];
            allowed.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"pong");

            // Actual SOCKS listener rejects the same explicit denial.
            let mut stream = TcpStream::connect(socks).await?;
            stream.write_all(&[5, 1, 0]).await?;
            let mut greeting = [0u8; 2];
            stream.read_exact(&mut greeting).await?;
            assert_eq!(greeting, [5, 0]);
            stream.write_all(&[5, 1, 0, 1, 127, 0, 0, 2, 0, 9]).await?;
            let mut reply = [0u8; 4];
            stream.read_exact(&mut reply).await?;
            assert_ne!(reply[1], 0);
            Ok::<(), anyhow::Error>(())
        }).await??;
        origin_task.await??;
        let blocked = proxy.state.blocked_snapshot().await?;
        assert!(
            blocked
                .iter()
                .filter(|entry| entry.host == "127.0.0.2")
                .count()
                >= 2
        );
        assert!(
            blocked
                .iter()
                .filter(|entry| entry.host == "127.0.0.2")
                .all(|entry| entry.execution_id.as_deref() == Some("bridge-exec"))
        );

        // Retain a live half-open connection while draining the bridge.
        let mut stalled = TcpStream::connect(socks).await?;
        stalled.write_all(&[5, 1, 0]).await?;
        let mut greeting = [0; 2];
        stalled.read_exact(&mut greeting).await?;
        assert_eq!(greeting, [5, 0]);
        tokio::time::timeout(Duration::from_secs(5), bridge.shutdown()).await?;
        let mut end = [0u8; 1];
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(3), stalled.read(&mut end)).await?,
            Ok(0) | Err(_)
        ));
        assert!(TcpStream::connect(http).await.is_err());
        assert!(TcpStream::connect(socks).await.is_err());
        drop(proxy);
        handle.shutdown().await?;
        Ok(())
    }

    // Exercise the pinned proxy's explicit local-literal allowlist *and* managed
    // review precedence. This is host-loopback wire evidence, not evidence of
    // native sandbox isolation or the Product TaskSession controller: the latter
    // currently rejects requirements-only review_domains in its qualification
    // policy. No local-binding relaxation, synthetic DNS or substitute dial.
    #[tokio::test]
    async fn host_bridge_requires_fresh_decisions_before_real_http_and_socks_forwarding()
    -> Result<()> {
        use crate::{NetworkDecision, NetworkPolicyRequest, NetworkProtocol};
        use tokio::sync::{mpsc, oneshot};

        let origin = AsyncListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let origin_port = origin.local_addr()?.port();
        let (decisions, mut prompts) = mpsc::channel(1);
        let mut config = NetworkProxyConfig {
            enabled: true,
            mode: NetworkMode::Full,
            allow_local_binding: Some(false),
            allow_upstream_proxy: false,
            enable_socks5_udp: false,
            review_domains: vec!["127.0.0.1".into()],
            ..Default::default()
        };
        // Existing explicit controller allow is the only local-literal
        // exception; the independent review selector means it still prompts.
        config.set_allowed_domains(vec!["127.0.0.1".into()]);
        config.set_denied_domains(vec!["127.0.0.3".into()]);
        let proxy = NetworkProxy::builder()
            .state(Arc::new(network_proxy_state_for_policy(config)))
            .policy_decider(move |request: NetworkPolicyRequest| {
                let decisions = decisions.clone();
                async move {
                    let (reply, answer) = oneshot::channel();
                    if decisions.try_send((request, reply)).is_err() {
                        return NetworkDecision::deny("test_owner_unavailable");
                    }
                    answer
                        .await
                        .unwrap_or_else(|_| NetworkDecision::deny("test_owner_dropped"))
                }
            })
            .managed_proxy_routing(ManagedProxyRouting::DedicatedListeners)
            .require_execution_attribution()
            .build()
            .await?;
        let owner = proxy.run().await?;
        let scoped = proxy.for_execution(
            "dynamic-wire-env",
            "dynamic-wire-exec",
            "host-only-dynamic-wire-token".to_owned(),
            None,
            None,
        )?;
        let plan = scoped
            .prepare_explicit_host_bridge(&owner, HashMap::new())
            .await?;
        let received = plan
            .endpoints()
            .into_iter()
            .map(|endpoint| Ok((endpoint, StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0))?)))
            .collect::<io::Result<BTreeMap<_, _>>>()?;
        let (env, bridge) = plan.activate(received)?;
        let http: SocketAddr = env["HTTP_PROXY"].trim_start_matches("http://").parse()?;
        let socks: SocketAddr = env["ALL_PROXY"].trim_start_matches("socks5h://").parse()?;
        assert!(!env.contains_key(PROXY_ATTRIBUTION_TOKEN_ENV_KEY));

        async fn http_request(addr: SocketAddr, host: &str, port: u16) -> Result<String> {
            let mut stream = TcpStream::connect(addr).await?;
            stream.write_all(format!(
                "GET http://{host}:{port}/qualified HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
            ).as_bytes()).await?;
            let mut response = String::new();
            stream.read_to_string(&mut response).await?;
            Ok(response)
        }
        async fn socks_request(addr: SocketAddr, port: u16, approved: bool) -> Result<()> {
            let mut stream = TcpStream::connect(addr).await?;
            stream.write_all(&[5, 1, 0]).await?;
            let mut greeting = [0; 2];
            stream.read_exact(&mut greeting).await?;
            assert_eq!(greeting, [5, 0]);
            let mut command = vec![5, 1, 0, 1, 127, 0, 0, 1];
            command.extend_from_slice(&port.to_be_bytes());
            stream.write_all(&command).await?;
            let mut head = [0; 4];
            stream.read_exact(&mut head).await?;
            if !approved {
                assert_ne!(head[1], 0, "denied SOCKS request was accepted");
                return Ok(());
            }
            assert_eq!(head[1], 0, "approved SOCKS request was denied");
            let address_len = match head[3] {
                1 => 4,
                4 => 16,
                other => panic!("unexpected SOCKS address type {other}"),
            };
            let mut rest = vec![0; address_len + 2];
            stream.read_exact(&mut rest).await?;
            stream.write_all(b"ping").await?;
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"pong");
            Ok(())
        }

        tokio::time::timeout(Duration::from_secs(10), async {
            // Neither the other loopback literal nor the explicit denial may
            // request host approval. They must never reach a socket.
            for host in ["127.0.0.2", "127.0.0.3"] {
                let response = http_request(http, host, origin_port).await?;
                assert_eq!(response.split_whitespace().nth(1), Some("403"));
                assert!(prompts.try_recv().is_err());
            }

            // A grant is per request, not a cached domain-wide permission.
            for (protocol, approved) in [
                (NetworkProtocol::Http, false),
                (NetworkProtocol::Http, true),
                (NetworkProtocol::Http, false),
                (NetworkProtocol::Socks5Tcp, false),
                (NetworkProtocol::Socks5Tcp, true),
                (NetworkProtocol::Socks5Tcp, false),
            ] {
                let client = tokio::spawn(async move {
                    if protocol == NetworkProtocol::Http {
                        let response = http_request(http, "127.0.0.1", origin_port).await?;
                        assert_eq!(
                            response.split_whitespace().nth(1),
                            Some(if approved { "200" } else { "403" })
                        );
                        if approved {
                            assert!(response.ends_with("ok"));
                        }
                        Ok(())
                    } else {
                        socks_request(socks, origin_port, approved).await
                    }
                });
                let (request, reply) = prompts.recv().await.context("missing host review")?;
                assert_eq!(request.protocol, protocol);
                assert_eq!(request.host, "127.0.0.1");
                assert_eq!(request.port, origin_port);
                assert_eq!(request.environment_id.as_deref(), Some("dynamic-wire-env"));
                assert_eq!(request.execution_id.as_deref(), Some("dynamic-wire-exec"));
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), origin.accept())
                        .await
                        .is_err(),
                    "origin contacted before approval"
                );
                assert!(
                    reply
                        .send(if approved {
                            NetworkDecision::Allow
                        } else {
                            NetworkDecision::deny("test_owner_denied")
                        })
                        .is_ok()
                );

                if approved {
                    let (mut peer, _) = origin.accept().await?;
                    if protocol == NetworkProtocol::Http {
                        let mut request = Vec::new();
                        while !request.ends_with(b"\r\n\r\n") {
                            anyhow::ensure!(request.len() < 8192, "fixture HTTP header too large");
                            request.push(peer.read_u8().await?);
                        }
                        assert!(request.starts_with(b"GET /qualified HTTP/1.1\r\n"));
                        peer.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await?;
                    } else {
                        let mut payload = [0; 4];
                        peer.read_exact(&mut payload).await?;
                        assert_eq!(&payload, b"ping");
                        peer.write_all(b"pong").await?;
                    }
                    peer.flush().await?;
                    peer.shutdown().await?;
                    drop(peer);
                }
                client.await??;
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), origin.accept())
                        .await
                        .is_err(),
                    "unexpected additional origin connection"
                );
                assert!(prompts.try_recv().is_err());
            }
            Ok::<(), anyhow::Error>(())
        })
        .await??;
        bridge.shutdown().await;
        assert!(TcpStream::connect(http).await.is_err());
        assert!(TcpStream::connect(socks).await.is_err());
        drop(scoped);
        owner.shutdown().await?;
        Ok(())
    }

    #[cfg(feature = "macos-host-fixture")]
    #[tokio::test]
    async fn macos_qualification_allocates_scoped_host_relays_and_drains() -> Result<()> {
        let (proxy, owner) = managed_proxy().await?;
        let plan = proxy
            .prepare_explicit_host_bridge(&owner, HashMap::new())
            .await?;
        let upstream = plan.endpoints();
        let (env, bridge, addresses) = plan.activate_macos_host_loopback_qualification()?;
        assert_ne!(addresses[0], addresses[1]);
        assert!(addresses.iter().all(|address| !upstream.contains(address)));
        assert_eq!(env["HTTP_PROXY"], format!("http://{}", addresses[0]));
        assert_eq!(env["ALL_PROXY"], format!("socks5h://{}", addresses[1]));
        assert_eq!(env["NO_PROXY"], "");
        assert!(!env.contains_key(PROXY_ATTRIBUTION_TOKEN_ENV_KEY));
        #[cfg(target_os = "macos")]
        assert_eq!(
            env[PROXY_GIT_SSH_COMMAND_ENV_KEY],
            codex_proxy_git_ssh_command(addresses[1])
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = TcpStream::connect(addresses[0]).await?;
            stream.write_all(b"GET http://127.0.0.2:9/ HTTP/1.1\r\nHost: 127.0.0.2:9\r\nConnection: close\r\n\r\n").await?;
            let mut response = String::new();
            stream.read_to_string(&mut response).await?;
            assert_eq!(response.split_whitespace().nth(1), Some("403"));
            let blocked = proxy.state.blocked_snapshot().await?;
            assert!(blocked.iter().any(|entry| entry.host == "127.0.0.2" &&
                entry.execution_id.as_deref() == Some("bridge-exec")));
            Ok::<(), anyhow::Error>(())
        }).await??;
        bridge.shutdown().await;
        for address in addresses {
            assert!(TcpStream::connect(address).await.is_err());
        }
        drop(proxy);
        owner.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn strict_host_endpoints_refuse_unframed_foreign_and_revoked_tokens() -> Result<()> {
        let origin = AsyncListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let origin_port = origin.local_addr()?.port();
        let (proxy, owner) = managed_proxy().await?;
        let parent = owner.proxy().context("running owner")?;
        let foreign = parent.for_execution(
            "foreign-env",
            "foreign-exec",
            "foreign-token".into(),
            None,
            None,
        )?;
        let same_env = parent.for_execution(
            "bridge-test",
            "other-exec",
            "same-env-token".into(),
            None,
            None,
        )?;
        let plan = proxy
            .prepare_explicit_host_bridge(
                &owner,
                HashMap::from([(
                    "REJENTT_NETWORK_PROXY_ATTRIBUTION".into(),
                    "must-be-removed".into(),
                )]),
            )
            .await?;
        let (http, socks) = plan.qualification_http_socks_endpoints()?;
        let local = parent.local_runtime().context("local runtime")?;
        let base = (local.http_addr(), local.socks_addr());
        // No raw execution credential is returned by strict ordinary preparation either.
        let prepared = proxy.prepare_for_optional_environment(
            HashMap::from([(
                "rejentt_network_proxy_attribution".into(),
                "must-be-removed".into(),
            )]),
            Some("bridge-test"),
        )?;
        assert!(
            !prepared
                .env
                .keys()
                .any(|key| key.eq_ignore_ascii_case(PROXY_ATTRIBUTION_TOKEN_ENV_KEY))
        );
        assert!(
            same_env
                .prepare_explicit_host_bridge(&owner, HashMap::new())
                .await
                .is_err()
        );

        let request = format!(
            "GET http://127.0.0.1:{origin_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        async fn refused(addr: SocketAddr, token: Option<&str>, payload: &[u8]) -> Result<()> {
            let mut stream = TcpStream::connect(addr).await?;
            let mut data = Vec::new();
            if let Some(token) = token {
                crate::write_attribution_frame(&mut data, token)?;
            }
            data.extend_from_slice(payload);
            if let Err(error) = stream.write_all(&data).await {
                assert!(matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionAborted
                ));
                return Ok(());
            }
            let mut result = [0; 1];
            assert!(
                matches!(
                    tokio::time::timeout(Duration::from_secs(4), stream.read(&mut result)).await?,
                    Ok(0) | Err(_)
                ),
                "unattributed listener returned protocol bytes"
            );
            Ok(())
        }
        let mut socks_request = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1];
        socks_request.extend_from_slice(&origin_port.to_be_bytes());
        for token in [
            None,
            Some("foreign-token"),
            Some("same-env-token"),
            Some("unregistered"),
        ] {
            refused(http, token, request.as_bytes()).await?;
            refused(socks, token, &socks_request).await?;
        }
        // Unscoped base endpoints are not an alternate ingress, even for a live token.
        refused(base.0, Some("host-only-test-token"), request.as_bytes()).await?;
        refused(base.1, Some("host-only-test-token"), &socks_request).await?;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), origin.accept())
                .await
                .is_err()
        );
        assert!(
            proxy.state.blocked_snapshot().await?.is_empty(),
            "invalid attribution reached policy"
        );
        // A correctly framed SOCKS connection can exchange application bytes,
        // but the live accepted service must stop when the scope is dropped.
        let mut active = TcpStream::connect(socks).await?;
        let mut frame = Vec::new();
        crate::write_attribution_frame(&mut frame, "host-only-test-token")?;
        active.write_all(&frame).await?;
        active.write_all(&[5, 1, 0]).await?;
        let mut greeting = [0; 2];
        tokio::time::timeout(Duration::from_secs(4), active.read_exact(&mut greeting)).await??;
        assert_eq!(greeting, [5, 0]);
        active.write_all(&socks_request[3..]).await?;
        let (mut peer, _) = tokio::time::timeout(Duration::from_secs(4), origin.accept()).await??;
        let mut reply = [0; 4];
        tokio::time::timeout(Duration::from_secs(4), active.read_exact(&mut reply)).await??;
        assert_eq!(reply[1], 0);
        let n = match reply[3] {
            1 => 4,
            4 => 16,
            other => panic!("unexpected SOCKS address {other}"),
        };
        let mut rest = vec![0; n + 2];
        active.read_exact(&mut rest).await?;
        active.write_all(b"ping").await?;
        let mut data = [0; 4];
        tokio::time::timeout(Duration::from_secs(4), peer.read_exact(&mut data)).await??;
        assert_eq!(&data, b"ping");
        peer.write_all(b"pong").await?;
        tokio::time::timeout(Duration::from_secs(4), active.read_exact(&mut data)).await??;
        assert_eq!(&data, b"pong");
        drop(plan);
        drop(proxy);
        let mut after = [0; 1];
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(4), active.read(&mut after)).await?,
            Ok(0) | Err(_)
        ));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(4), peer.read(&mut after)).await?,
            Ok(0) | Err(_)
        ));

        assert!(
            parent
                .state
                .for_execution_token("host-only-test-token")
                .is_none()
        );
        refused(http, Some("host-only-test-token"), request.as_bytes()).await?;
        refused(socks, Some("host-only-test-token"), &socks_request).await?;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), origin.accept())
                .await
                .is_err()
        );
        drop(foreign);
        drop(same_env);
        owner.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn strict_http_connect_tunnel_revokes_both_peers_with_owner_live() -> Result<()> {
        let origin = AsyncListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = origin.local_addr()?.port();
        let (proxy, owner) = managed_proxy().await?;
        let parent = owner.proxy().context("running owner")?;
        let plan = proxy
            .prepare_explicit_host_bridge(&owner, HashMap::new())
            .await?;
        let (http, _) = plan.qualification_http_socks_endpoints()?;
        let (mut client, mut peer) = tokio::time::timeout(Duration::from_secs(5), async {
            let mut client = TcpStream::connect(http).await?;
            let mut frame = Vec::new();
            crate::write_attribution_frame(&mut frame, "host-only-test-token")?;
            client.write_all(&frame).await?;
            client
                .write_all(
                    format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                        .as_bytes(),
                )
                .await?;
            let mut response = Vec::new();
            loop {
                anyhow::ensure!(response.len() < 8192, "CONNECT response header too large");
                response.push(client.read_u8().await?);
                if response.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            anyhow::ensure!(
                response.split(|b| *b == b' ').nth(1) == Some(b"200"),
                "CONNECT did not succeed"
            );
            let (mut peer, _) = origin.accept().await?;
            let mut data = [0; 4];
            client.write_all(b"ping").await?;
            peer.read_exact(&mut data).await?;
            assert_eq!(&data, b"ping");
            peer.write_all(b"pong").await?;
            client.read_exact(&mut data).await?;
            assert_eq!(&data, b"pong");
            Ok::<_, anyhow::Error>((client, peer))
        })
        .await??;
        // Rama's CONNECT upgrade is deliberately detached from the parent HTTP
        // future. Both sockets must close by scope revocation alone, not by
        // stopping the listener owner or the Tokio runtime.
        drop(plan);
        drop(proxy);
        assert!(
            parent
                .state
                .for_execution_token("host-only-test-token")
                .is_none()
        );
        let mut end = [0; 1];
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(4), client.read(&mut end)).await?,
            Ok(0) | Err(_)
        ));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(4), peer.read(&mut end)).await?,
            Ok(0) | Err(_)
        ));
        assert!(
            TcpStream::connect(http).await.is_ok(),
            "owner did not remain live through scope revocation"
        );
        owner.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn host_bridge_rejects_unowned_alias_and_incomplete_listener_set() -> Result<()> {
        let (proxy, handle) = managed_proxy().await?;
        assert!(
            proxy
                .prepare_explicit_host_bridge(
                    &handle,
                    HashMap::from([("Http_Proxy".to_owned(), "http://127.0.0.1:1".to_owned())])
                )
                .await
                .is_err()
        );
        let plan = proxy
            .prepare_explicit_host_bridge(&handle, HashMap::new())
            .await?;
        assert!(plan.activate(BTreeMap::new()).is_err());
        let plan = proxy
            .prepare_explicit_host_bridge(&handle, HashMap::new())
            .await?;
        let mut foreign = plan.endpoints();
        foreign.insert("127.0.0.1:0".parse()?);
        let received = foreign
            .into_iter()
            .map(|endpoint| Ok((endpoint, StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0))?)))
            .collect::<io::Result<BTreeMap<_, _>>>()?;
        assert!(plan.activate(received).is_err());
        let (foreign_proxy, foreign_handle) = managed_proxy().await?;
        assert!(
            proxy
                .prepare_explicit_host_bridge(&foreign_handle, HashMap::new())
                .await
                .is_err()
        );
        drop(foreign_proxy);
        foreign_handle.shutdown().await?;
        drop(proxy);
        handle.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn host_bridge_refuses_unapplied_attachment_and_cached_review_policy() -> Result<()> {
        let (proxy, handle) = managed_proxy().await?;
        let parent = handle.proxy().context("running owner required")?;
        let scoped = parent.for_execution(
            "bridge-test",
            "second",
            "second-token".to_owned(),
            Some(crate::EnvironmentNetworkPolicy {
                requires_proxy: true,
                transparent_tcp: false,
                domains: None,
                review_domains: Vec::new(),
                unix_sockets: None,
                allow_upstream_proxy: false,
                dangerously_allow_all_unix_sockets: false,
                allow_local_binding: Some(false),
                managed_allowed_domains_only: true,
            }),
            None,
        )?;
        assert!(
            scoped
                .prepare_explicit_host_bridge(&handle, HashMap::new())
                .await
                .is_err()
        );
        drop(scoped);
        let callback: Arc<dyn NetworkPolicyDecider> =
            Arc::new(|_request: crate::NetworkPolicyRequest| async {
                crate::NetworkDecision::deny("test callback")
            });
        let scoped = parent.for_execution(
            "bridge-test",
            "third",
            "third-token".to_owned(),
            None,
            Some(callback),
        )?;
        assert!(
            scoped
                .prepare_explicit_host_bridge(&handle, HashMap::new())
                .await
                .is_err()
        );
        // The ordinary local preparation route can predate a host bridge. It
        // must not let an old callback become the new execution's authority.
        assert!(
            scoped
                .prepare_for_optional_environment(HashMap::new(), Some("bridge-test"))
                .is_err()
        );
        drop(scoped);
        // Rejected preparation must not poison the owner's route.
        let plan = proxy
            .prepare_explicit_host_bridge(&handle, HashMap::new())
            .await?;
        drop(plan);
        drop(proxy);
        handle.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn host_bridge_refuses_enabled_socks_udp_policy() -> Result<()> {
        let (proxy, owner) = managed_proxy_with_udp(true).await?;
        assert!(
            proxy
                .prepare_explicit_host_bridge(&owner, HashMap::new())
                .await
                .is_err()
        );
        drop(proxy);
        owner.shutdown().await?;
        Ok(())
    }
}
