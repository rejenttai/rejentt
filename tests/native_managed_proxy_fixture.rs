//! Strict native Linux managed HTTP/SOCKS qualification. It uses the actual
//! attributed transport and existing general native launcher, not a runtime
//! permission selector. Run only on a suitable authorized native runner.

#![cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]

use rejentt_network_proxy::{
    compile_saved_domain_policy, ManagedProxyRouting, NetworkMode, NetworkProxy,
    NetworkProxyAuditMetadata, NetworkProxyConfig, NetworkProxyConstraints, NetworkProxyState,
    Platform, PROXY_ATTRIBUTION_TOKEN_ENV_KEY,
};
use rejentt_sandbox::{
    build_linux_managed_proxy_fixture, LinuxExecCommandSpec, LinuxExecFilesystemAccess,
    LinuxExecNetworkAccess,
};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::FromRawFd;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn status_pipe() -> (File, File) {
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) }
}

struct ChildGuard(Option<Child>);
impl ChildGuard {
    async fn finish(mut self) -> io::Result<Output> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let child = self.0.as_mut().expect("owned child");
            if child.try_wait()?.is_some() {
                return self.0.take().expect("owned child").wait_with_output();
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "native managed payload timed out",
                ));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn managed_fixture_rejects_direct_runner_and_untrusted_count() {
    use std::os::unix::fs::MetadataExt;
    let runner = env!("CARGO_BIN_EXE_rejentt-sandbox-runner");
    let ns = std::fs::metadata("/proc/self/ns/net").unwrap();
    let image = std::fs::metadata(runner).unwrap();
    for count in ["1", "2", "3", "02"] {
        let output = Command::new(runner)
            .env_clear()
            .args([
                "--rejentt-managed-proxy-inner-fixture-v1",
                &format!("{}:{}", ns.dev(), ns.ino()),
                &format!("{}:{}", image.dev(), image.ino()),
                "read-only",
                count,
                "--",
                "/bin/echo",
                "INVALID_PAYLOAD",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(125));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("refused before payload"));
    }
}

#[test]
#[ignore = "requires a suitable authorized native Linux runner; unavailable is a failure"]
fn native_managed_http_socks_routes_enforce_policy_and_attribution() {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(qualify(true))
        .expect("strict managed native qualification");
}

#[test]
fn host_transport_exercises_saved_rules_without_native_namespace_claim() {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(qualify(false))
        .expect("host-only evaluator to actual managed HTTP/SOCKS transport");
}

fn compile_fixture_policy() -> Result<NetworkProxyConfig, Box<dyn std::error::Error>> {
    use rejentt_execpolicy::{ConfiguredDomainDecision, PolicyParser};
    let mut parser = PolicyParser::new();
    parser.parse(
        "native-managed.rules",
        r#"
network_rule(host = "127.0.0.1", protocol = "http", decision = "allow")
network_rule(host = "127.0.0.2", protocol = "socks5_tcp", decision = "deny")
network_rule(host = "127.0.0.3", protocol = "https", decision = "allow")
network_rule(host = "127.0.0.4", protocol = "http", decision = "prompt")
"#,
    )?;
    let policy = parser.build();
    policy.validate_compiled_network_domains()?;
    let evaluator = policy.compile_network_domain_policy()?;
    for (host, expected) in [
        ("127.0.0.1", ConfiguredDomainDecision::ConfiguredAllow),
        ("127.0.0.2", ConfiguredDomainDecision::ExplicitDeny),
        ("127.0.0.3", ConfiguredDomainDecision::ConfiguredAllow),
        ("127.0.0.4", ConfiguredDomainDecision::NotAllowed),
    ] {
        assert_eq!(evaluator.configured_host_decision(host), expected);
    }
    let (allowed, denied) = policy.compiled_network_domains();
    let mut base = NetworkProxyConfig {
        enabled: true, // separately authorized fixture proxy, not a saved-rule grant
        mode: NetworkMode::Full,
        enable_socks5: true,
        enable_socks5_udp: false,
        allow_upstream_proxy: false,
        ..Default::default()
    };
    base.set_denied_domains(vec!["127.0.0.3".into()]);
    Ok(compile_saved_domain_policy(
        base,
        &NetworkProxyConstraints::default(),
        allowed,
        &denied,
        Platform::native(),
    )?)
}

#[test]
fn managed_fixture_compiles_saved_rules_and_preserves_controller_denial() {
    let config = compile_fixture_policy().unwrap();
    let allowed = config.allowed_domains().unwrap_or_default();
    let denied = config.denied_domains().unwrap_or_default();
    assert_eq!(allowed, vec!["127.0.0.1"]);
    assert!(denied.contains(&"127.0.0.2".into()));
    assert!(denied.contains(&"127.0.0.3".into()));
    assert!(!allowed.contains(&"127.0.0.4".into()));
}

async fn qualify(native: bool) -> TestResult {
    let workspace = tempfile::tempdir()?;
    // Actual allowed and explicitly denied origins, including a bound denial canary.
    let origin = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let origin_port = origin.local_addr()?.port();
    let denied = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), 0))?;
    let denied_port = denied.local_addr()?.port();
    let controller_denied = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 3), 0))?;
    let controller_port = controller_denied.local_addr()?.port();
    let prompted = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 4), 0))?;
    let prompted_port = prompted.local_addr()?.port();
    let negative = (0..3)
        .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
        .collect::<io::Result<Vec<_>>>()?;
    let negative_ports = negative
        .iter()
        .map(|listener| listener.local_addr().map(|addr| addr.port()))
        .collect::<io::Result<Vec<_>>>()?;

    let config = compile_fixture_policy()?;
    let state = Arc::new(NetworkProxyState::from_executor_policy(
        config,
        NetworkProxyConstraints::default(),
        Platform::native(),
        NetworkProxyAuditMetadata::default(),
    )?);
    let proxy = NetworkProxy::builder()
        .state(Arc::clone(&state))
        .managed_proxy_routing(ManagedProxyRouting::DedicatedListeners)
        .require_execution_attribution()
        .build()
        .await?;
    let owner = proxy.run().await?;
    let token = uuid::Uuid::new_v4().to_string();
    let execution = proxy.for_execution(
        "native-managed-fixture",
        "native-managed-exec",
        token.clone(),
        None,
        None,
    )?;
    let plan = execution
        .prepare_explicit_host_bridge(&owner, HashMap::new())
        .await?;
    let (http_endpoint, socks_endpoint) = plan.qualification_http_socks_endpoints()?;

    let transport_script = r#"
import errno, os, socket, struct, sys, urllib.parse
origin, denied, controller, prompted = (int(v) for v in sys.argv[1:5])
http = urllib.parse.urlparse(os.environ["HTTP_PROXY"])
socks = urllib.parse.urlparse(os.environ["ALL_PROXY"])
assert http.scheme == "http" and socks.scheme == "socks5h"
assert http.hostname == socks.hostname == "127.0.0.1" and http.port != socks.port
assert os.environ["http_proxy"] == os.environ["HTTPS_PROXY"] == os.environ["HTTP_PROXY"]
assert os.environ["all_proxy"] == os.environ["ALL_PROXY"]
assert os.environ["NO_PROXY"] == ""
assert not any("attribution" in key.lower() for key in os.environ)
def exact(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size-len(data))
        assert chunk, "incomplete SOCKS reply"
        data += chunk
    return data
def http_request(address, port):
    with socket.create_connection((http.hostname,http.port),timeout=4) as conn:
        conn.sendall(f"GET http://{address}:{port}/ HTTP/1.1\r\nHost: {address}:{port}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk: break
            data += chunk
        return data
allowed = http_request("127.0.0.1",origin)
assert allowed.split()[1] == b"200" and allowed.endswith(b"ok")
negative_rules = [("127.0.0.2",denied),("127.0.0.3",controller),("127.0.0.4",prompted)]
for address, port in negative_rules:
    assert http_request(address,port).split()[1] == b"403"
def socks_request(address,port,allow):
    with socket.create_connection((socks.hostname,socks.port),timeout=4) as conn:
        conn.sendall(bytes([5,1,0]))
        assert exact(conn,2) == bytes([5,0])
        conn.sendall(bytes([5,1,0,1])+socket.inet_aton(address)+struct.pack("!H",port))
        reply = exact(conn,4)
        if not allow:
            assert reply[1] != 0
            return
        assert reply[1] == 0
        exact(conn,{1:4,4:16}[reply[3]]+2)
        conn.sendall(b"ping")
        assert exact(conn,4) == b"pong"
socks_request("127.0.0.1",origin,True)
for address, port in negative_rules:
    socks_request(address,port,False)
"#;
    let native_script = r#"
direct = next(int(v) for v in sys.argv[5:] if int(v) not in [http.port,socks.port])
try:
    socket.create_connection(("127.0.0.1",direct),timeout=1)
    raise AssertionError("direct host negative listener reachable")
except OSError:
    pass
try:
    socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    raise AssertionError("standalone AF_UNIX allowed")
except OSError as e:
    assert e.errno == errno.EPERM
for fd in (200,203,206,208,209,211):
    try:
        os.fstat(fd)
        raise AssertionError("bootstrap FD survived exec")
    except OSError as e:
        assert e.errno == errno.EBADF
try:
    open("/workspace/should-not-exist","w")
    raise AssertionError("read-only workspace was writable")
except OSError:
    pass
"#;
    let script = [
        transport_script,
        if native { native_script } else { "" },
        r#"print(f"MANAGED_PROXY_OK {http.port} {socks.port}",flush=True)"#,
    ]
    .concat();
    let mut args: Vec<std::ffi::OsString> = vec![
        "-c".into(),
        script.into(),
        origin_port.to_string().into(),
        denied_port.to_string().into(),
        controller_port.to_string().into(),
        prompted_port.to_string().into(),
    ];
    args.extend(
        negative_ports
            .iter()
            .map(|port| std::ffi::OsString::from(port.to_string())),
    );
    let (listeners, ready, child, mut status_reader) = if native {
        let (mut status_reader, status_writer) = status_pipe();
        let (mut command, host) = build_linux_managed_proxy_fixture(
            LinuxExecCommandSpec {
                executable: "/usr/bin/python3".into(),
                arguments: args.clone(),
                workspace_fd: File::open(workspace.path())?,
                working_directory_fd: None,
                status_fd: status_writer,
                working_directory: ".".into(),
                read_only_paths: Vec::new(),
                filesystem: LinuxExecFilesystemAccess::ReadOnly,
                network: LinuxExecNetworkAccess::Restricted,
            },
            http_endpoint,
            socks_endpoint,
        )?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = ChildGuard(Some(command.spawn()?));
        drop(command);

        // Both native SCM_RIGHTS handoffs arrive before the actual transport owns
        // them. No ACK is sent before successful activation of the entire set.
        let receive = tokio::task::spawn_blocking(move || host.receive()).await?;
        let (listeners, ready) = match receive {
            Ok(value) => value,
            Err(error) => {
                let output = child.finish().await?;
                let mut status = String::new();
                status_reader.read_to_string(&mut status)?;
                drop(plan);
                drop(execution);
                drop(proxy);
                owner.shutdown().await?;
                return Err(format!(
                    "native managed handoff failed: {error}; status={status:?}; stderr={}",
                    String::from_utf8_lossy(&output.stderr)
                )
                .into());
            }
        };
        (listeners, Some(ready), Some(child), Some(status_reader))
    } else {
        // Same real scoped transport and saved-rule behavior, but these listeners
        // originate on the host. This deliberately makes no namespace claim.
        let listeners = plan
            .endpoints()
            .into_iter()
            .map(|endpoint| Ok((endpoint, TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?)))
            .collect::<io::Result<_>>()?;
        (listeners, None, None, None)
    };
    let (environment, bridge) = plan.activate(listeners)?;
    // Scope and attribution stay entirely in the host bridge.
    assert!(!environment
        .keys()
        .any(|key| key.eq_ignore_ascii_case(PROXY_ATTRIBUTION_TOKEN_ENV_KEY)));
    assert!(!environment.values().any(|value| value.contains(&token)));
    let http_port = url::Url::parse(&environment["HTTP_PROXY"])?.port().unwrap();
    let socks_port = url::Url::parse(&environment["ALL_PROXY"])?.port().unwrap();
    let origin_task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(20), async move {
            let (mut stream, _) = origin.accept().await?;
            let mut request = Vec::new();
            loop {
                if request.len() >= 8192 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP fixture header exceeded bounded size",
                    ));
                }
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
            let mut payload = [0u8; 4];
            stream.read_exact(&mut payload).await?;
            assert_eq!(&payload, b"ping");
            stream.write_all(b"pong").await?;
            stream.flush().await?;
            stream.shutdown().await?;
            Ok::<(), io::Error>(())
        })
        .await
        .map_err(io::Error::other)?
    });
    let output = match (ready, child) {
        (Some(ready), Some(child)) => match ready.acknowledge() {
            Ok(()) => child.finish().await,
            Err(error) => {
                drop(child);
                Err(error)
            }
        },
        (None, None) if !native => {
            // Reuse the same real request script, but omit native-only checks.
            let child = Command::new("/usr/bin/python3")
                .env_clear()
                .envs(&environment)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            ChildGuard(Some(child)).finish().await
        }
        _ => Err(io::Error::other("incomplete qualification child state")),
    };
    // Always drain the actual bridge after child cleanup, before owner shutdown.
    tokio::time::timeout(Duration::from_secs(5), bridge.shutdown()).await?;
    let output = output?;
    let mut status = String::new();
    if let Some(reader) = status_reader.as_mut() {
        reader.read_to_string(&mut status)?;
    }
    assert!(
        output.status.success(),
        "managed payload failed: status={status:?}, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    origin_task.await??;
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("MANAGED_PROXY_OK {http_port} {socks_port}")
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains(&token));
    let blocked = state.blocked_snapshot().await?;
    for (host, port) in [
        ("127.0.0.2", denied_port),
        ("127.0.0.3", controller_port),
        ("127.0.0.4", prompted_port),
    ] {
        let denied_entries = blocked
            .iter()
            .filter(|entry| entry.host == host)
            .collect::<Vec<_>>();
        for protocol in ["http", "socks5"] {
            assert!(
                denied_entries
                    .iter()
                    .any(|entry| entry.protocol == protocol && entry.port == Some(port)),
                "missing attributed denied {protocol} request for {host}"
            );
        }
        assert!(denied_entries
            .iter()
            .all(|entry| entry.execution_id.as_deref() == Some("native-managed-exec")));
    }
    for listener in negative
        .into_iter()
        .chain([denied, controller_denied, prompted])
    {
        listener.set_nonblocking(true)?;
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "unexpected direct/denied host connection"
        );
    }
    if native {
        let records = status
            .lines()
            .map(serde_json::from_str::<serde_json::Value>)
            .collect::<Result<Vec<_>, _>>()?;
        assert!(records.iter().any(|r| r
            .get("child-pid")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|pid| pid > 0)));
        assert!(records
            .iter()
            .any(|r| r.get("exit-code").and_then(serde_json::Value::as_i64) == Some(0)));
        assert!(!workspace.path().join("should-not-exist").exists());
    } else {
        for port in [http_port, socks_port] {
            assert!(
                std::net::TcpStream::connect_timeout(
                    &(Ipv4Addr::LOCALHOST, port).into(),
                    Duration::from_secs(1)
                )
                .is_err(),
                "host-only bridge listener still open"
            );
        }
    }
    drop(execution);
    drop(proxy);
    owner.shutdown().await?;
    // The owner closes its dedicated host upstream endpoints after the bridge,
    // and no retained process or connection may outlive qualification.
    for endpoint in [http_endpoint, socks_endpoint] {
        assert!(
            std::net::TcpStream::connect_timeout(&endpoint, Duration::from_secs(1)).is_err(),
            "host managed endpoint remained open after owner shutdown"
        );
    }
    if native {
        println!("MANAGED_PROXY_OK: saved rules HTTP 200/403, SOCKS allow/deny, controller denial precedence, prompt default closed, execution attribution, denied direct host access, bootstrap FD cleanup, read-only workspace; status={status}");
    } else {
        println!("HOST_TRANSPORT_OK: saved rules HTTP 200/403, SOCKS allow/deny, controller denial precedence, prompt default closed, execution attribution and bridge/owner shutdown; no native namespace qualification");
    }
    Ok(())
}
