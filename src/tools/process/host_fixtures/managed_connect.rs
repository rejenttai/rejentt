//! Real-host evidence for the opt-in, exact-destination managed CONNECT profile.

use super::{gate, policy, RealHost};
use crate::task_lifecycle::{TaskSession, TaskState, TurnState};
use crate::test_support::TempDir;
use crate::tools::process::{OfflineReadOnlyExecRequest, ProcessOutcome, SandboxExecutable};
use crate::ProcessExecutionProfile;
use rejentt_sandbox::{SandboxControl, SandboxEvidenceStatus};
use std::fs;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::ops::ControlFlow;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

const FIXTURE_LOCK: &str =
    "version = 4\n\n[[package]]\nname = \"managed_connect_fixture\"\nversion = \"0.1.0\"\n";
const DESTINATION: &str = "example.com";
const DESTINATION_PORT: u16 = 443;

fn workspace(source: &str) -> TempDir {
    let path = TempDir::with_prefix("rejentt-real-managed-connect-");
    fs::create_dir_all(path.join("src")).unwrap();
    fs::create_dir_all(path.join("tests")).unwrap();
    fs::write(
        path.join("Cargo.toml"),
        "[package]\nname = \"managed_connect_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(path.join("Cargo.lock"), FIXTURE_LOCK).unwrap();
    fs::write(path.join("src/lib.rs"), "").unwrap();
    fs::write(path.join("tests/managed.rs"), source).unwrap();
    path
}

fn reachable_public_addresses() -> (SocketAddr, SocketAddr) {
    let addresses = (format!("{DESTINATION}."), DESTINATION_PORT)
        .to_socket_addrs()
        .expect("host resolver must resolve the test destination")
        .collect::<Vec<_>>();
    let ipv4 = addresses
        .iter()
        .copied()
        .find(SocketAddr::is_ipv4)
        .expect("the test host must have an IPv4 result for the public destination");
    let ipv6 = addresses
        .iter()
        .copied()
        .find(SocketAddr::is_ipv6)
        .expect("the test host must have an IPv6 result for the public destination");
    for address in [ipv4, ipv6] {
        TcpStream::connect_timeout(&address, Duration::from_secs(3)).unwrap_or_else(|error| {
            panic!("host must reach {address} before the namespace denial probe: {error}")
        });
    }
    (ipv4, ipv6)
}

fn fixture_source(host_netns_inode: u64, ipv4: SocketAddr, ipv6: SocketAddr) -> String {
    let ipv4 = ipv4.to_string();
    let ipv6 = ipv6.to_string();
    format!(
        r#"
use std::io::{{Read, Write}};
use std::net::{{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket}};
use std::os::unix::fs::MetadataExt;
use std::time::Duration;

const HOST_NETNS_INODE: u64 = {host_netns_inode};
const DIRECT_IPV4: &str = {ipv4:?};
const DIRECT_IPV6: &str = {ipv6:?};

fn proxy_address() -> SocketAddr {{
    let proxy = std::env::var("HTTPS_PROXY").expect("managed profile sets HTTPS_PROXY");
    let address = proxy.strip_prefix("http://").expect("HTTP proxy URL");
    address.parse().expect("namespace-local proxy address")
}}

fn connect_status(proxy: SocketAddr, authority: &str) -> String {{
    let mut stream = TcpStream::connect_timeout(&proxy, Duration::from_secs(2)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        stream,
        "CONNECT {{authority}} HTTP/1.1\r\nHost: {{authority}}\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {{
        stream.read_exact(&mut byte).unwrap();
        response.push(byte[0]);
        assert!(response.len() <= 8192, "oversized proxy response");
    }}
    String::from_utf8(response).unwrap()
}}

#[test]
fn managed_connect_route_is_exact_and_direct_egress_stays_blocked() {{
    let netns = std::fs::metadata("/proc/self/ns/net").unwrap().ino();
    assert_ne!(netns, HOST_NETNS_INODE, "payload shares the host network namespace");
    assert_eq!(std::env::var("NO_PROXY").as_deref(), Ok(""));
    assert_eq!(std::env::var("no_proxy").as_deref(), Ok(""));

    let proxy = proxy_address();
    let allowed = connect_status(proxy, "example.com:443");
    assert!(allowed.starts_with("HTTP/1.1 200 "), "{{allowed}}: {{allowed:?}}");
    let wrong_host = connect_status(proxy, "other.example.com:443");
    assert!(wrong_host.starts_with("HTTP/1.1 403 "), "{{wrong_host:?}}");
    let wrong_port = connect_status(proxy, "example.com:444");
    assert!(wrong_port.starts_with("HTTP/1.1 403 "), "{{wrong_port:?}}");

    for address in [DIRECT_IPV4, DIRECT_IPV6] {{
        let address: SocketAddr = address.parse().unwrap();
        assert!(
            TcpStream::connect_timeout(&address, Duration::from_millis(500)).is_err(),
            "direct external TCP reached {{address}}"
        );
    }}

    std::env::remove_var("HTTP_PROXY");
    std::env::remove_var("http_proxy");
    std::env::remove_var("HTTPS_PROXY");
    std::env::remove_var("https_proxy");
    std::env::remove_var("ALL_PROXY");
    std::env::remove_var("all_proxy");
    assert!(
        ("example.com.", 443).to_socket_addrs().is_err(),
        "direct DNS resolution succeeded without a proxy route"
    );

    let mut dns = UdpSocket::bind("0.0.0.0:0").unwrap();
    dns.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let query = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00,
        0x00, 0x01, 0x00, 0x01,
    ];
    let sent = dns.send_to(&query, "1.1.1.1:53");
    if sent.is_ok() {{
        let mut response = [0u8; 512];
        assert!(
            dns.recv_from(&mut response).is_err(),
            "direct UDP DNS received a response"
        );
    }}
}}
"#
    )
}

fn run_request(
    path: &Path,
    host: &RealHost,
    request: OfflineReadOnlyExecRequest,
    observer: &mut dyn crate::ProcessOutputObserver,
) -> crate::ProcessResult {
    let mut session = TaskSession::new_in_workspace(path).expect("bind fixture workspace");
    let task_id = session
        .create_task("managed CONNECT real-host fixture")
        .id();
    let task = session.get_task_mut(task_id).unwrap();
    task.transition(TaskState::Running).unwrap();
    let turn_id = task.create_turn().unwrap();
    task.transition_turn(turn_id, TurnState::Running).unwrap();
    session
        .authorize_offline_read_only_exec_once(
            task_id,
            policy(host),
            request.clone(),
            Duration::from_secs(60),
        )
        .expect("install exact one-shot managed CONNECT approval");
    session
        .run_offline_read_only_exec_with_output_observer(task_id, turn_id, &request, observer)
        .expect("dispatch approved managed CONNECT request")
}

#[test]
#[ignore = "opt-in real-sandbox evidence: requires rootless namespaces and host IPv4/IPv6 egress"]
fn real_managed_connect_routes_one_public_destination_and_blocks_bypass() {
    let host = gate("real_managed_connect_routes_one_public_destination_and_blocks_bypass")
        .expect("a strict managed CONNECT qualification run requires REJENTT_REAL_SANDBOX=1");
    let (ipv4, ipv6) = reachable_public_addresses();
    let host_netns_inode = fs::metadata("/proc/self/ns/net").unwrap().ino();
    let path = workspace(&fixture_source(host_netns_inode, ipv4, ipv6));
    let mut observer = |_, _, _, _: &[u8]| ControlFlow::Continue(());
    let result = run_request(path.path(), &host, fixture_request(), &mut observer);

    assert_eq!(
        result.profile,
        ProcessExecutionProfile::RestrictedEgressReadOnlyExecV1
    );
    assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
    assert!(
        result.cleanup_confirmed && !result.recovery_hold,
        "{result:?}"
    );
    assert!(result.stdout.contains("1 passed"), "{}", result.stdout);
    assert_broker_controls_applied(&result);
}

fn fixture_request() -> OfflineReadOnlyExecRequest {
    OfflineReadOnlyExecRequest::new_managed_connect(
        SandboxExecutable::Cargo,
        vec![
            "test".into(),
            "--offline".into(),
            "--locked".into(),
            "--all-targets".into(),
            "--".into(),
            "--nocapture".into(),
        ],
        ".",
        DESTINATION,
        DESTINATION_PORT,
    )
    .expect("valid exact public test destination")
}

fn assert_broker_controls_applied(result: &crate::ProcessResult) {
    let evidence = result
        .sandbox_evidence
        .as_ref()
        .expect("actual native sandbox evidence");
    for expected in [
        SandboxControl::ManagedConnectProxy,
        SandboxControl::ManagedBrokerSeccompFilter,
        SandboxControl::ManagedBrokerNoFilesystemAccess,
    ] {
        assert!(
            evidence.controls().iter().any(|record| {
                record.control == expected && record.status == SandboxEvidenceStatus::Applied
            }),
            "missing {expected:?}: {evidence:?}"
        );
    }
}

#[test]
#[ignore = "opt-in real-sandbox evidence: requires a provisioned Linux host and public TCP egress"]
fn real_managed_connect_cancels_an_active_tunnel_and_confirms_cleanup() {
    let host = gate("real_managed_connect_cancels_an_active_tunnel_and_confirms_cleanup")
        .expect("a strict managed CONNECT qualification run requires REJENTT_REAL_SANDBOX=1");
    let path = workspace(
        r#"
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
#[test]
fn hold_authorized_tunnel() {
    let url = std::env::var("HTTPS_PROXY").unwrap();
    let mut tunnel = TcpStream::connect(url.strip_prefix("http://").unwrap()).unwrap();
    tunnel.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    tunnel.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").unwrap();
    let mut status = String::new();
    BufReader::new(&tunnel).read_line(&mut status).unwrap();
    assert!(status.starts_with("HTTP/1.1 200 "), "{status}");
    println!("REJENTT_TEST_TUNNEL_ESTABLISHED");
    std::io::stdout().flush().unwrap();
    // Keep the connection and payload alive until the supervisor cancels the run.
    loop { std::thread::park(); }
}
"#,
    );
    const MARKER: &[u8] = b"REJENTT_TEST_TUNNEL_ESTABLISHED";
    let mut tail = Vec::new();
    let mut observed_live_tunnel = false;
    let mut observer = |_, _, stream, chunk: &[u8]| {
        if stream == rejentt_sandbox::ProcessOutputStream::Stdout {
            tail.extend_from_slice(chunk);
            if tail.windows(MARKER.len()).any(|bytes| bytes == MARKER) {
                observed_live_tunnel = true;
                return ControlFlow::Break(());
            }
            tail.drain(..tail.len().saturating_sub(MARKER.len() - 1));
        }
        ControlFlow::Continue(())
    };
    let result = run_request(path.path(), &host, fixture_request(), &mut observer);
    assert!(
        observed_live_tunnel,
        "did not reach the live tunnel: {result:?}"
    );
    assert_eq!(result.outcome, ProcessOutcome::Cancelled, "{result:?}");
    assert!(
        result.cleanup_confirmed && !result.recovery_hold,
        "{result:?}"
    );
    assert_broker_controls_applied(&result);
}
