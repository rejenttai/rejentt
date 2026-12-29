//! Strict qualification of generic native TCP scope using actual TaskSession and kernel effects.
use super::*;
use crate::tools::permission_policy::{NetworkPolicy, SandboxMode};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{atomic::AtomicBool, Arc};

fn policy(network: &str, limits: ProcessResourceLimits) -> TaskExecutionPolicy {
    TaskExecutionPolicy {
        sandbox: SandboxMode::ReadOnly,
        network: NetworkPolicy::parse(network).unwrap(),
        ..TaskExecutionPolicy::default()
    }
    .with_resource_ceiling(limits)
    .unwrap()
}

fn receipt(run_id: Uuid) -> std::path::PathBuf {
    std::path::PathBuf::from(format!(
        "/run/user/{}/rejentt-exec-cgroups/{}.receipt",
        super::super::super::effective_uid(),
        run_id.simple()
    ))
}
fn assert_scope(result: &ProcessResult, scoped: bool) {
    let evidence = result
        .sandbox_evidence
        .as_ref()
        .expect("native scope evidence");
    assert_eq!(evidence.backend(), Some(SandboxBackend::Bubblewrap));
    let controls = [
        SandboxControl::NetworkNamespace,
        SandboxControl::RestrictedNetworkSyscalls,
        SandboxControl::IsolatedLoopbackNetwork,
    ];
    for control in controls {
        assert!(
            evidence
                .controls()
                .iter()
                .any(|record| record.control == control
                    && record.status == SandboxEvidenceStatus::Applied),
            "missing {control:?}: {result:?}"
        );
    }
    for control in [
        SandboxControl::ManagedConnectProxy,
        SandboxControl::ManagedBrokerSeccompFilter,
        SandboxControl::ManagedBrokerNoFilesystemAccess,
    ] {
        assert_eq!(
            evidence
                .controls()
                .iter()
                .any(|record| record.control == control
                    && record.status == SandboxEvidenceStatus::Applied),
            scoped,
            "broker evidence mismatch {control:?}: {result:?}"
        );
    }
    assert!(
        !evidence
            .controls()
            .iter()
            .any(|record| record.control == SandboxControl::LandlockFilesystemWrites),
        "generic scope cannot claim payload Landlock"
    );
}
fn assert_settled(
    result: &ProcessResult,
    outcome: ProcessOutcome,
    scoped: bool,
    explicit_pids: bool,
) {
    assert_eq!(result.outcome, outcome, "{result:?}");
    assert!(
        result.cleanup_confirmed && !result.recovery_hold && result.session_id.is_none(),
        "{result:?}"
    );
    assert_scope(result, scoped);
    if scoped {
        assert_native_cleanup(
            result,
            if explicit_pids {
                &[SandboxControl::ProcessLimit]
            } else {
                &[]
            },
        );
        assert!(
            !receipt(result.run_id).exists(),
            "own native receipt remains"
        );
    } else {
        assert!(
            !result
                .sandbox_evidence
                .as_ref()
                .unwrap()
                .controls()
                .iter()
                .any(|record| {
                    matches!(
                        record.control,
                        SandboxControl::CpuLimit
                            | SandboxControl::MemoryLimit
                            | SandboxControl::ProcessLimit
                            | SandboxControl::CgroupCleanup
                    )
                }),
            "ordinary isolated loopback must not select hard resource controls or a resource cgroup: {result:?}"
        );
    }
}
fn accept_before(listener: &TcpListener, deadline: Instant) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(20)))
                    .unwrap();
                return stream;
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(error) => panic!("authorized fixture service did not receive connection: {error}"),
        }
    }
}

#[test]
fn changed_host_scope_revokes_exact_old_grant_before_spawn() {
    let fixture = Fixture::with_policy(policy("scoped:allow:example.com:443", Default::default()));
    let request = HostProcessRequest::new_direct_argv(
        "/usr/bin/printf".into(),
        vec!["unexpected".into()],
        Some(fixture.workspace.path().display().to_string()),
    )
    .unwrap();
    fixture
        .session
        .authorize_exec_command_once(
            fixture.task,
            fixture.turn,
            request.clone(),
            Duration::from_secs(30),
        )
        .unwrap();
    fixture
        .session
        .set_task_execution_policy(
            fixture.task,
            policy("isolated-loopback", Default::default()),
        )
        .unwrap();
    let result = fixture
        .session
        .run_exec_command(fixture.task, fixture.turn, &request)
        .unwrap();
    assert_eq!(result.outcome, ProcessOutcome::Denied);
    assert!(result.stdout.is_empty() && result.session_id.is_none());
}

#[test]
#[ignore = "strict real private IPv4/IPv6 loopback qualification"]
fn real_linux_generic_isolated_loopback_distinguishes_host_and_private_listeners() {
    require_native_host();
    let host = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = host.local_addr().unwrap().port();
    TcpStream::connect(host.local_addr().unwrap()).unwrap();
    host.accept().unwrap();
    let fixture = Fixture::with_policy(policy("isolated-loopback", Default::default()));
    let source = r#"
import socket,sys
port=int(sys.argv[1])
try: socket.create_connection(('127.0.0.1',port),timeout=0.5).close()
except OSError: pass
else: raise AssertionError('reached host listener')
for family,address in [(socket.AF_INET,'127.0.0.1'),(socket.AF_INET6,'::1')]:
    with socket.socket(family,socket.SOCK_STREAM) as listener:
        listener.bind((address,0)); listener.listen(1)
        with socket.create_connection(listener.getsockname()[:2],timeout=1) as client:
            peer,_=listener.accept()
            with peer:
                client.sendall(b'private'); assert peer.recv(7)==b'private'
for family,kind in [(socket.AF_INET,socket.SOCK_DGRAM),(socket.AF_INET,socket.SOCK_RAW),(socket.AF_UNIX,socket.SOCK_STREAM)]:
    try: socket.socket(family,kind).close()
    except OSError: pass
    else: raise AssertionError('unapproved socket')
print('private-v4-v6-loopback-only',flush=True)
"#;
    let result = fixture.finish(fixture.start(
        "/usr/bin/python3",
        &["-I", "-c", source, &port.to_string()],
        WALL_MS,
    ));
    assert_settled(&result, ProcessOutcome::Exited(0), false, false);
    assert!(
        result.stdout.contains("private-v4-v6-loopback-only"),
        "{result:?}"
    );
    host.set_nonblocking(true).unwrap();
    assert_eq!(
        host.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
#[ignore = "strict native finite TCP scope qualification on provisioned host"]
fn real_linux_generic_scoped_connect_enforces_domains_ports_local_and_raw_denials() {
    require_native_host();
    let addresses = ("example.com", 443)
        .to_socket_addrs()
        .expect("host DNS positive control")
        .collect::<Vec<_>>();
    let resolved = |ipv4| {
        addresses
            .iter()
            .find(|endpoint| endpoint.is_ipv4() == ipv4)
            .expect("host DNS IPv4/IPv6 result")
            .ip()
            .to_string()
    };
    let public_v4 = resolved(true);
    let public_v6 = resolved(false);
    let allowed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let denied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let allowed_port = allowed.local_addr().unwrap().port();
    let denied_port = denied.local_addr().unwrap().port();
    for listener in [&allowed, &denied] {
        TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        listener.accept().unwrap();
    }
    let service = std::thread::spawn(move || {
        let mut stream = accept_before(&allowed, Instant::now() + Duration::from_secs(25));
        let mut data = [0; 14];
        stream.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"approved-local");
        stream.write_all(b"localOK").unwrap();
        // Return the still-bound listener so the direct bypass positive control stays live.
        allowed
    });
    let v4 =
        std::net::Ipv4Addr::from(u32::from(public_v4.parse::<std::net::Ipv4Addr>().unwrap()) & !1);
    let v6 =
        std::net::Ipv6Addr::from(u128::from(public_v6.parse::<std::net::Ipv6Addr>().unwrap()) & !1);
    let scope=format!("scoped:allow:example.com:443;allow:{v4}/31:443;allow:[{v6}/127]:443;allow:8.8.0.0/16:443;deny:8.8.4.0/24:443;allow-local:127.0.0.1:{allowed_port};allow-local:127.0.0.1:{denied_port};deny:127.0.0.0/8:{denied_port}");
    let fixture = Fixture::with_policy(policy(&scope, Default::default()));
    let source = r#"
import os,socket,sys
allowed,denied=map(int,sys.argv[1:3]);v4,v6=sys.argv[3:5]
proxy=os.environ['HTTPS_PROXY']; assert proxy.startswith('http://127.0.0.1:')
port=int(proxy.rsplit(':',1)[1]); assert os.environ['NO_PROXY']==''
def tunnel(target,expected):
    client=socket.create_connection(('127.0.0.1',port),timeout=5)
    client.sendall(('CONNECT '+target+' HTTP/1.1\r\nHost: '+target+'\r\n\r\n').encode()); head=b''
    while not head.endswith(b'\r\n\r\n'):
        byte=client.recv(1);assert byte;head+=byte;assert len(head)<8192
    accepted=expected if isinstance(expected,tuple) else (expected,)
    assert any(head.startswith(('HTTP/1.1 '+str(status)).encode()) for status in accepted),head
    return client
for target in ['example.com:443',v4+':443','['+v6+']:443']:
    # Native route authorization happens before the host-side connect. CI workers
    # can resolve DNS while denying public TCP egress, so 502 is an admitted route
    # whose upstream is unreachable; 403 would mean policy rejected the permit.
    with tunnel(target,(200,502)): pass
for target in ['unknown.example.com:443','example.com:444','8.8.4.4:443','127.0.0.1:'+str(denied)]:
    with tunnel(target,403): pass
with tunnel('127.0.0.1:'+str(allowed),200) as client:
    client.sendall(b'approved-local'); assert client.makefile('rb').read(7)==b'localOK'
for key in list(os.environ):
    if key.lower().endswith('_proxy'):del os.environ[key]
for address in [('127.0.0.1',allowed),(v4,443),(v6,443)]:
    try:socket.create_connection(address,timeout=0.5).close()
    except OSError:pass
    else:raise AssertionError('direct bypass '+str(address))
for family,kind in [(socket.AF_INET,socket.SOCK_DGRAM),(socket.AF_INET6,socket.SOCK_DGRAM),(socket.AF_INET,socket.SOCK_RAW),(socket.AF_UNIX,socket.SOCK_STREAM)]:
    try:socket.socket(family,kind).close()
    except OSError:pass
    else:raise AssertionError('unapproved socket')
try:socket.getaddrinfo('example.com',443)
except OSError:pass
else:raise AssertionError('direct DNS succeeded')
try:
    listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1)
except OSError:pass
else:raise AssertionError('listener not selected')
print('finite-scope-native-controls',flush=True)
"#;
    let result = fixture.finish(fixture.start(
        "/usr/bin/python3",
        &[
            "-I",
            "-c",
            source,
            &allowed_port.to_string(),
            &denied_port.to_string(),
            &public_v4,
            &public_v6,
        ],
        20_000,
    ));
    assert_settled(&result, ProcessOutcome::Exited(0), true, false);
    assert!(
        result.stdout.contains("finite-scope-native-controls"),
        "{result:?}"
    );
    let accepted = service.join().unwrap();
    for listener in [accepted, denied] {
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
#[ignore = "strict native HTTP and SOCKS policy routing qualification"]
fn real_linux_generic_http_and_socks_use_only_the_authorized_native_route() {
    require_native_host();
    let host = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = host.local_addr().unwrap().port();
    let service_listener = host.try_clone().unwrap();
    let service = std::thread::spawn(move || {
        let mut http = accept_before(&service_listener, Instant::now() + Duration::from_secs(25));
        let mut request = Vec::new();
        let mut byte = [0; 1];
        while !request.ends_with(b"\r\n\r\n") {
            http.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
            assert!(request.len() < 8192);
        }
        assert!(request.starts_with(b"GET /native HTTP/1.1\r\n"));
        assert!(!request
            .windows(b"Proxy-Authorization".len())
            .any(|value| value.eq_ignore_ascii_case(b"Proxy-Authorization")));
        http.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
        drop(http);

        let mut tunnel = accept_before(&service_listener, Instant::now() + Duration::from_secs(25));
        let mut request = [0; 4];
        tunnel.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");
        tunnel.write_all(b"pong").unwrap();
        tunnel.shutdown(std::net::Shutdown::Write).unwrap();
    });
    let fixture = Fixture::with_policy(policy(
        &format!("scoped:allow-local:127.0.0.1:{port};protocols:http,socks5"),
        Default::default(),
    ));
    let source = r#"
import os,socket,sys
port=int(sys.argv[1])
http_proxy=os.environ['HTTP_PROXY'];assert http_proxy.startswith('http://127.0.0.1:')
assert 'HTTPS_PROXY' not in os.environ
socks_proxy=os.environ['ALL_PROXY'];assert socks_proxy.startswith('socks5h://127.0.0.1:')
def readn(sock,count):
    value=b''
    while len(value)<count:
        part=sock.recv(count-len(value))
        if not part:raise AssertionError('short proxy response')
        value+=part
    return value
proxy_port=int(http_proxy.rsplit(':',1)[1])
with socket.create_connection(('127.0.0.1',proxy_port),timeout=5) as client:
    client.sendall(('GET http://127.0.0.1:'+str(port)+'/native HTTP/1.1\r\nHost: 127.0.0.1:'+str(port)+'\r\n\r\n').encode())
    response=b''
    while b'\r\n\r\n' not in response: response+=client.recv(1)
    assert response.startswith(b'HTTP/1.1 200'),response
    assert readn(client,2)==b'ok'
with socket.create_connection(('127.0.0.1',proxy_port),timeout=5) as denied:
    target='127.0.0.1:'+str(port)
    denied.sendall(('CONNECT '+target+' HTTP/1.1\r\nHost: '+target+'\r\n\r\n').encode())
    head=b''
    while not head.endswith(b'\r\n\r\n'):
        head+=denied.recv(1);assert len(head)<8192
    assert head.startswith(b'HTTP/1.1 403'),head
socks_port=int(socks_proxy.rsplit(':',1)[1])
with socket.create_connection(('127.0.0.1',socks_port),timeout=5) as client:
    client.sendall(b'\x05\x01\x00');assert readn(client,2)==b'\x05\x00'
    client.sendall(bytes([5,1,0,1,127,0,0,1,port>>8,port&255]))
    reply=readn(client,10);assert reply[1]==0,reply
    client.sendall(b'ping');client.shutdown(socket.SHUT_WR)
    assert readn(client,4)==b'pong'
denied_port=(port+1)&65535 or 1
with socket.create_connection(('127.0.0.1',socks_port),timeout=5) as denied:
    denied.sendall(b'\x05\x01\x00');assert readn(denied,2)==b'\x05\x00'
    denied.sendall(bytes([5,1,0,1,127,0,0,1,denied_port>>8,denied_port&255]))
    reply=readn(denied,10);assert reply[1]==2,reply
for key in list(os.environ):
    if key.lower().endswith('_proxy'):del os.environ[key]
try:socket.create_connection(('127.0.0.1',port),timeout=.5).close()
except OSError:pass
else:raise AssertionError('direct local bypass succeeded')
print('native-http-socks-route-enforced',flush=True)
"#;
    let result = fixture.finish(fixture.start(
        "/usr/bin/python3",
        &["-I", "-c", source, &port.to_string()],
        WALL_MS,
    ));
    assert_settled(&result, ProcessOutcome::Exited(0), true, false);
    assert!(
        result.stdout.contains("native-http-socks-route-enforced"),
        "{result:?}"
    );
    service.join().unwrap();
    host.set_nonblocking(true).unwrap();
    assert_eq!(
        host.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
#[ignore = "strict native owner cancellation and aggregate broker process proof"]
fn real_linux_generic_scoped_connect_retains_tunnel_until_owner_cancels() {
    require_native_host();
    let host = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = host.local_addr().unwrap().port();
    let service = std::thread::spawn(move || {
        let mut stream = accept_before(&host, Instant::now() + Duration::from_secs(25));
        let mut bytes = [0; 5];
        stream.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"hello");
        stream.write_all(b"ready").unwrap();
        match stream.read(&mut [0; 1]) {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("tunnel did not close: {other:?}"),
        };
    });
    let fixture = Fixture::with_policy(policy(
        &format!("scoped:allow-local:127.0.0.1:{port};isolated-loopback"),
        ProcessResourceLimits::default(),
    ));
    let source = r#"
import os,socket,sys
with socket.socket() as server:
    server.bind(('127.0.0.1',0));server.listen(1)
    with socket.create_connection(server.getsockname(),timeout=1) as client:
        peer,_=server.accept();peer.close()
proxy_port=int(os.environ['HTTPS_PROXY'].rsplit(':',1)[1]);target='127.0.0.1:'+sys.argv[1]
with socket.create_connection(('127.0.0.1',proxy_port),timeout=5) as tunnel:
    tunnel.sendall(('CONNECT '+target+' HTTP/1.1\r\nHost: '+target+'\r\n\r\n').encode());head=b''
    while not head.endswith(b'\r\n\r\n'):
        byte=tunnel.recv(1);assert byte;head+=byte;assert len(head)<8192
    assert head.startswith(b'HTTP/1.1 200'),head
    tunnel.sendall(b'hello');assert tunnel.recv(5)==b'ready'
    print('tunnel-ready',flush=True)
    assert sys.stdin.readline().strip()=='resume';print('tunnel-resumed',flush=True)
    sys.stdin.readline();raise AssertionError('cancelled workload resumed')
"#;
    let mut result = fixture.start(
        "/usr/bin/python3",
        &["-I", "-c", source, &port.to_string()],
        250,
    );
    let mut output = result.stdout.clone();
    let deadline = Instant::now() + Duration::from_secs(5);
    while result.outcome == ProcessOutcome::Running
        && !output.contains("tunnel-ready")
        && Instant::now() < deadline
    {
        result = fixture.poll(result.session_id.unwrap(), "", 250);
        output.push_str(&result.stdout);
    }
    assert_eq!(result.outcome, ProcessOutcome::Running, "{result:?}");
    assert!(output.contains("tunnel-ready"));
    assert_scope(&result, true);
    let data = std::fs::read_to_string(receipt(result.run_id)).expect("own live native lease");
    let mut lines = data.lines();
    let unit = format!("rejentt-exec-{}.service", result.run_id.simple());
    assert_eq!(lines.next(), Some(unit.as_str()));
    let group = std::path::PathBuf::from(lines.next().unwrap());
    assert!(
        lines.next().is_none() && group.starts_with("/sys/fs/cgroup") && group.ends_with(&unit)
    );
    let payload = group.join("payload");
    let ids = std::fs::read_to_string(payload.join("cgroup.procs")).unwrap();
    let (mut broker, mut python) = (false, false);
    for id in ids.split_whitespace() {
        let pid = id.parse::<u32>().unwrap();
        let argv =
            std::fs::read(format!("/proc/{pid}/cmdline")).expect("owned cgroup member identity");
        let args = argv.split(|b| *b == 0).collect::<Vec<_>>();
        broker |= args.contains(&b"--rejentt-scoped-tcp-broker-v1".as_slice());
        python |= args.first() == Some(&b"/usr/bin/python3".as_slice())
            && args.iter().any(|arg| {
                arg.windows(b"tunnel-ready".len())
                    .any(|v| v == b"tunnel-ready")
            });
    }
    assert!(
        broker && python,
        "actual broker and payload must share aggregate cgroup"
    );
    assert!(
        !result
            .sandbox_evidence
            .as_ref()
            .unwrap()
            .controls()
            .iter()
            .any(|record| record.control == SandboxControl::ProcessLimit),
        "network cancellation fixture must not require the optional pids controller: {result:?}"
    );
    let id = result.session_id.unwrap();
    let mut resumed = fixture.poll(id, "resume\n", 500);
    let mut stdout = resumed.stdout.clone();
    let deadline = Instant::now() + Duration::from_secs(5);
    while resumed.outcome == ProcessOutcome::Running
        && !stdout.contains("tunnel-resumed")
        && Instant::now() < deadline
    {
        resumed = fixture.poll(id, "", 250);
        stdout.push_str(&resumed.stdout);
    }
    assert_eq!(resumed.outcome, ProcessOutcome::Running);
    assert!(stdout.contains("tunnel-resumed"));
    let mut cancel = || ControlFlow::Break(());
    let settled = fixture
        .session
        .write_stdin_with_owner_wait(
            fixture.task,
            fixture.turn,
            id,
            "",
            2000,
            None,
            Some(&mut cancel),
        )
        .unwrap();
    let settled = fixture.finish(settled);
    assert_settled(&settled, ProcessOutcome::Cancelled, true, false);
    assert!(!group.exists());
    service.join().unwrap();
}

#[test]
#[ignore = "strict native insufficient hard process budget must refuse scoped readiness"]
fn real_linux_generic_scoped_connect_hard_budget_never_acknowledges_unusable_broker() {
    require_native_host();
    let fixture = Fixture::with_policy(policy(
        "scoped:allow-local:127.0.0.1:8123",
        ProcessResourceLimits {
            process_count: Some(1),
            ..Default::default()
        },
    ));
    let result =
        fixture.finish(fixture.start("/usr/bin/printf", &["unapproved-payload-ran"], WALL_MS));
    assert!(
        matches!(
            result.outcome,
            ProcessOutcome::SandboxSetupFailed
                | ProcessOutcome::SandboxUnavailable
                | ProcessOutcome::SpawnFailed
        ),
        "{result:?}"
    );
    assert!(!result.stdout.contains("unapproved-payload-ran"));
    assert!(
        result.resource_events.contains(&ProcessResource::Processes),
        "actual native process admission denial not observed: {result:?}"
    );
    assert!(
        result.cleanup_confirmed && !result.recovery_hold && result.session_id.is_none(),
        "{result:?}"
    );
    assert!(!receipt(result.run_id).exists());
    assert!(!result
        .sandbox_evidence
        .as_ref()
        .unwrap()
        .controls()
        .iter()
        .any(
            |record| record.control == SandboxControl::ManagedConnectProxy
                && record.status == SandboxEvidenceStatus::Applied
        ));
}

#[test]
#[ignore = "strict actual revocation after trusted native readiness before payload ACK"]
fn real_linux_scoped_generation_revocation_before_ack_settles_broker_and_helper() {
    require_native_host();
    let fixture = Fixture::with_policy(policy(
        "scoped:allow-local:127.0.0.1:8123",
        Default::default(),
    ));
    let request = HostProcessRequest::new_direct_argv(
        "/usr/bin/printf".into(),
        vec!["unapproved-payload-ran".into()],
        Some(fixture.workspace.path().display().to_string()),
    )
    .unwrap();
    fixture
        .session
        .authorize_exec_command_once(
            fixture.task,
            fixture.turn,
            request.clone(),
            Duration::from_secs(60),
        )
        .unwrap();
    let mut reached = false;
    let mut revoke = || {
        assert!(!reached, "must not poll after stale scope");
        reached = true;
        fixture
            .session
            .set_task_execution_policy(
                fixture.task,
                policy("isolated-loopback", Default::default()),
            )
            .unwrap();
        ControlFlow::Continue(())
    };
    let result = fixture
        .session
        .run_exec_command_with_owner_wait(
            fixture.task,
            fixture.turn,
            &request,
            &mut crate::tools::process::discard_process_output,
            Some(&mut revoke),
        )
        .unwrap();
    assert!(reached, "actual native readiness was not reached");
    assert!(
        matches!(
            result.outcome,
            ProcessOutcome::Cancelled | ProcessOutcome::Denied
        ),
        "{result:?}"
    );
    assert!(!result.stdout.contains("unapproved-payload-ran"));
    assert!(
        result.cleanup_confirmed && !result.recovery_hold && result.session_id.is_none(),
        "{result:?}"
    );
    assert!(!receipt(result.run_id).exists());
    assert!(!result
        .sandbox_evidence
        .as_ref()
        .unwrap()
        .controls()
        .iter()
        .any(
            |record| record.control == SandboxControl::ManagedConnectProxy
                && record.status == SandboxEvidenceStatus::Applied
        ));
}

#[test]
#[ignore = "strict actual stale authority denial before scoped broker DNS resolution"]
fn real_linux_stale_scoped_authority_before_dns_denies_payload_and_cleans_broker() {
    require_native_host();
    let fixture = Fixture::with_policy(policy("scoped:allow:example.com:443", Default::default()));
    let workspace = crate::tools::capture_workspace_root_at(fixture.workspace.path()).unwrap();
    let request = HostProcessRequest::new_direct_argv(
        "/usr/bin/printf".into(),
        vec!["stale-scope-payload-ran".into()],
        Some(fixture.workspace.path().display().to_string()),
    )
    .unwrap()
    .with_timeout_ms(Some(WALL_MS))
    .with_yield_time_ms(250);
    let registry = crate::tools::process::ProcessSessionRegistry::default();
    let owner = crate::tools::process::ProcessSessionOwner {
        task_id: Uuid::new_v4(),
        turn_id: Uuid::new_v4(),
        generation: 1,
    };
    let launch = super::super::ProcessSessionLaunch {
        network_acknowledgement: Some(Box::new(|_| Err(rejentt_sandbox::SpawnGateError::Denied))),
        network_dns_authorization: Some(Box::new(|_| Err(rejentt_sandbox::SpawnGateError::Denied))),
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
    let spawn_gate: rejentt_sandbox::SpawnAuthorizationGate =
        Box::new(|command, spawn| spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn));
    let result = super::super::run_sandboxed_exec_command_with_session(
        &request,
        &workspace,
        policy("scoped:allow:example.com:443", Default::default()),
        Arc::new(AtomicBool::new(false)),
        spawn_gate,
        &mut crate::tools::process::discard_process_output,
        Some(launch),
    );
    assert_eq!(result.outcome, ProcessOutcome::Denied, "{result:?}");
    assert!(!result.stdout.contains("stale-scope-payload-ran"));
    assert!(
        result.cleanup_confirmed && !result.recovery_hold && result.session_id.is_none(),
        "{result:?}"
    );
    assert!(!receipt(result.run_id).exists());
    assert!(!result
        .sandbox_evidence
        .as_ref()
        .unwrap()
        .controls()
        .iter()
        .any(|record| {
            record.control == SandboxControl::ManagedConnectProxy
                && record.status == SandboxEvidenceStatus::Applied
        }));
}
