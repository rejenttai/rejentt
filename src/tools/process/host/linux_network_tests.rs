//! Strict qualification of generic native TCP scope using actual TaskSession and kernel effects.
use super::*;
use crate::tools::permission_policy::{NetworkPolicy, SandboxMode};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};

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
                .any(|record| record.control == SandboxControl::CgroupCleanup),
            "isolated loopback must not require cgroup"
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
fn changed_host_transport_options_revoke_exact_old_grant_before_spawn() {
    let fixture = Fixture::with_policy(policy(
        "scoped:allow:example.com:443;http-forward;socks5-tcp",
        Default::default(),
    ));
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
            policy(
                "scoped:allow:example.com:443;http-forward",
                Default::default(),
            ),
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
    let positive = |ipv4| {
        addresses
            .iter()
            .find(|endpoint| {
                endpoint.is_ipv4() == ipv4
                    && TcpStream::connect_timeout(endpoint, Duration::from_secs(2)).is_ok()
            })
            .expect("host IPv4/IPv6 TCP positive control")
            .ip()
            .to_string()
    };
    let public_v4 = positive(true);
    let public_v6 = positive(false);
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
    assert head.startswith(('HTTP/1.1 '+str(expected)).encode()),head
    return client
for target,status in [('example.com:443',200),(v4+':443',200),('['+v6+']:443',200),('unknown.example.com:443',403),('example.com:444',403),('8.8.4.4:443',403),('127.0.0.1:'+str(denied),403)]:
    with tunnel(target,status): pass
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
        WALL_MS,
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
#[ignore = "strict actual native optional HTTP and SOCKS transport proof"]
fn real_linux_scoped_opt_in_transports_relay_and_block_without_bypass() {
    require_native_host();
    let allowed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let denied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = allowed.local_addr().unwrap().port();
    let denied_port = denied.local_addr().unwrap().port();
    for listener in [&allowed, &denied] {
        TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        listener.accept().unwrap();
    }
    let service = std::thread::spawn(move || {
        for method in ["GET", "HEAD"] {
            let mut stream = accept_before(&allowed, Instant::now() + Duration::from_secs(25));
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            assert_eq!(request, format!("{method} /approved HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes());
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
        }
        let mut stream = accept_before(&allowed, Instant::now() + Duration::from_secs(25));
        let mut message = [0; 4];
        stream.read_exact(&mut message).unwrap();
        assert_eq!(&message, b"ping");
        stream.write_all(b"pong").unwrap();
        assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        allowed
    });
    let fixture = Fixture::with_policy(policy(
        &format!("scoped:allow-local:127.0.0.1:{port};allow-local:127.0.0.1:{denied_port};deny:127.0.0.0/8:{denied_port};http-forward;socks5-tcp"),
        Default::default(),
    ));
    let source = r#"
import os,socket,sys,struct
allowed,denied=map(int,sys.argv[1:3]); proxy=int(os.environ['HTTP_PROXY'].rsplit(':',1)[1])
def connect():return socket.create_connection(('127.0.0.1',proxy),timeout=4)
def http(method,target,host,status):
    with connect() as c:
        c.sendall(f'{method} http://127.0.0.1:{target}/approved HTTP/1.1\r\nHost: 127.0.0.1:{host}\r\n\r\n'.encode())
        head=b''
        while not head.endswith(b'\r\n\r\n'):
            byte=c.recv(1);assert byte;head+=byte;assert len(head)<8192
        assert head.startswith(('HTTP/1.1 '+str(status)).encode()),head
for method in ('GET','HEAD'):http(method,allowed,allowed,200)
http('GET',denied,denied,403);http('GET',allowed,denied,400)
for command,port,code in ((1,denied,2),(2,allowed,7),(3,allowed,7),(1,allowed,0)):
    with connect() as c:
        c.sendall(b'\x05\x01\x00');reader=c.makefile('rb')
        assert reader.read(2)==b'\x05\x00'
        c.sendall(bytes([5,command,0,1,127,0,0,1])+struct.pack('!H',port)+(b'ping' if code==0 else b''))
        reply=reader.read(10);assert len(reply)==10 and reply[:2]==bytes([5,code]),reply
        if code==0:
            assert reader.read(4)==b'pong';c.shutdown(socket.SHUT_WR);assert reader.read()==b''
for key in list(os.environ):
    if key.lower().endswith('_proxy'):del os.environ[key]
for port in (allowed,denied):
    try:socket.create_connection(('127.0.0.1',port),timeout=0.5).close()
    except OSError:pass
    else:raise AssertionError('direct host bypass')
print('optional-native-transports',flush=True)
"#;
    let result = fixture.finish(fixture.start(
        "/usr/bin/python3",
        &[
            "-I",
            "-c",
            source,
            &port.to_string(),
            &denied_port.to_string(),
        ],
        WALL_MS,
    ));
    assert_settled(&result, ProcessOutcome::Exited(0), true, false);
    assert!(
        result.stdout.contains("optional-native-transports"),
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
#[ignore = "strict native owner cancellation and aggregate broker process proof"]
fn real_linux_generic_scoped_connect_retains_tunnel_until_owner_cancels() {
    scoped_tunnel_until_owner_cancels(false);
}

#[test]
#[ignore = "strict native SOCKS TCP cancellation and aggregate broker proof"]
fn real_linux_scoped_socks_tcp_retains_tunnel_until_owner_cancels() {
    scoped_tunnel_until_owner_cancels(true);
}

fn scoped_tunnel_until_owner_cancels(socks: bool) {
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
        &format!(
            "scoped:allow-local:127.0.0.1:{port};isolated-loopback{}",
            if socks { ";socks5-tcp" } else { "" }
        ),
        ProcessResourceLimits {
            process_count: Some(32),
            ..Default::default()
        },
    ));
    let source = r#"
import os,socket,sys
with socket.socket() as server:
    server.bind(('127.0.0.1',0));server.listen(1)
    with socket.create_connection(server.getsockname(),timeout=1) as client:
        peer,_=server.accept();peer.close()
proxy_port=int(os.environ['HTTPS_PROXY'].rsplit(':',1)[1]);target='127.0.0.1:'+sys.argv[1]
with socket.create_connection(('127.0.0.1',proxy_port),timeout=5) as tunnel:
    if sys.argv[2]=='socks':
        import struct
        tunnel.sendall(b'\x05\x01\x00');reader=tunnel.makefile('rb')
        assert reader.read(2)==b'\x05\x00'
        tunnel.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01'+struct.pack('!H',int(sys.argv[1])))
        assert reader.read(10)[:2]==b'\x05\x00'
        tunnel.sendall(b'hello');assert reader.read(5)==b'ready'
    else:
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
        &[
            "-I",
            "-c",
            source,
            &port.to_string(),
            if socks { "socks" } else { "connect" },
        ],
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
    assert_eq!(
        std::fs::read_to_string(payload.join("pids.max"))
            .unwrap()
            .trim(),
        "32"
    );
    let ids = std::fs::read_to_string(payload.join("cgroup.procs")).unwrap();
    let (mut broker, mut python) = (false, false);
    for id in ids.split_whitespace() {
        let pid = id.parse::<u32>().unwrap();
        let argv =
            std::fs::read(format!("/proc/{pid}/cmdline")).expect("owned cgroup member identity");
        let args = argv.split(|b| *b == 0).collect::<Vec<_>>();
        broker |= args.contains(&b"--rejentt-scoped-connect-broker-v1".as_slice());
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
    assert_settled(&settled, ProcessOutcome::Cancelled, true, true);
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
