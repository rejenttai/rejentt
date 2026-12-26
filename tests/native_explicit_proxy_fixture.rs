//! Strict native host qualification, not a production route grant. Run with:
//! cargo test --locked --features explicit-proxy-host-fixture --test native_explicit_proxy_fixture -- --ignored

#![cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]

use rejentt_sandbox::{
    build_linux_explicit_proxy_fixture, LinuxExecCommandSpec, LinuxExecFilesystemAccess,
    LinuxExecNetworkAccess,
};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::FromRawFd;
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(10);

fn accept_until(listener: &TcpListener) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + WAIT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(WAIT))?;
                stream.set_write_timeout(Some(WAIT))?;
                return Ok(stream);
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

fn status_pipe() -> (File, File) {
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) }
}

#[test]
fn direct_runner_cannot_activate_without_the_trusted_native_context() {
    use std::os::unix::fs::MetadataExt;
    let runner = env!("CARGO_BIN_EXE_rejentt-sandbox-runner");
    let ns = std::fs::metadata("/proc/self/ns/net").unwrap();
    let image = std::fs::metadata(runner).unwrap();
    let output = std::process::Command::new(runner)
        .env_clear()
        .args([
            "--rejentt-explicit-proxy-inner-fixture-v1",
            &format!("{}:{}", ns.dev(), ns.ino()),
            &format!("{}:{}", image.dev(), image.ino()),
            "read-only",
            "--",
            "/bin/echo",
            "INVALID_PAYLOAD_RAN",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(125));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("refused before payload"));
}

#[test]
#[ignore = "requires an owner-authorized non-root native Linux runner; unavailable is a failure"]
fn native_explicit_proxy_inner_routes_only_to_host_owned_endpoint() {
    let workspace =
        std::env::temp_dir().join(format!("rejentt-explicit-route-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&workspace).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(workspace.clone());
    let endpoint = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let endpoint_addr = endpoint.local_addr().unwrap();
    // Two distinct actual host listeners remain open until the payload exits.
    // A private netns can independently allocate the same numeric proxy port
    // as one of them, so the payload chooses whichever is not that port.
    let negative_a = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let negative_b = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let negative_ports = [
        negative_a.local_addr().unwrap().port(),
        negative_b.local_addr().unwrap().port(),
    ];
    assert_ne!(negative_ports[0], negative_ports[1]);
    let (mut status_reader, status_writer) = status_pipe();
    // The payload is literal argv and checks actual network/FD/filesystem behavior.
    let payload = r#"
import errno, os, socket, sys
port = int(os.environ["REJENTT_EXPLICIT_PROXY_FIXTURE_PORT"])
negative_ports = [int(value) for value in sys.argv[1:]]
outer_port = next(value for value in negative_ports if value != port)
with socket.create_connection(("127.0.0.1", port), timeout=3) as conn:
    conn.sendall(b"ping")
    assert conn.recv(4, socket.MSG_WAITALL) == b"pong"
try:
    socket.create_connection(("127.0.0.1", outer_port), timeout=1)
    raise AssertionError("direct host endpoint was reachable")
except OSError:
    pass
try:
    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    raise AssertionError("standalone Unix socket was available")
except OSError as err:
    assert err.errno == errno.EPERM
for fd in (200, 203, 206, 208, 209):
    try:
        os.fstat(fd)
        raise AssertionError("bootstrap FD survived exec")
    except OSError as err:
        assert err.errno == errno.EBADF
try:
    open("/workspace/should-not-exist", "w")
    raise AssertionError("read-only workspace was writable")
except OSError:
    pass
print("PRIVATE_ROUTE_OK", flush=True)
"#;
    let (mut command, host) = build_linux_explicit_proxy_fixture(
        LinuxExecCommandSpec {
            executable: "/usr/bin/python3".into(),
            arguments: vec![
                "-c".into(),
                payload.into(),
                negative_ports[0].to_string().into(),
                negative_ports[1].to_string().into(),
            ],
            workspace_fd: File::open(&workspace).unwrap(),
            working_directory_fd: None,
            status_fd: status_writer,
            working_directory: ".".into(),
            read_only_paths: Vec::new(),
            filesystem: LinuxExecFilesystemAccess::ReadOnly,
            network: LinuxExecNetworkAccess::Restricted,
        },
        &endpoint,
    )
    .expect("native general Bubblewrap setup must be available");
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("native general Bubblewrap launch");
    drop(command); // release parent copies of captured FDs before waiting for READY

    // The actual listener stays in the private network namespace; the host
    // receives its descriptor, then reaches only the endpoint it owns.
    let relay = thread::spawn(move || -> io::Result<()> {
        let (actual, listener) = host.receive()?;
        assert_eq!(actual, endpoint_addr);
        let mut isolated = accept_until(&listener)?;
        drop(listener);
        let mut upstream = TcpStream::connect_timeout(&actual, WAIT)?;
        upstream.set_read_timeout(Some(WAIT))?;
        upstream.set_write_timeout(Some(WAIT))?;
        let mut request = [0; 4];
        isolated.read_exact(&mut request)?;
        upstream.write_all(&request)?;
        let mut response = [0; 4];
        upstream.read_exact(&mut response)?;
        isolated.write_all(&response)?;
        Ok(())
    });
    let server = thread::spawn(move || -> io::Result<()> {
        let mut conn = accept_until(&endpoint)?;
        let mut request = [0; 4];
        conn.read_exact(&mut request)?;
        assert_eq!(&request, b"ping");
        conn.write_all(b"pong")?;
        Ok(())
    });
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    let relay = relay.join().unwrap();
    let server = server.join().unwrap();
    let mut status = String::new();
    status_reader.read_to_string(&mut status).unwrap();
    assert!(
        output.status.success(),
        "native fixture failed: status={status:?} stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    relay.expect("private listener relay");
    server.expect("actual host endpoint request");
    for listener in [negative_a, negative_b] {
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "unexpected connection reached a host-only negative endpoint"
        );
    }
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "PRIVATE_ROUTE_OK"
    );
    assert!(!workspace.join("should-not-exist").exists());
    let records = status
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert!(
        records.iter().any(|record| record
            .get("child-pid")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|pid| pid > 0)),
        "missing native Bubblewrap child identity"
    );
    assert!(
        records
            .iter()
            .any(|record| record.get("exit-code").and_then(serde_json::Value::as_i64) == Some(0)),
        "missing confirmed native Bubblewrap exit status"
    );
    println!("PRIVATE_ROUTE_OK: actual echo exchange, direct host endpoint denied, standalone AF_UNIX denied, bootstrap descriptors closed, read-only workspace preserved; Bubblewrap status={status}");
}
