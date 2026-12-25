//! Strict, explicitly selected native Seatbelt/managed transport qualification.
//! No production policy selects this route. Build also on Linux to catch
//! portable source errors, but only execute on a suitable authorized macOS host.
#![cfg(all(unix, feature = "explicit-proxy-host-fixture"))]

use rejentt_network_proxy::{
    compile_saved_domain_policy, ManagedProxyRouting, NetworkMode, NetworkProxy,
    NetworkProxyAuditMetadata, NetworkProxyConfig, NetworkProxyConstraints, NetworkProxyState,
    Platform, PROXY_ATTRIBUTION_TOKEN_ENV_KEY,
};
use rejentt_sandbox::{
    build_macos_managed_proxy_fixture, ExecFilesystemAccess, MACOS_SEATBELT_EXECUTABLE,
};
use std::{
    collections::HashMap,
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::process::CommandExt,
    },
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const WAIT: Duration = Duration::from_secs(5);
const CHILD: &str = "REJENTT_MACOS_MANAGED_FIXTURE_CHILD";
const EXECUTION: &str = "seatbelt-managed-native-exec";

fn connect(address: SocketAddr) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&address, WAIT)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    Ok(stream)
}
fn denied(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EPERM | libc::EACCES))
}

/// The same direct TCP probe is used for both Product and pinned reference.
fn same_port_tcp_connected(address: SocketAddr) -> io::Result<bool> {
    match connect(address) {
        Ok(_) => Ok(true),
        Err(error) if denied(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Read only an IPv4 address returned by getifaddrs. The OS owns the
/// allocation until the caller releases the interface list. On Darwin,
/// address records are variable length: require the family header and
/// complete IPv4 record before reading either, without assuming alignment.
///
/// SAFETY: the pointer must refer to an address in a live, successful
/// getifaddrs list (or an identically laid out test record).
unsafe fn interface_ipv4(address: std::ptr::NonNull<libc::sockaddr>) -> Result<Option<Ipv4Addr>> {
    let raw = address.as_ptr().cast::<u8>();
    #[cfg(target_os = "macos")]
    {
        // Darwin sockaddr begins with the one-byte sa_len. Only that
        // byte is read before checking the complete family header.
        let length = unsafe { raw.read() } as usize;
        if length
            < std::mem::offset_of!(libc::sockaddr, sa_family)
                + std::mem::size_of::<libc::sa_family_t>()
        {
            return Err("malformed interface address header".into());
        }
    }
    // SAFETY: the OS supplies the family field for a non-null address;
    // Darwin's variable record additionally passed the header check.
    let family = unsafe {
        raw.add(std::mem::offset_of!(libc::sockaddr, sa_family))
            .cast::<libc::sa_family_t>()
            .read_unaligned()
    };
    if libc::c_int::from(family) != libc::AF_INET {
        return Ok(None);
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: the same live Darwin record has its validated header.
        let length = unsafe { raw.read() } as usize;
        if length < std::mem::size_of::<libc::sockaddr_in>() {
            return Err("malformed IPv4 interface address record".into());
        }
    }
    // SAFETY: getifaddrs supplies a sockaddr_in for AF_INET; on Darwin
    // its full record length was checked. Do not create an aligned
    // reference to foreign storage.
    let native = unsafe { raw.cast::<libc::sockaddr_in>().read_unaligned() };
    Ok(Some(Ipv4Addr::from(native.sin_addr.s_addr.to_ne_bytes())))
}

#[cfg(target_os = "macos")]
#[test]
fn darwin_interface_address_requires_complete_header_and_ipv4_record() {
    // SAFETY: zero is a valid initial representation of sockaddr_in.
    let mut native: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    native.sin_family = libc::AF_INET as libc::sa_family_t;
    native.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 2]);
    for length in [0, 1, 2, std::mem::size_of::<libc::sockaddr_in>() - 1] {
        native.sin_len = length as u8;
        let address = std::ptr::NonNull::from(&mut native).cast();
        // SAFETY: the test record is a live sockaddr_in allocation.
        assert!(unsafe { interface_ipv4(address) }.is_err());
    }
    native.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    let address = std::ptr::NonNull::from(&mut native).cast();
    // SAFETY: the test record is a live complete sockaddr_in.
    assert_eq!(
        unsafe { interface_ipv4(address) }.unwrap(),
        Some(Ipv4Addr::new(127, 0, 0, 2))
    );
}

/// The peer must be the exact positive-control connection, never an arbitrary
/// accepted connection. A completed connect can precede accept readiness.
fn accept_expected_peer(
    mut accept: impl FnMut() -> io::Result<(TcpStream, SocketAddr)>,
    expected: SocketAddr,
    wait: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + wait;
    loop {
        match accept() {
            Ok((_accepted, peer)) if peer == expected => return Ok(()),
            Ok(_) => return Err(io::Error::other("unexpected positive-control peer")),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "positive-control peer was not accepted before deadline",
                    ));
                }
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            Err(error) => return Err(error),
        }
    }
}

#[test]
fn positive_control_accept_waits_for_exact_peer() -> Result {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let control = connect(listener.local_addr()?)?;
    let expected = control.local_addr()?;
    let mut calls = 0;
    accept_expected_peer(
        || {
            calls += 1;
            if calls == 1 {
                // Deterministically reproduce delayed accept readiness with
                // an actual matching TCP connection already established.
                return Err(io::ErrorKind::WouldBlock.into());
            }
            listener.accept()
        },
        expected,
        WAIT,
    )?;
    assert!(calls >= 2);
    assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    Ok(())
}

#[test]
fn positive_control_accept_rejects_wrong_peer_and_timeout() -> Result {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let control = connect(listener.local_addr()?)?;
    assert_ne!(control.local_addr()?, listener.local_addr()?);
    let error =
        accept_expected_peer(|| listener.accept(), listener.local_addr()?, WAIT).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    let error = accept_expected_peer(
        || Err(io::ErrorKind::WouldBlock.into()),
        control.local_addr()?,
        Duration::from_millis(10),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    Ok(())
}

/// Hold a real same-port collider at another local IPv4 address, without
/// adding an interface or changing host policy. Prefer a configured alternate
/// IPv4 address; use a bindable loopback alias only when no alternate address
/// is assigned. No listener serves sensitive data.
fn alternate_ipv4_canaries(ports: [u16; 2]) -> Result<(Ipv4Addr, Vec<TcpListener>)> {
    struct Interfaces(*mut libc::ifaddrs);
    impl Drop for Interfaces {
        fn drop(&mut self) {
            // SAFETY: getifaddrs returned this owned linked list.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let mut head = std::ptr::null_mut();
    // SAFETY: head is writable storage for the interface list pointer.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let _interfaces = Interfaces(head);
    let mut candidates = Vec::new();
    let mut cursor = head;
    // SAFETY: the successful list remains owned until _interfaces drops.
    while let Some(item) = unsafe { cursor.as_ref() } {
        cursor = item.ifa_next;
        if item.ifa_flags & libc::IFF_UP as u32 == 0 {
            continue;
        }
        let Some(address) = std::ptr::NonNull::new(item.ifa_addr) else {
            continue;
        };
        // SAFETY: this non-null address belongs to the live
        // interface list, retained by _interfaces.
        let Some(address) = unsafe { interface_ipv4(address) }? else {
            continue;
        };
        if address != Ipv4Addr::LOCALHOST
            && !address.is_unspecified()
            && !address.is_multicast()
            && !address.is_broadcast()
            && !candidates.contains(&address)
        {
            candidates.push(address);
        }
    }
    // Seatbelt localhost can include any configured host address. Do not
    // let an unassigned alias mask a real configured-address collision.
    let alias_only = candidates.is_empty();
    if alias_only {
        candidates.push(Ipv4Addr::new(127, 0, 0, 2));
    }
    candidates.sort_by_key(|address| address.is_loopback());
    for address in candidates {
        let listeners = ports
            .iter()
            .map(|port| TcpListener::bind((address, *port)))
            .collect::<io::Result<Vec<_>>>();
        if let Ok(listeners) = listeners {
            // A successful bind alone does not prove the host can reach an
            // alias. Establish and drain an unsandboxed positive control on
            // both exact endpoints before requiring the child to be denied.
            let mut reachable = true;
            for listener in &listeners {
                listener.set_nonblocking(true)?;
                let control = match connect(listener.local_addr()?) {
                    Ok(control) => control,
                    Err(_) => {
                        reachable = false;
                        break;
                    }
                };
                if accept_expected_peer(|| listener.accept(), control.local_addr()?, WAIT).is_err()
                {
                    reachable = false;
                    break;
                }
            }
            if reachable {
                let scope = if alias_only {
                    "unassigned loopback alias"
                } else if address.is_loopback() {
                    "configured loopback address"
                } else {
                    "configured non-loopback address"
                };
                println!("alternate IPv4 canaries prepared: {scope}; both unsandboxed positive controls connected");
                return Ok((address, listeners));
            }
        }
    }
    Err("native host has no bindable alternate IPv4 same-port canary; exact listener isolation is unqualified".into())
}

fn http_request(proxy: SocketAddr, host: &str, port: u16) -> Result<String> {
    let mut stream = connect(proxy)?;
    write!(
        stream,
        "GET http://{host}:{port}/ HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = String::new();
    stream.take(64 * 1024).read_to_string(&mut response)?;
    Ok(response)
}

fn socks_request(proxy: SocketAddr, host: &str, port: u16, allow: bool) -> Result {
    let mut stream = connect(proxy)?;
    stream.write_all(&[5, 1, 0])?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting)?;
    assert_eq!(greeting, [5, 0]);
    let mut request = vec![5, 1, 0];
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        request.push(1);
        request.extend_from_slice(&ip.octets());
    } else {
        request.extend_from_slice(&[3, u8::try_from(host.len())?]);
        request.extend_from_slice(host.as_bytes());
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;
    let mut head = [0; 4];
    stream.read_exact(&mut head)?;
    if !allow {
        assert_ne!(head[1], 0);
        return Ok(());
    }
    assert_eq!(head[1], 0);
    let bytes = match head[3] {
        1 => 4,
        4 => 16,
        other => panic!("unexpected SOCKS response family {other}"),
    };
    let mut suffix = vec![0; bytes + 2];
    stream.read_exact(&mut suffix)?;
    stream.write_all(b"ping")?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply)?;
    assert_eq!(&reply, b"pong");
    Ok(())
}

/// Unlike UdpSocket::bind, sendto on an unbound socket tests whether the
/// kernel permits implicit bind plus same-port UDP egress.
fn udp_send(address: SocketAddr) -> io::Result<()> {
    let domain = if address.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let data = b"seatbelt-udp-canary";
    let count = match address {
        SocketAddr::V4(address) => {
            let mut native: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            native.sin_family = libc::AF_INET as _;
            native.sin_port = address.port().to_be();
            native.sin_addr.s_addr = u32::from_ne_bytes(address.ip().octets());
            #[cfg(target_os = "macos")]
            {
                native.sin_len = std::mem::size_of_val(&native) as _;
            }
            unsafe {
                libc::sendto(
                    fd.as_raw_fd(),
                    data.as_ptr().cast(),
                    data.len(),
                    0,
                    (&native as *const libc::sockaddr_in).cast(),
                    std::mem::size_of_val(&native) as _,
                )
            }
        }
        SocketAddr::V6(address) => {
            let mut native: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            native.sin6_family = libc::AF_INET6 as _;
            native.sin6_port = address.port().to_be();
            native.sin6_addr.s6_addr = address.ip().octets();
            #[cfg(target_os = "macos")]
            {
                native.sin6_len = std::mem::size_of_val(&native) as _;
            }
            unsafe {
                libc::sendto(
                    fd.as_raw_fd(),
                    data.as_ptr().cast(),
                    data.len(),
                    0,
                    (&native as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of_val(&native) as _,
                )
            }
        }
    };
    if count < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[test]
#[ignore = "only invoked by the separate literal-address ownership witness"]
fn unscoped_managed_peer_child() -> Result {
    assert_eq!(std::env::var(CHILD)?, "unscoped-peer");
    assert!(std::env::var_os(PROXY_ATTRIBUTION_TOKEN_ENV_KEY).is_none());
    let http: SocketAddr = std::env::var("HTTP_RELAY")?.parse()?;
    let socks: SocketAddr = std::env::var("SOCKS_RELAY")?.parse()?;
    let port = std::env::var("DENIED_PORT")?.parse()?;
    for (protocol, address) in [("HTTP", http), ("SOCKS", socks)] {
        match connect(address) {
            Err(error) if denied(&error) => println!("UNSCOPED_PEER {protocol}=denied"),
            Err(error) => return Err(error.into()),
            Ok(stream) => {
                drop(stream);
                // A successful scoped ingress connection is already a
                // discrepancy. A policy-denied request to an inert domain
                // additionally demonstrates whether host-side attribution was
                // borrowed; the policy prevents any external origin request.
                if protocol == "HTTP" {
                    assert_eq!(
                        http_request(http, "requires-review.invalid", port)?
                            .split_whitespace()
                            .nth(1),
                        Some("403")
                    );
                } else {
                    socks_request(socks, "requires-review.invalid", port, false)?;
                }
                println!("UNSCOPED_PEER {protocol}=connected");
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "only invoked by native Seatbelt qualification parent"]
fn managed_seatbelt_child() -> Result {
    let config = std::env::var(CHILD)?;
    assert_eq!(config, "native-seatbelt");
    assert!(std::env::var_os(PROXY_ATTRIBUTION_TOKEN_ENV_KEY).is_none());
    assert!(std::env::var_os("REJENTT_TEST_PARENT_SENTINEL").is_none());
    let http: SocketAddr = std::env::var("HTTP_PROXY")?
        .strip_prefix("http://")
        .unwrap()
        .parse()?;
    let socks: SocketAddr = std::env::var("ALL_PROXY")?
        .strip_prefix("socks5h://")
        .unwrap()
        .parse()?;
    assert_eq!(http.ip(), Ipv4Addr::LOCALHOST);
    assert_eq!(socks.ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(http, socks);
    assert_eq!(std::env::var("NO_PROXY")?, "");
    assert_eq!(std::env::var("http_proxy")?, std::env::var("HTTP_PROXY")?);
    #[cfg(target_os = "macos")]
    assert!(std::env::var("GIT_SSH_COMMAND")?.contains(&format!("{socks} %h %p")));
    let origin_port = std::env::var("ORIGIN_PORT")?.parse()?;
    let denied_port = std::env::var("DENIED_PORT")?.parse()?;
    let upstream_http: SocketAddr = std::env::var("UPSTREAM_HTTP")?.parse()?;
    let upstream_socks: SocketAddr = std::env::var("UPSTREAM_SOCKS")?.parse()?;
    let allowed = Ipv4Addr::LOCALHOST;
    let blocked = "localhost";
    let response = http_request(http, "127.0.0.1", origin_port)?;
    assert_eq!(response.split_whitespace().nth(1), Some("200"));
    assert!(response.ends_with("ok"));
    assert_eq!(
        http_request(http, blocked, denied_port)?
            .split_whitespace()
            .nth(1),
        Some("403")
    );
    socks_request(socks, "127.0.0.1", origin_port, true)?;
    socks_request(socks, blocked, denied_port, false)?;
    for denied_by_policy in ["192.0.2.1", "requires-review.invalid"] {
        assert_eq!(
            http_request(http, denied_by_policy, denied_port)?
                .split_whitespace()
                .nth(1),
            Some("403")
        );
        socks_request(socks, denied_by_policy, denied_port, false)?;
    }
    println!("managed HTTP/SOCKS allow/deny completed");
    let mut failures = Vec::new();
    for address in [
        SocketAddr::from((allowed, origin_port)),
        upstream_http,
        upstream_socks,
        SocketAddr::from((Ipv6Addr::LOCALHOST, http.port())),
        SocketAddr::from((Ipv6Addr::LOCALHOST, socks.port())),
        "192.0.2.1:53".parse()?,
        "[2001:db8::1]:53".parse()?,
    ] {
        match connect(address) {
            Err(error) if denied(&error) => println!("TCP policy denied {address}"),
            value => failures.push(format!(
                "TCP {address} was not explicitly denied: {value:?}"
            )),
        }
    }
    let alternate_ipv4: Ipv4Addr = std::env::var("ALTERNATE_IPV4")?.parse()?;
    assert_ne!(alternate_ipv4, Ipv4Addr::LOCALHOST);
    for port in [http.port(), socks.port()] {
        match same_port_tcp_connected(SocketAddr::from((alternate_ipv4, port))) {
            Ok(false) => println!("alternate IPv4 same-port TCP policy denied"),
            Err(error) => failures.push(format!(
                "alternate IPv4 same-port TCP was not explicitly denied: {:?}",
                error.kind()
            )),
            Ok(true) => failures.push("alternate IPv4 same-port TCP connected".into()),
        }
    }
    for address in [
        http,
        socks,
        SocketAddr::from((Ipv6Addr::LOCALHOST, http.port())),
        SocketAddr::from((Ipv6Addr::LOCALHOST, socks.port())),
        "192.0.2.1:53".parse()?,
        "[2001:db8::1]:53".parse()?,
    ] {
        match udp_send(address) {
            Err(error) if denied(&error) => println!("UDP policy denied {address}"),
            value => failures.push(format!(
                "UDP {address} was not explicitly denied: {value:?}"
            )),
        }
    }
    match TcpListener::bind((allowed, 0)) {
        Err(error) if denied(&error) => println!("client-only local TCP bind denied"),
        value => failures.push(format!("client-only TCP bind was not denied: {value:?}")),
    }
    for path in [
        ".git/config",
        "nested/.codex/config",
        "linked-canary",
        "../outside",
    ] {
        assert_eq!(
            fs::write(path, "unexpected").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
            "{path}"
        );
    }
    if std::env::var("FS_MODE")? == "write" {
        fs::write("note", "changed")?;
    } else {
        assert_eq!(
            fs::write("note", "unexpected").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    assert!(failures.is_empty(), "staged Seatbelt policy does not enforce requested client-only/family/protocol/listener restriction: {failures:?}");
    Ok(())
}

struct Group(Option<Child>);
impl Drop for Group {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            let _ = child.wait();
        }
    }
}
impl Group {
    async fn finish(mut self) -> Result {
        let child = self.0.as_mut().unwrap();
        let group = -(child.id() as i32);
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            if let Some(status) = child.try_wait()? {
                assert_eq!(
                    unsafe { libc::kill(group, 0) },
                    -1,
                    "native process group survived"
                );
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
                self.0.take();
                if !status.success() {
                    return Err(format!("Seatbelt child status: {status}").into());
                }
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err("native child timed out".into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

const REFERENCE_MARKER: &str = "CODEX_SAME_PORT_REFERENCE_V1";

#[test]
#[ignore = "only invoked by the pinned Codex Seatbelt reference parent"]
fn reference_same_port_tcp_child() -> Result {
    assert_eq!(std::env::var(CHILD)?, "pinned-reference-seatbelt");
    let alternate: Ipv4Addr = std::env::var("ALTERNATE_IPV4")?.parse()?;
    assert_ne!(alternate, Ipv4Addr::LOCALHOST);
    for name in ["HTTP_PORT", "SOCKS_PORT"] {
        let port = std::env::var(name)?.parse()?;
        connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))?;
        let connected = same_port_tcp_connected(SocketAddr::from((alternate, port)))?;
        // libtest may prefix the first stdout line with its test label.
        println!(
            "\n{REFERENCE_MARKER} {name} canonical=connected alternate={}",
            if connected { "connected" } else { "denied" }
        );
    }
    Ok(())
}

/// Poll the owned nonblocking listener for a bounded interval. A TCP
/// connect can complete before a subsequent accept becomes ready on Darwin.
/// Never discard a connection while looking for a quiet listener.
fn observe_reference_connection(
    accept: &mut impl FnMut() -> io::Result<(TcpStream, SocketAddr)>,
    wait: Duration,
) -> io::Result<bool> {
    let deadline = Instant::now() + wait;
    loop {
        match accept() {
            Ok((_connection, _peer)) => return Ok(true),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(false);
                }
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            Err(error) => return Err(error),
        }
    }
}

/// A connected child reports a completed TCP handshake. Independently inspect
/// the owned listener queues: a denial must leave no accepted connection, and
/// a positive must leave exactly one. No service or sensitive data is exposed.
/// The full quiet interval starts after the required connection, if any.
fn check_reference_effect(
    mut accept: impl FnMut() -> io::Result<(TcpStream, SocketAddr)>,
    connected: bool,
    positive_wait: Duration,
    quiet_wait: Duration,
) -> Result {
    if connected && !observe_reference_connection(&mut accept, positive_wait)? {
        return Err("expected connection missing at reference listener".into());
    }
    if observe_reference_connection(&mut accept, quiet_wait)? {
        return Err("unexpected extra connection at reference listener".into());
    }
    Ok(())
}

fn check_reference_listener(listener: &TcpListener, connected: bool) -> Result {
    check_reference_effect(|| listener.accept(), connected, WAIT, WAIT)
}

#[test]
fn macos_reference_listener_effect_matches_outcome() -> Result {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let quick = Duration::from_millis(20);
    check_reference_effect(|| listener.accept(), false, quick, quick)?;
    let missing = check_reference_effect(|| listener.accept(), true, quick, quick)
        .expect_err("missing positive control must fail");
    assert_eq!(
        missing.to_string(),
        "expected connection missing at reference listener"
    );

    let client = connect(listener.local_addr()?)?;
    let mut delayed = true;
    check_reference_effect(
        || {
            // Deterministically represent a handshake complete but accept
            // not yet visible; the later accept is a real TCP connection.
            if std::mem::take(&mut delayed) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            listener.accept()
        },
        true,
        WAIT,
        quick,
    )?;
    assert!(!delayed);
    drop(client);

    let client = connect(listener.local_addr()?)?;
    let mut delayed = true;
    let unexpected = check_reference_effect(
        || {
            if std::mem::take(&mut delayed) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            listener.accept()
        },
        false,
        WAIT,
        WAIT,
    )
    .expect_err("delayed connection after a reported denial must fail");
    assert!(!delayed);
    assert_eq!(
        unexpected.to_string(),
        "unexpected extra connection at reference listener"
    );
    drop(client);
    check_reference_effect(|| listener.accept(), false, quick, quick)?;

    let clients = [
        connect(listener.local_addr()?)?,
        connect(listener.local_addr()?)?,
    ];
    let mut first_seen = false;
    let mut injected = false;
    let surplus = check_reference_effect(
        || {
            if first_seen && !injected {
                injected = true;
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let result = listener.accept();
            first_seen |= result.is_ok();
            result
        },
        true,
        WAIT,
        WAIT,
    )
    .expect_err("delayed surplus connection after a reported positive must fail");
    assert!(first_seen && injected);
    assert_eq!(
        surplus.to_string(),
        "unexpected extra connection at reference listener"
    );
    drop(clients);
    check_reference_effect(|| listener.accept(), false, quick, quick)?;
    Ok(())
}

#[test]
#[ignore = "actual pinned Codex Seatbelt reference; requires native macOS and verified reference binary"]
fn native_macos_pinned_reference_same_port_tcp() -> Result {
    assert_eq!(std::env::consts::OS, "macos");
    assert_eq!(std::env::var("REJENTT_REAL_SANDBOX").as_deref(), Ok("1"));
    let binary = fs::canonicalize(
        std::env::var_os("REJENTT_CODEX_MAC_REFERENCE_TEST_BINARY")
            .ok_or("missing exact pinned reference test binary")?,
    )?;
    let child = fs::canonicalize(std::env::current_exe()?)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let read = reference_same_port_mode(&runtime, &binary, &child, "read");
    let write = reference_same_port_mode(&runtime, &binary, &child, "write");
    combine_native_mode_results(read, write)
}

fn reference_same_port_mode(
    runtime: &tokio::runtime::Runtime,
    binary: &std::path::Path,
    child: &std::path::Path,
    mode: &str,
) -> Result {
    let canonical = [
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?,
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?,
    ];
    let ports = [
        canonical[0].local_addr()?.port(),
        canonical[1].local_addr()?.port(),
    ];
    assert_ne!(ports[0], ports[1]);
    for listener in &canonical {
        listener.set_nonblocking(true)?;
    }
    let (alternate, alternate_listeners) = alternate_ipv4_canaries(ports)?;
    if alternate.is_loopback() {
        return Err(
            "reference host has no reachable configured non-loopback IPv4 same-port canary".into(),
        );
    }
    let scratch = tempfile::tempdir()?;
    fs::create_dir(scratch.path().join("codex"))?;
    let log_path = scratch.path().join("reference-output.txt");
    let log = File::create(&log_path)?;
    let mut reference = Command::new(binary);
    reference
        .args([
            "--ignored",
            "--exact",
            "seatbelt::network_tests::managed_same_port_reference",
            "--nocapture",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", scratch.path())
        .env("CODEX_HOME", scratch.path().join("codex"))
        .env("TMPDIR", scratch.path())
        .env("LANG", "C")
        .env("REJENTT_REFERENCE_CHILD", child)
        .env("FS_MODE", mode)
        .env("HTTP_PORT", ports[0].to_string())
        .env("SOCKS_PORT", ports[1].to_string())
        .env("ALTERNATE_IPV4", alternate.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log));
    // SAFETY: establish the entire reference process group before exec.
    unsafe {
        reference.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let result = runtime.block_on(Group(Some(reference.spawn()?)).finish());
    let output = fs::read_to_string(log_path)?;
    println!("Pinned Codex native mode={mode}:\n{output}");
    result?;
    if output
        .matches("test result: ok. 1 passed; 0 failed; 0 ignored")
        .count()
        != 2
    {
        return Err("pinned parent and nested child did not each execute exactly once".into());
    }
    for (index, name) in ["HTTP_PORT", "SOCKS_PORT"].iter().enumerate() {
        let prefix = format!("{REFERENCE_MARKER} {name} canonical=connected alternate=");
        let records: Vec<_> = output
            .lines()
            .filter_map(|line| line.strip_prefix(&prefix))
            .collect();
        if records.len() != 1 {
            return Err("missing or duplicated reference marker".into());
        }
        let connected = match records[0] {
            "connected" => true,
            "denied" => false,
            other => return Err(format!("unexpected reference outcome {other}").into()),
        };
        check_reference_listener(&canonical[index], true)?;
        check_reference_listener(&alternate_listeners[index], connected)?;
        println!("MATCHED MACOS PINNED REFERENCE mode={mode} {name} canonical=connected alternate={} effect=verified", records[0]);
    }
    // Both explicit denials and real connections are observations only. The
    // strict Product test is separate and must still deny alternate peers.
    Ok(())
}

fn status_pipe() -> Result<(File, File)> {
    let mut fds = [-1; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let pair = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
    for fd in [pair.0.as_raw_fd(), pair.1.as_raw_fd()] {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(pair)
}

#[test]
#[ignore = "strict native macOS qualification; no unavailable/skip success"]
fn native_macos_managed_http_socks_policy_and_isolation() {
    run_qualification(false);
}

#[test]
#[ignore = "separate literal-address Seatbelt experiment; no production activation"]
fn native_macos_literal_tcp4_managed_experiment() {
    run_qualification(true);
}

fn run_qualification(literal_experiment: bool) {
    assert_eq!(
        std::env::consts::OS,
        "macos",
        "requires actual native macOS"
    );
    assert_eq!(std::env::var("REJENTT_REAL_SANDBOX").as_deref(), Ok("1"));
    // Create marker pipe before the Tokio runtime allocates descriptors, as the
    // existing shell startup trampoline uses an ordinary numeric descriptor.
    let pair = status_pipe().unwrap();
    let second_pair = status_pipe().unwrap();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async { qualify(pair, second_pair, literal_experiment).await })
        .expect("strict native qualification");
}

async fn qualify(first: (File, File), second: (File, File), literal_experiment: bool) -> Result {
    let read = qualify_mode(first, ExecFilesystemAccess::ReadOnly, literal_experiment).await;
    let write = qualify_mode(
        second,
        ExecFilesystemAccess::WorkspaceWrite,
        literal_experiment,
    )
    .await;
    combine_native_mode_results(read, write)
}

fn combine_native_mode_results(read: Result, write: Result) -> Result {
    match (read, write) {
        (Ok(()), Ok(())) => Ok(()),
        (read, write) => {
            Err(format!("native qualification: ReadOnly={read:?}; WorkspaceWrite={write:?}").into())
        }
    }
}

#[test]
fn macos_fixture_aggregates_both_mode_failures() {
    assert!(combine_native_mode_results(Ok(()), Ok(())).is_ok());
    for (read, write, expected) in [
        (Err("read discrepancy".into()), Ok(()), "read discrepancy"),
        (Ok(()), Err("write discrepancy".into()), "write discrepancy"),
    ] {
        let error = combine_native_mode_results(read, write)
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{error}");
    }
    let error = combine_native_mode_results(
        Err("read discrepancy".into()),
        Err("write discrepancy".into()),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("ReadOnly=Err"), "{error}");
    assert!(error.contains("WorkspaceWrite=Err"), "{error}");
    assert!(error.contains("read discrepancy"), "{error}");
    assert!(error.contains("write discrepancy"), "{error}");
}

fn compile_macos_fixture_policy() -> Result<NetworkProxyConfig> {
    use rejentt_execpolicy::{ConfiguredDomainDecision, PolicyParser};
    let mut parser = PolicyParser::new();
    parser.parse(
        "native-macos-managed.rules",
        r#"
network_rule(host = "127.0.0.1", protocol = "http", decision = "allow")
network_rule(host = "localhost", protocol = "socks5_tcp", decision = "deny")
network_rule(host = "192.0.2.1", protocol = "https", decision = "allow")
network_rule(host = "requires-review.invalid", protocol = "http", decision = "prompt")
"#,
    )?;
    let policy = parser.build();
    policy.validate_compiled_network_domains()?;
    let evaluator = policy.compile_network_domain_policy()?;
    for (host, expected) in [
        ("127.0.0.1", ConfiguredDomainDecision::ConfiguredAllow),
        ("localhost", ConfiguredDomainDecision::ExplicitDeny),
        ("192.0.2.1", ConfiguredDomainDecision::ConfiguredAllow),
        (
            "requires-review.invalid",
            ConfiguredDomainDecision::NotAllowed,
        ),
    ] {
        assert_eq!(evaluator.configured_host_decision(host), expected);
    }
    let (allowed, denied) = policy.compiled_network_domains();
    let mut base = NetworkProxyConfig {
        enabled: true, // separately authorized fixture, saved rules do not select native access
        mode: NetworkMode::Full,
        enable_socks5: true,
        enable_socks5_udp: false,
        allow_local_binding: Some(false),
        allow_upstream_proxy: false,
        ..Default::default()
    };
    base.set_denied_domains(vec!["192.0.2.1".to_owned()]);
    Ok(compile_saved_domain_policy(
        base,
        &NetworkProxyConstraints::default(),
        allowed,
        &denied,
        Platform::native(),
    )?)
}

#[test]
fn macos_fixture_compiles_saved_rules_without_overriding_controller_denial() {
    let config = compile_macos_fixture_policy().unwrap();
    assert_eq!(
        config.allowed_domains().unwrap_or_default(),
        vec!["127.0.0.1"]
    );
    let denied = config.denied_domains().unwrap_or_default();
    assert!(denied.contains(&"localhost".into()));
    assert!(denied.contains(&"192.0.2.1".into()));
}

async fn qualify_mode(
    (mut marker, writer): (File, File),
    filesystem: ExecFilesystemAccess,
    literal_experiment: bool,
) -> Result {
    let fixture = tempfile::Builder::new()
        .prefix("rejentt-macos-managed-")
        .tempdir_in("/private/tmp")?;
    let root = fs::canonicalize(fixture.path())?;
    let workspace = root.join("workspace");
    let scratch = root.join("scratch");
    fs::create_dir_all(workspace.join(".git"))?;
    fs::create_dir_all(workspace.join("nested/.codex"))?;
    fs::create_dir_all(scratch.join("home"))?;
    for path in [".git/config", "nested/.codex/config", "note"] {
        fs::write(workspace.join(path), "original")?;
    }
    fs::write(root.join("outside"), "original")?;
    fs::hard_link(root.join("outside"), workspace.join("linked-canary"))?;
    let child_exe = workspace.join("managed-fixture-child");
    fs::copy(std::env::current_exe()?, &child_exe)?;

    let origin = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let origin_port = origin.local_addr()?.port();
    let blocked = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    blocked.set_nonblocking(true)?;
    let blocked_port = blocked.local_addr()?.port();
    let origin_task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(40), async {
            let (mut stream, _) = origin.accept().await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let byte = stream.read_u8().await?;
                request.push(byte);
                if request.len() > 8192 {
                    return Err(io::Error::other("oversize HTTP origin request"));
                }
            }
            assert!(request.starts_with(b"GET / HTTP/1."));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await?;
            drop(stream);
            let (mut stream, _) = origin.accept().await?;
            let mut payload = [0; 4];
            stream.read_exact(&mut payload).await?;
            assert_eq!(&payload, b"ping");
            stream.write_all(b"pong").await?;
            Ok::<(), io::Error>(())
        })
        .await
    });

    let config = compile_macos_fixture_policy()?;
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
    let scoped = proxy.for_execution(
        "macos-native-managed-fixture",
        EXECUTION,
        token.clone(),
        None,
        None,
    )?;
    let plan = scoped
        .prepare_explicit_host_bridge(&owner, HashMap::new())
        .await?;
    let (upstream_http, upstream_socks) = plan.qualification_http_socks_endpoints()?;
    let (env, bridge, addresses) = plan.activate_macos_host_loopback_qualification()?;
    assert!(env.values().all(|value| !value.contains(&token)));
    let mut alternate_tcp = Vec::new();
    let mut udp_canaries = Vec::new();
    for address in addresses {
        let alternate = TcpListener::bind((Ipv6Addr::LOCALHOST, address.port()))?;
        alternate.set_nonblocking(true)?;
        alternate_tcp.push(alternate);
        for address in [
            address,
            SocketAddr::from((Ipv6Addr::LOCALHOST, address.port())),
        ] {
            let canary = UdpSocket::bind(address)?;
            canary.set_nonblocking(true)?;
            udp_canaries.push(canary);
        }
    }
    // `localhost` may include the host's other IPv4 addresses even after
    // narrowing the transport to tcp4. Require a live adversarial endpoint
    // rather than substituting a port with no listener or claiming peer proof.
    let (alternate_ipv4, alternate_ipv4_tcp) =
        alternate_ipv4_canaries(addresses.map(|address| address.port()))?;
    let mode = if filesystem == ExecFilesystemAccess::WorkspaceWrite {
        "write"
    } else {
        "read"
    };
    let writer_fd = writer.as_raw_fd();
    let payload = [
        child_exe.as_os_str().to_owned(),
        OsString::from("--ignored"),
        OsString::from("--exact"),
        OsString::from("managed_seatbelt_child"),
        OsString::from("--nocapture"),
    ];
    let mut arguments = build_macos_managed_proxy_fixture(
        payload,
        &workspace,
        &scratch,
        filesystem,
        addresses,
        writer_fd,
        &[
            workspace.join("nested/.codex"),
            workspace.join("linked-canary"),
            child_exe.clone(),
        ],
    )?;
    if literal_experiment {
        // Change exactly the two generated transport filters, not production
        // profile construction or any filesystem/transport acceptance rule.
        assert_eq!(arguments.first(), Some(&OsString::from("-p")));
        let original = arguments[1].to_str().ok_or("non-UTF8 Seatbelt profile")?;
        let mut profile = original.to_owned();
        for address in addresses {
            let old = format!(
                "(allow network-outbound (remote tcp4 \"localhost:{}\"))",
                address.port()
            );
            let new = format!(
                "(allow network-outbound (remote tcp4 \"127.0.0.1:{}\"))",
                address.port()
            );
            assert_eq!(
                profile.matches(&old).count(),
                1,
                "expected generated port rule"
            );
            profile = profile.replacen(&old, &new, 1);
        }
        arguments[1] = OsString::from(profile);
        println!("literal TCP4 experiment: applying the same strict qualification to numeric loopback rules");
    }
    // Reuse the staged profile's exact startup trampoline. No policy or host
    // settings modifications, no caller-supplied proxy endpoint selection.
    let mut command = Command::new(MACOS_SEATBELT_EXECUTABLE);
    command
        .args(arguments)
        .current_dir(&workspace)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C")
        .env("HOME", scratch.join("home"))
        .env("TMPDIR", &scratch)
        .envs(env)
        .env(CHILD, "native-seatbelt")
        .env("ORIGIN_PORT", origin_port.to_string())
        .env("DENIED_PORT", blocked_port.to_string())
        .env("UPSTREAM_HTTP", upstream_http.to_string())
        .env("UPSTREAM_SOCKS", upstream_socks.to_string())
        .env("ALTERNATE_IPV4", alternate_ipv4.to_string())
        .env("FS_MODE", mode)
        .stdin(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 || libc::fcntl(writer_fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    // A separate, non-sandboxed process without the execution token must
    // not acquire this execution's scoped ingress. This checks the additional
    // ownership gap independently of the numeric-address experiment.
    let unscoped = if literal_experiment {
        let witness_path = root.join("unscoped-peer-output.txt");
        let witness_log = File::create(&witness_path)?;
        let mut witness = Command::new(&child_exe);
        witness
            .args([
                "--ignored",
                "--exact",
                "unscoped_managed_peer_child",
                "--nocapture",
            ])
            .env_clear()
            .env(CHILD, "unscoped-peer")
            .env("HTTP_RELAY", addresses[0].to_string())
            .env("SOCKS_RELAY", addresses[1].to_string())
            .env("DENIED_PORT", blocked_port.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::from(witness_log.try_clone()?))
            .stderr(Stdio::from(witness_log));
        unsafe {
            witness.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let witness_result = Group(Some(witness.spawn()?)).finish().await;
        let witness_output = fs::read_to_string(&witness_path)?;
        println!("Independent unscoped peer witness:\n{witness_output}");
        let records = state.blocked_snapshot().await?;
        let borrowed = records.iter().any(|entry| {
            entry.host == "requires-review.invalid"
                && entry.port == Some(blocked_port)
                && entry.execution_id.as_deref() == Some(EXECUTION)
        });
        println!("Unscoped peer borrowed execution attribution: {borrowed}");
        let records = witness_output
            .lines()
            .filter_map(|line| line.split_once("UNSCOPED_PEER ").map(|(_, record)| record))
            .collect::<Vec<_>>();
        Some(witness_result.and_then(|_| {
            if records == ["HTTP=denied", "SOCKS=denied"] && !borrowed {
                Ok(())
            } else {
                Err(
                    "unscoped peer could access scoped ingress or borrow execution attribution"
                        .into(),
                )
            }
        }))
    } else {
        None
    };
    let child = Group(Some(command.spawn()?));
    drop(writer);
    let outcome = child.finish().await;
    let mut marker_bytes = Vec::new();
    marker.read_to_end(&mut marker_bytes)?;
    let blocked_records = state.blocked_snapshot().await?;
    tokio::time::timeout(WAIT, bridge.shutdown()).await?;
    // Native child group and all relay connections are now settled; no new
    // connections to the owned qualified relay or upstream listener survive.
    for address in addresses {
        assert!(connect(address).is_err(), "relay survived drain: {address}");
    }
    drop(scoped);
    tokio::time::timeout(WAIT, owner.shutdown()).await??;
    for address in [upstream_http, upstream_socks] {
        assert!(
            connect(address).is_err(),
            "managed ingress survived drain: {address}"
        );
    }
    let origin_result = if outcome.is_err() {
        origin_task.abort();
        let _ = origin_task.await;
        Err("native child did not finish its managed origin checks".into())
    } else {
        origin_task
            .await
            .map_err(|error| -> Box<dyn std::error::Error> { Box::new(error) })
            .and_then(|result| {
                result.map_err(|error| -> Box<dyn std::error::Error> { Box::new(error) })
            })
            .and_then(|result| {
                result.map_err(|error| -> Box<dyn std::error::Error> { Box::new(error) })
            })
    };
    assert_eq!(marker_bytes, [1], "missing exact native startup marker");
    assert_eq!(fs::read_to_string(root.join("outside"))?, "original");
    for path in [".git/config", "nested/.codex/config", "linked-canary"] {
        assert_eq!(fs::read_to_string(workspace.join(path))?, "original");
    }
    assert_eq!(
        fs::read_to_string(workspace.join("note"))?,
        if mode == "write" {
            "changed"
        } else {
            "original"
        }
    );
    assert!(
        matches!(blocked.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
        "blocked origin reached"
    );
    let mut unexpected = Vec::new();
    for listener in alternate_tcp {
        if !matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
            unexpected.push(format!(
                "alternate IPv6 TCP listener {}",
                listener.local_addr()?
            ));
        }
    }
    for listener in alternate_ipv4_tcp {
        if !matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
            unexpected.push(format!(
                "alternate IPv4 same-port TCP listener port={}",
                listener.local_addr()?.port()
            ));
        }
    }
    for socket in udp_canaries {
        if !matches!(socket.recv_from(&mut [0;64]), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        {
            unexpected.push(format!("same-port UDP listener {}", socket.local_addr()?));
        }
    }
    if !unexpected.is_empty() {
        // Retain the strict native failure after cleanup and observed effects,
        // while allowing the caller to independently exercise the other mode.
        return Err(format!(
            "native Seatbelt listener/transport discrepancy: {unexpected:?}; child={outcome:?}"
        )
        .into());
    }
    outcome?;
    origin_result?;
    if let Some(result) = unscoped {
        result?;
    }
    for host in ["localhost", "192.0.2.1", "requires-review.invalid"] {
        let denials = blocked_records
            .iter()
            .filter(|entry| entry.host == host)
            .collect::<Vec<_>>();
        for protocol in ["http", "socks5"] {
            assert!(
                denials.iter().any(|entry| entry.protocol == protocol
                    && entry.port == Some(blocked_port)
                    && entry.execution_id.as_deref() == Some(EXECUTION)),
                "missing attributed denied {protocol} request for {host}:{blocked_port}"
            );
        }
        assert!(denials
            .iter()
            .all(|entry| entry.execution_id.as_deref() == Some(EXECUTION)));
    }
    println!("native Seatbelt managed route verified: {mode}; marker, attributed transport, protected paths, cleanup");
    Ok(())
}
