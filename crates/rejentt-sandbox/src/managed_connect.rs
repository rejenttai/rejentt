//! Strict destination contract and HTTP CONNECT parsing for the optional managed route.
//!
//! The public request is deliberately narrower than the eventual network policy vocabulary: it
//! binds one canonical DNS name and one TCP port. This module does not create grants or launch a
//! broker; callers must use the existing Tools authorization boundary before selecting it.

use std::net::IpAddr;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;

/// One exact DNS name and TCP port permitted by a managed CONNECT request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedConnectPolicy {
    hostname: String,
    port: NonZeroU16,
}

/// Why an exact managed CONNECT policy is invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedConnectPolicyError {
    InvalidHostname,
    InvalidPort,
}

impl ManagedConnectPolicy {
    /// Canonicalize a DNS hostname to lowercase ASCII and bind it to a nonzero TCP port.
    ///
    /// This rejects IP literals and ambiguous or non-ASCII host spellings. IDNA conversion must
    /// be explicit at the caller boundary; the sandbox never guesses how a Unicode name maps to
    /// DNS.
    pub fn new(hostname: &str, port: u16) -> Result<Self, ManagedConnectPolicyError> {
        let hostname = canonical_dns_name(hostname)?;
        let port = NonZeroU16::new(port).ok_or(ManagedConnectPolicyError::InvalidPort)?;
        Ok(Self { hostname, port })
    }

    /// Canonical lowercase DNS name.
    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    /// Exact authorized TCP port.
    pub fn port(&self) -> u16 {
        self.port.get()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn permits(&self, hostname: &str, port: u16) -> bool {
        canonical_dns_name(hostname).is_ok_and(|name| name == self.hostname) && port == self.port()
    }
}

/// A parsed CONNECT request with a canonical DNS target.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ConnectRequest {
    pub(crate) hostname: String,
    pub(crate) port: u16,
}

#[cfg(target_os = "linux")]
pub(crate) const MAX_CONNECT_HEADER_BYTES: usize = 8 * 1024;
#[cfg(target_os = "linux")]
pub(crate) const MAX_CONNECT_HEADERS: usize = 32;
#[cfg(target_os = "linux")]
const MAX_RESOLVED_ADDRESSES: usize = 8;
#[cfg(target_os = "linux")]
const FIXED_MAX_ACCEPTED: usize = 64;
#[cfg(target_os = "linux")]
const FIXED_MAX_RELAY_BYTES: usize = 32 * 1024 * 1024;

pub(crate) fn canonical_dns_name(value: &str) -> Result<String, ManagedConnectPolicyError> {
    if value.is_empty()
        || value.len() > 254
        || !value.is_ascii()
        || value.bytes().any(|byte| {
            byte.is_ascii_whitespace()
                || matches!(
                    byte,
                    b'/' | b'\\' | b'@' | b'[' | b']' | b':' | b'%' | b'?' | b'#'
                )
        })
    {
        return Err(ManagedConnectPolicyError::InvalidHostname);
    }

    let without_root_dot = value.strip_suffix('.').unwrap_or(value);
    if without_root_dot.is_empty() || without_root_dot.len() > 253 {
        return Err(ManagedConnectPolicyError::InvalidHostname);
    }
    let lowered = without_root_dot.to_ascii_lowercase();
    if lowered.parse::<IpAddr>().is_ok()
        || lowered
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        || !lowered.contains('.')
    {
        return Err(ManagedConnectPolicyError::InvalidHostname);
    }
    let valid = lowered.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    if !valid {
        return Err(ManagedConnectPolicyError::InvalidHostname);
    }
    Ok(lowered)
}

#[cfg(target_os = "linux")]
fn absolute_dns_name(hostname: &str) -> String {
    // A trailing root label prevents libc resolver search domains from changing the meaning of
    // an exact user-approved name after a direct lookup misses.
    format!("{hostname}.")
}

#[cfg(target_os = "linux")]
pub(crate) fn parse_connect_request(bytes: &[u8]) -> Result<ConnectRequest, ()> {
    parse_connect_request_with(bytes, parse_authority)
}

#[cfg(target_os = "linux")]
fn parse_connect_request_with(
    bytes: &[u8],
    parse_target: impl Fn(&str) -> Result<(String, u16), ()>,
) -> Result<ConnectRequest, ()> {
    if bytes.is_empty() || bytes.len() > MAX_CONNECT_HEADER_BYTES || !bytes.ends_with(b"\r\n\r\n") {
        return Err(());
    }
    let mut headers = [httparse::EMPTY_HEADER; MAX_CONNECT_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    let consumed = match request.parse(bytes).map_err(|_| ())? {
        httparse::Status::Complete(consumed) => consumed,
        httparse::Status::Partial => return Err(()),
    };
    if consumed != bytes.len() || request.method != Some("CONNECT") || request.version != Some(1) {
        return Err(());
    }
    let target = request.path.ok_or(())?;
    let (hostname, port) = parse_target(target)?;
    let mut host_header = None;
    for header in request.headers.iter() {
        if header.name.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                return Err(());
            }
            host_header = Some(header.value);
        } else if header.name.eq_ignore_ascii_case("content-length")
            || header.name.eq_ignore_ascii_case("transfer-encoding")
            || header.name.eq_ignore_ascii_case("proxy-authorization")
        {
            return Err(());
        }
        if request
            .headers
            .iter()
            .filter(|candidate| candidate.name.eq_ignore_ascii_case(header.name))
            .count()
            != 1
        {
            return Err(());
        }
    }
    let host_header = std::str::from_utf8(host_header.ok_or(())?).map_err(|_| ())?;
    let (header_host, header_port) = parse_target(host_header)?;
    if header_host != hostname || header_port != port {
        return Err(());
    }
    Ok(ConnectRequest { hostname, port })
}

#[cfg(target_os = "linux")]
fn parse_authority(value: &str) -> Result<(String, u16), ()> {
    let (hostname, port) = value.rsplit_once(':').ok_or(())?;
    if hostname.contains(':')
        || port.is_empty()
        || (port.len() > 1 && port.starts_with('0'))
        || !port.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(());
    }
    let port = port.parse::<u16>().map_err(|_| ())?;
    if port == 0 {
        return Err(());
    }
    let hostname = canonical_dns_name(hostname).map_err(|_| ())?;
    Ok((hostname, port))
}

/// Reject addresses that are not suitable for default public Internet egress.
///
/// This is intentionally conservative. Explicit private/local exceptions require a distinct
/// host-owned policy and are not implied by a hostname allow rule.
pub(crate) fn is_public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_ipv4(address),
        IpAddr::V6(address) => is_public_ipv6(address),
    }
}

fn is_public_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    let (a, b, c, d) = (octets[0], octets[1], octets[2], octets[3]);
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        // Azure reserves this globally routed address for host platform services.
        || address == Ipv4Addr::new(168, 63, 129, 16)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && (b == 0 || b == 168))
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
        || (a == 255 && b == 255 && c == 255 && d == 255))
}

fn is_public_ipv6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    let is_documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
    let is_unique_local = segments[0] & 0xfe00 == 0xfc00;
    let is_link_local = segments[0] & 0xffc0 == 0xfe80;
    let mapped = address.to_ipv4_mapped();
    let is_protocol_assignment = segments[0] == 0x2001 && (segments[1] & 0xfe00) == 0;
    let is_6to4 = segments[0] == 0x2002;
    let is_documentation_3fff = segments[0] == 0x3fff && (segments[1] & 0xfff0) == 0;
    !address.is_unspecified()
        && !address.is_loopback()
        && !is_documentation
        && !is_protocol_assignment
        && !is_6to4
        && !is_documentation_3fff
        && !is_unique_local
        && !is_link_local
        && !address.is_multicast()
        && mapped.is_none_or(is_public_ipv4)
        && segments[0] & 0xe000 == 0x2000
}

/// Run the fixed host-side CONNECT broker. This entry point is used only by its pinned helper
/// executable and consumes one listener descriptor from stdin through SCM_RIGHTS.
#[doc(hidden)]
#[cfg(target_os = "linux")]
pub fn run_broker_from_stdin(hostname: &str, port: u16) -> std::io::Result<()> {
    close_broker_executable_descriptor()?;
    let policy = ManagedConnectPolicy::new(hostname, port).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid managed CONNECT target",
        )
    })?;
    let addresses = resolve_authorized_addresses(&SystemConnector, &policy)?;
    run_pinned_broker(PinnedConnectRoutes::Fixed { policy, addresses })
}

#[cfg(target_os = "linux")]
pub(crate) fn run_scoped_broker_from_stdin(policy: crate::ScopedTcpPolicy) -> std::io::Result<()> {
    close_broker_executable_descriptor()?;
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixStream;

    const AUTHORIZATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
    // SAFETY: the pinned broker launcher maps this dedicated, connected socket to the fixed
    // authorization descriptor before exec. Ownership transfers to this stream until the gate
    // frame has been consumed, after which the descriptor is closed before broker confinement.
    let mut authorization =
        unsafe { UnixStream::from_raw_fd(crate::runner_contract::MANAGED_CONNECT_BROKER_AUTH_FD) };
    authorization.set_read_timeout(Some(AUTHORIZATION_TIMEOUT))?;
    let domains =
        pin_scoped_domains_after_authorization(&mut authorization, &policy, &SystemConnector)?;
    drop(authorization);
    run_pinned_broker(PinnedConnectRoutes::Scoped { policy, domains })
}

#[cfg(target_os = "linux")]
fn run_pinned_broker(routes: PinnedConnectRoutes) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    const BROKER_READY_TIMEOUT: Duration = Duration::from_secs(10);
    close_nonstandard_descriptors()?;
    crate::seccomp::install_managed_connect_broker_filter()?;
    let seccomp_applied = true;
    let landlock_abi = match crate::landlock::apply_broker_no_filesystem_access_policy()? {
        crate::LandlockSetupStatus::Applied { abi } => abi,
        crate::LandlockSetupStatus::Unavailable { abi } => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!(
                    "managed network broker requires filesystem access confinement (ABI {abi:?})"
                ),
            ));
        }
    };
    // SAFETY: the broker is launched with exactly one connected UnixStream at stdin. Ownership of
    // descriptor 0 transfers to this value for the duration of the broker process.
    let mut handoff = unsafe { UnixStream::from_raw_fd(0) };
    handoff.set_read_timeout(Some(BROKER_READY_TIMEOUT))?;
    handoff.set_write_timeout(Some(BROKER_READY_TIMEOUT))?;
    let listener = receive_listener(&handoff)?;
    let local = listener.local_addr()?;
    if local.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) || local.port() == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "managed listener is not bound to an ephemeral loopback port",
        ));
    }
    let ready = crate::runner_protocol::BrokerReady {
        landlock_abi,
        filesystem_confined: true,
        seccomp_applied,
        proxy_port: local.port(),
    };
    serve_connect(listener, routes, move || {
        handoff.write_all(&crate::runner_protocol::encode_broker_ready(ready))?;
        drop(handoff);
        Ok(())
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn build_broker_command(
    runner: &crate::SandboxRunnerPin,
    arguments: impl IntoIterator<Item = impl AsRef<std::ffi::OsStr>>,
    group: &std::path::Path,
    authorization: Option<std::os::fd::OwnedFd>,
) -> std::io::Result<std::process::Command> {
    use crate::runner_contract::{
        FIRST_PINNED_FD, MANAGED_CONNECT_BROKER_AUTH_FD, MANAGED_CONNECT_BROKER_EXEC_FD,
    };
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::{
        io,
        process::{Command, Stdio},
    };

    let executable = runner.executable().try_clone()?;
    let executable_source = duplicate_fd_above(executable.as_raw_fd(), FIRST_PINNED_FD + 1)?;
    let authorization_source = authorization
        .as_ref()
        .map(|fd| duplicate_fd_above(fd.as_raw_fd(), FIRST_PINNED_FD + 1))
        .transpose()?;
    let executable_source_fd = executable_source.as_raw_fd();
    let authorization_source_fd = authorization_source.as_ref().map(AsRawFd::as_raw_fd);
    let close_range_start = authorization_source_fd.map_or(MANAGED_CONNECT_BROKER_AUTH_FD, |_| {
        MANAGED_CONNECT_BROKER_AUTH_FD + 1
    });
    let cgroup_attach = std::fs::OpenOptions::new()
        .write(true)
        .open(group.join("cgroup.procs"))?;
    // SAFETY: getpid has no pointer arguments or preconditions.
    let expected_parent_pid = unsafe { libc::getpid() };
    let executable_path = format!("/proc/self/fd/{MANAGED_CONNECT_BROKER_EXEC_FD}");
    let mut command = Command::new(executable_path);
    command
        .args(arguments)
        .env_clear()
        .env("LANG", "C")
        // Bound common libc DNS retries. The supervisor's wall limit remains authoritative.
        .env("RES_OPTIONS", "attempts:1 timeout:2")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // SAFETY: only async-signal-safe libc calls operate on stack data and descriptors pinned
    // before spawn. No allocation, locking, formatting, or Rust synchronization occurs here.
    unsafe {
        command.pre_exec(move || {
            // Keep the pinned executable descriptor owned until this closure runs. The
            // `/proc/self/fd` exec path is only valid while this source FD remains open.
            if executable_source.as_raw_fd() != executable_source_fd {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "managed broker source descriptors changed before spawn",
                ));
            }
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != expected_parent_pid {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "managed network broker parent exited during spawn",
                ));
            }

            let pid = libc::getpid();
            let mut digits = [0u8; 20];
            let mut value = pid as u32;
            let mut start = digits.len();
            loop {
                start -= 1;
                digits[start] = b'0' + (value % 10) as u8;
                value /= 10;
                if value == 0 {
                    break;
                }
            }
            let length = digits.len() - start;
            if libc::write(
                cgroup_attach.as_raw_fd(),
                digits[start..].as_ptr().cast(),
                length,
            ) != length as isize
            {
                return Err(io::Error::last_os_error());
            }
            if libc::dup2(executable_source_fd, MANAGED_CONNECT_BROKER_EXEC_FD) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(MANAGED_CONNECT_BROKER_EXEC_FD, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some(authorization_source_fd) = authorization_source_fd {
                if authorization_source
                    .as_ref()
                    .is_none_or(|source| source.as_raw_fd() != authorization_source_fd)
                    || libc::dup2(authorization_source_fd, MANAGED_CONNECT_BROKER_AUTH_FD) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(MANAGED_CONNECT_BROKER_AUTH_FD, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            // Retain stdin/stdout/stderr and the two fixed broker descriptors across exec.
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                (MANAGED_CONNECT_BROKER_EXEC_FD - 1) as u32,
                0u32,
            ) != 0
                || libc::syscall(
                    libc::SYS_close_range,
                    close_range_start as u32,
                    u32::MAX,
                    0u32,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(command)
}

#[cfg(target_os = "linux")]
fn duplicate_fd_above(
    fd: std::os::fd::RawFd,
    minimum: i32,
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;

    // SAFETY: F_DUPFD_CLOEXEC returns a newly owned descriptor on success.
    let duplicated = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, minimum) };
    if duplicated < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        // SAFETY: `duplicated` is the new descriptor returned above.
        Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(duplicated) })
    }
}

#[cfg(target_os = "linux")]
fn close_broker_executable_descriptor() -> std::io::Result<()> {
    let descriptor = crate::runner_contract::MANAGED_CONNECT_BROKER_EXEC_FD;
    // SAFETY: this fixed descriptor is retained only to exec the pinned broker image. The image
    // is already running, so closing it removes the broker's only inherited regular-file handle.
    if unsafe { libc::close(descriptor) } < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn close_nonstandard_descriptors() -> std::io::Result<()> {
    // The broker keeps only its control stream on stdin and /dev/null on stdout/stderr. Close
    // resolver sockets/files and any other inherited descriptors before applying Landlock.
    // SAFETY: close_range receives a fixed inclusive range of nonstandard descriptors and no
    // pointer arguments; descriptor 0 is the control socket used for listener handoff.
    if unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) } < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn hand_listener_to_broker(
    handoff_fd: std::os::fd::RawFd,
    listener: &std::net::TcpListener,
) -> std::io::Result<crate::runner_protocol::BrokerReady> {
    use std::io::Read;
    use std::os::fd::{AsFd, FromRawFd};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    const HANDOFF_TIMEOUT: Duration = Duration::from_secs(10);
    // SAFETY: the fixed runner owns descriptor `handoff_fd` and transfers it to this stream.
    let mut handoff = unsafe { UnixStream::from_raw_fd(handoff_fd) };
    handoff.set_read_timeout(Some(HANDOFF_TIMEOUT))?;
    handoff.set_write_timeout(Some(HANDOFF_TIMEOUT))?;
    crate::runner_handshake::send_single_descriptor(&handoff, b'L', listener.as_fd())?;
    let mut frame = [0u8; crate::runner_protocol::BROKER_READY_FRAME_LEN];
    handoff.read_exact(&mut frame)?;
    let ready = crate::runner_protocol::decode_broker_ready(&frame)?;
    let mut trailing = [0u8; 1];
    if handoff.read(&mut trailing)? != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "managed network broker returned trailing readiness data",
        ));
    }
    if ready.proxy_port != listener.local_addr()?.port() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "managed network broker readiness port does not match the listener",
        ));
    }
    Ok(ready)
}

#[cfg(target_os = "linux")]
fn receive_listener(
    handoff: &std::os::unix::net::UnixStream,
) -> std::io::Result<std::net::TcpListener> {
    let descriptor = crate::runner_handshake::receive_single_descriptor(handoff, b'L')?;
    Ok(std::net::TcpListener::from(descriptor))
}

#[cfg(target_os = "linux")]
fn serve_connect(
    listener: std::net::TcpListener,
    routes: PinnedConnectRoutes,
    signal_ready: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread;

    const WORKERS: usize = 4;
    let bytes = Arc::new(AtomicUsize::new(0));
    let routes = Arc::new(routes);
    let (sender, receiver) = mpsc::sync_channel::<std::net::TcpStream>(WORKERS);
    let receiver = Arc::new(Mutex::new(receiver));
    let mut workers = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let receiver = Arc::clone(&receiver);
        let routes = Arc::clone(&routes);
        let bytes = Arc::clone(&bytes);
        let worker = thread::Builder::new()
            .name("rejentt-managed-connect".into())
            .spawn(move || loop {
                let received = {
                    let receiver = receiver.lock().expect("broker queue lock");
                    receiver.recv()
                };
                let stream = match received {
                    Ok(stream) => stream,
                    Err(_) => break,
                };
                handle_connect_routes(stream, &routes, &bytes, &SystemConnector);
            });
        match worker {
            Ok(worker) => workers.push(worker),
            Err(error) => {
                drop(sender);
                for worker in workers {
                    let _ = worker.join();
                }
                return Err(error);
            }
        }
    }
    // An actual bounded worker pool must exist before the runner can acknowledge readiness.
    if let Err(error) = signal_ready() {
        drop(sender);
        for worker in workers {
            let _ = worker.join();
        }
        return Err(error);
    }

    let accepted_limit = routes.accepted_connection_limit();
    for (accepted, incoming) in listener.incoming().enumerate() {
        let mut stream = incoming?;
        if accepted_limit.is_some_and(|maximum| accepted >= maximum) {
            let _ = stream.write_all(
                b"HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
            break;
        }
        if !stream
            .peer_addr()
            .is_ok_and(|address| address.ip().is_loopback())
        {
            let _ = stream.write_all(
                b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
            continue;
        }
        if sender.try_send(stream).is_err() {
            // The stream is dropped on saturation; no unbounded queue or per-connection process
            // is created. A rejected connection never reaches DNS or the host network.
        }
    }
    drop(sender);
    for worker in workers {
        let _ = worker.join();
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct PinnedDomain {
    hostname: String,
    port: u16,
    addresses: Vec<std::net::SocketAddr>,
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
enum PinnedConnectRoutes {
    Fixed {
        policy: ManagedConnectPolicy,
        addresses: Vec<std::net::SocketAddr>,
    },
    Scoped {
        policy: crate::ScopedTcpPolicy,
        domains: Vec<PinnedDomain>,
    },
}

#[cfg(target_os = "linux")]
impl PinnedConnectRoutes {
    fn accepted_connection_limit(&self) -> Option<usize> {
        match self {
            Self::Fixed { .. } => Some(FIXED_MAX_ACCEPTED),
            Self::Scoped { .. } => None,
        }
    }

    fn relay_byte_limit(&self) -> Option<usize> {
        match self {
            Self::Fixed { .. } => Some(FIXED_MAX_RELAY_BYTES),
            Self::Scoped { .. } => None,
        }
    }

    fn allows_http_connect(&self) -> bool {
        match self {
            Self::Fixed { .. } => true,
            Self::Scoped { policy, .. } => policy.allows_http_connect(),
        }
    }

    fn allows_http_forward(&self) -> bool {
        matches!(self, Self::Scoped { policy, .. } if policy.allows_http_forward())
    }

    fn allows_socks5(&self) -> bool {
        matches!(self, Self::Scoped { policy, .. } if policy.allows_socks5())
    }

    fn parse_request(&self, bytes: &[u8]) -> Result<ConnectRequest, ()> {
        match self {
            Self::Fixed { .. } => parse_connect_request(bytes),
            Self::Scoped { .. } => parse_connect_request_with(bytes, |value| {
                let (target, port) = crate::split_tcp_authority(value).map_err(|_| ())?;
                let host = match crate::TcpDestination::parse(target).map_err(|_| ())? {
                    crate::TcpDestination::Dns(name) => name,
                    crate::TcpDestination::Address(address) => address.to_string(),
                };
                Ok((host, port.get()))
            }),
        }
    }

    fn addresses(
        &self,
        request: &ConnectRequest,
    ) -> Option<std::borrow::Cow<'_, [std::net::SocketAddr]>> {
        let target = crate::TcpDestination::parse(&request.hostname).ok()?;
        self.addresses_for(&target, request.port)
    }

    fn addresses_for(
        &self,
        target: &crate::TcpDestination,
        port: u16,
    ) -> Option<std::borrow::Cow<'_, [std::net::SocketAddr]>> {
        use std::borrow::Cow;
        match self {
            Self::Fixed { policy, addresses } => match target {
                crate::TcpDestination::Dns(name) => policy
                    .permits(name, port)
                    .then_some(Cow::Borrowed(addresses)),
                crate::TcpDestination::Address(_) => None,
            },
            Self::Scoped { policy, domains } => {
                if !policy.permits_request(target, port) {
                    return None;
                }
                let addresses = match &target {
                    crate::TcpDestination::Dns(name) => Cow::Borrowed(
                        domains
                            .iter()
                            .find(|domain| domain.hostname == *name && domain.port == port)?
                            .addresses
                            .as_slice(),
                    ),
                    crate::TcpDestination::Address(ip) => {
                        Cow::Owned(vec![std::net::SocketAddr::new(*ip, port)])
                    }
                };
                (!addresses.is_empty()
                    && addresses
                        .iter()
                        .all(|endpoint| policy.permits_endpoint(target, *endpoint, port)))
                .then_some(addresses)
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn pin_scoped_domains(
    policy: &crate::ScopedTcpPolicy,
    backend: &impl ConnectBackend,
) -> std::io::Result<Vec<PinnedDomain>> {
    let mut domains = Vec::new();
    for (name, port) in policy.dns_targets() {
        let addresses = backend.resolve(name, port)?;
        let target = crate::TcpDestination::Dns(name.to_owned());
        if addresses.is_empty()
            || addresses.len() > MAX_RESOLVED_ADDRESSES
            || !addresses
                .iter()
                .all(|endpoint| policy.permits_endpoint(&target, *endpoint, port))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "scoped DNS answer is empty, excessive or outside the policy",
            ));
        }
        domains.push(PinnedDomain {
            hostname: name.to_owned(),
            port,
            addresses,
        });
    }
    Ok(domains)
}

#[cfg(target_os = "linux")]
fn pin_scoped_domains_after_authorization(
    reader: &mut (impl std::io::Read + std::io::Write),
    policy: &crate::ScopedTcpPolicy,
    backend: &impl ConnectBackend,
) -> std::io::Result<Vec<PinnedDomain>> {
    let mut frame = [0u8; 8];
    reader.read_exact(&mut frame)?;
    if &frame != crate::runner_protocol::SCOPED_BROKER_AUTHORIZATION_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "scoped broker authorization frame is invalid",
        ));
    }
    let domains = pin_scoped_domains(policy, backend)?;
    reader.write_all(crate::runner_protocol::SCOPED_BROKER_DNS_READY_FRAME)?;
    reader.flush()?;
    Ok(domains)
}

#[cfg(target_os = "linux")]
trait ConnectBackend {
    fn resolve(&self, hostname: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>>;

    fn connect(
        &self,
        addresses: &[std::net::SocketAddr],
        timeout: std::time::Duration,
    ) -> std::io::Result<std::net::TcpStream>;
}

#[cfg(target_os = "linux")]
struct SystemConnector;

#[cfg(target_os = "linux")]
impl ConnectBackend for SystemConnector {
    fn resolve(&self, hostname: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        use std::net::ToSocketAddrs;

        let absolute_hostname = absolute_dns_name(hostname);
        Ok((absolute_hostname.as_str(), port)
            .to_socket_addrs()?
            .take(MAX_RESOLVED_ADDRESSES + 1)
            .collect::<Vec<_>>())
    }

    fn connect(
        &self,
        addresses: &[std::net::SocketAddr],
        timeout: std::time::Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        use std::net::TcpStream;
        use std::time::Instant;

        let deadline = Instant::now() + timeout;
        let mut last_error = None;
        for address in addresses {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match TcpStream::connect_timeout(address, remaining) {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "managed network connect deadline expired",
            )
        }))
    }
}

#[cfg(target_os = "linux")]
fn resolve_authorized_addresses(
    backend: &impl ConnectBackend,
    policy: &ManagedConnectPolicy,
) -> std::io::Result<Vec<std::net::SocketAddr>> {
    use std::io::{Error, ErrorKind};

    let addresses = backend.resolve(policy.hostname(), policy.port())?;
    if addresses.is_empty()
        || addresses.len() > MAX_RESOLVED_ADDRESSES
        || addresses
            .iter()
            .any(|address| address.port() != policy.port() || !is_public_address(address.ip()))
    {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "managed DNS answers are empty, excessive or outside the authorized destination policy",
        ));
    }
    Ok(addresses)
}

#[cfg(all(target_os = "linux", test))]
fn handle_connect_with(
    client: std::net::TcpStream,
    policy: &ManagedConnectPolicy,
    addresses: &[std::net::SocketAddr],
    bytes: &std::sync::atomic::AtomicUsize,
    backend: &impl ConnectBackend,
) {
    let routes = PinnedConnectRoutes::Fixed {
        policy: policy.clone(),
        addresses: addresses.to_vec(),
    };
    handle_connect_routes(client, &routes, bytes, backend);
}

#[cfg(target_os = "linux")]
fn handle_connect_routes(
    mut client: std::net::TcpStream,
    routes: &PinnedConnectRoutes,
    bytes: &std::sync::atomic::AtomicUsize,
    backend: &impl ConnectBackend,
) {
    use std::io::Write;
    use std::time::Duration;

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
    const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
    const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

    let header_deadline = std::time::Instant::now() + HEADER_TIMEOUT;
    if set_read_timeout_before_deadline(&client, header_deadline).is_err() {
        return;
    }
    let _ = client.set_write_timeout(Some(HEADER_TIMEOUT));
    let mut first = [0; 1];
    if client.peek(&mut first).is_err() {
        return;
    }
    if first[0] == 5 {
        handle_socks5_request(
            client,
            routes,
            bytes,
            backend,
            CONNECT_TIMEOUT,
            IDLE_TIMEOUT,
            header_deadline,
        );
        return;
    }

    let request_bytes = match read_proxy_header(&mut client, header_deadline) {
        Ok(bytes) => bytes,
        Err(()) => {
            let _ = client.write_all(
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
            return;
        }
    };
    if request_bytes.starts_with(b"CONNECT ") {
        if !routes.allows_http_connect() {
            let _ = write_http_proxy_denied(&mut client);
            return;
        }
        let request = match routes.parse_request(&request_bytes) {
            Ok(request) => request,
            Err(()) => {
                let _ = client.write_all(
                    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                );
                return;
            }
        };
        let Some(addresses) = routes.addresses(&request) else {
            let _ = write_http_proxy_denied(&mut client);
            return;
        };
        let upstream = match backend.connect(&addresses, CONNECT_TIMEOUT) {
            Ok(upstream) => upstream,
            Err(_) => {
                let _ = client.write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                );
                return;
            }
        };
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }
        relay_tunnel(
            client,
            upstream,
            bytes,
            IDLE_TIMEOUT,
            routes.relay_byte_limit(),
        );
        return;
    }

    if !routes.allows_http_forward() {
        let _ = write_http_proxy_denied(&mut client);
        return;
    }
    let request = match crate::network_transport::parse_http_forward_request(&request_bytes) {
        Ok(request) => request,
        Err(error) => {
            let response = if error.kind() == std::io::ErrorKind::PermissionDenied {
                b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                    .as_slice()
            } else {
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                    .as_slice()
            };
            let _ = client.write_all(response);
            return;
        }
    };
    let Some(addresses) =
        routes.addresses_for(&request.destination.target, request.destination.port.get())
    else {
        let _ = write_http_proxy_denied(&mut client);
        return;
    };
    let mut upstream = match backend.connect(&addresses, CONNECT_TIMEOUT) {
        Ok(upstream) => upstream,
        Err(_) => {
            let _ = client.write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
            return;
        }
    };
    let _ = upstream.set_read_timeout(Some(IDLE_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(HEADER_TIMEOUT));
    if upstream.write_all(request.origin_request()).is_err() {
        let _ = client.write_all(
            b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        );
        return;
    }
    let _ = upstream.shutdown(std::net::Shutdown::Write);
    let _ = client.set_read_timeout(Some(IDLE_TIMEOUT));
    let _ = client.set_write_timeout(Some(IDLE_TIMEOUT));
    // The forwarding mode never relays client bytes after the single parsed request. This
    // prevents pipelined requests from inheriting the first request's destination approval.
    let _ = relay_direction(upstream, client, bytes, routes.relay_byte_limit());
}

#[cfg(target_os = "linux")]
fn write_http_proxy_denied(client: &mut std::net::TcpStream) -> std::io::Result<()> {
    use std::io::Write;
    client.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
}

#[cfg(target_os = "linux")]
fn read_proxy_header(
    stream: &mut std::net::TcpStream,
    deadline: std::time::Instant,
) -> Result<Vec<u8>, ()> {
    use std::io::Read;
    const MAX_HEADER_BYTES: usize = 8 * 1024;
    let mut bytes = Vec::with_capacity(1024);
    let mut byte = [0; 1];
    let mut reader = DeadlineTcpReader { stream, deadline };
    loop {
        if bytes.len() >= MAX_HEADER_BYTES {
            return Err(());
        }
        reader.read_exact(&mut byte).map_err(|_| ())?;
        bytes.push(byte[0]);
        if bytes.ends_with(b"\r\n\r\n") {
            return Ok(bytes);
        }
        if bytes.ends_with(b"\n\n") {
            return Err(());
        }
    }
}

#[cfg(target_os = "linux")]
fn handle_socks5_request(
    mut client: std::net::TcpStream,
    routes: &PinnedConnectRoutes,
    bytes: &std::sync::atomic::AtomicUsize,
    backend: &impl ConnectBackend,
    connect_timeout: std::time::Duration,
    idle_timeout: std::time::Duration,
    header_deadline: std::time::Instant,
) {
    use std::io::Write;
    if !routes.allows_socks5() {
        let _ = client.write_all(&[5, 0xff]);
        return;
    }
    if !matches!(
        read_socks5_no_auth_greeting_before_deadline(&mut client, header_deadline),
        Ok(true)
    ) {
        let _ = client.write_all(&[5, 0xff]);
        return;
    }
    if client.write_all(&[5, 0]).is_err() {
        return;
    }
    let destination =
        match read_socks5_tcp_destination_before_deadline(&mut client, header_deadline) {
            Ok(destination) => destination,
            Err(_) => {
                let _ = write_socks5_reply(&mut client, 0x08, None);
                return;
            }
        };
    let Some(addresses) = routes.addresses_for(&destination.target, destination.port.get()) else {
        let _ = write_socks5_reply(&mut client, 0x02, None);
        return;
    };
    let upstream = match backend.connect(&addresses, connect_timeout) {
        Ok(upstream) => upstream,
        Err(_) => {
            let _ = write_socks5_reply(&mut client, 0x04, None);
            return;
        }
    };
    if write_socks5_reply(&mut client, 0, upstream.local_addr().ok()).is_err() {
        return;
    }
    relay_tunnel(
        client,
        upstream,
        bytes,
        idle_timeout,
        routes.relay_byte_limit(),
    );
}

#[cfg(target_os = "linux")]
fn read_socks5_no_auth_greeting_before_deadline(
    stream: &mut std::net::TcpStream,
    deadline: std::time::Instant,
) -> std::io::Result<bool> {
    let mut reader = DeadlineTcpReader { stream, deadline };
    crate::network_transport::read_socks5_no_auth_greeting(&mut reader)
}

#[cfg(target_os = "linux")]
fn read_socks5_tcp_destination_before_deadline(
    stream: &mut std::net::TcpStream,
    deadline: std::time::Instant,
) -> std::io::Result<crate::network_transport::TransportDestination> {
    let mut reader = DeadlineTcpReader { stream, deadline };
    crate::network_transport::read_socks5_tcp_destination(&mut reader)
}

#[cfg(target_os = "linux")]
fn write_socks5_reply(
    stream: &mut std::net::TcpStream,
    status: u8,
    bound: Option<std::net::SocketAddr>,
) -> std::io::Result<()> {
    use std::io::Write;
    let mut reply = vec![5, status, 0];
    match bound.map(|address| address.ip().to_canonical()) {
        Some(std::net::IpAddr::V4(address)) => {
            reply.push(1);
            reply.extend_from_slice(&address.octets());
        }
        Some(std::net::IpAddr::V6(address)) => {
            reply.push(4);
            reply.extend_from_slice(&address.octets());
        }
        None => reply.extend_from_slice(&[1, 0, 0, 0, 0]),
    }
    reply.extend_from_slice(&bound.map_or(0, |address| address.port()).to_be_bytes());
    stream.write_all(&reply)
}

#[cfg(target_os = "linux")]
fn relay_tunnel(
    client: std::net::TcpStream,
    upstream: std::net::TcpStream,
    bytes: &std::sync::atomic::AtomicUsize,
    idle_timeout: std::time::Duration,
    byte_limit: Option<usize>,
) {
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);
    let _ = client.set_read_timeout(Some(idle_timeout));
    let _ = client.set_write_timeout(Some(idle_timeout));
    let _ = upstream.set_read_timeout(Some(idle_timeout));
    let _ = upstream.set_write_timeout(Some(idle_timeout));
    relay_bidirectional(client, upstream, bytes, byte_limit);
}

#[cfg(target_os = "linux")]
fn relay_bidirectional(
    client: std::net::TcpStream,
    upstream: std::net::TcpStream,
    bytes: &std::sync::atomic::AtomicUsize,
    byte_limit: Option<usize>,
) {
    let client_reader = match client.try_clone() {
        Ok(stream) => stream,
        Err(_) => return,
    };
    let upstream_reader = match upstream.try_clone() {
        Ok(stream) => stream,
        Err(_) => return,
    };
    std::thread::scope(|scope| {
        let outbound_bytes = bytes;
        let outbound =
            scope.spawn(|| relay_direction(client_reader, upstream, outbound_bytes, byte_limit));
        let inbound = relay_direction(upstream_reader, client, bytes, byte_limit);
        let _ = outbound.join();
        let _ = inbound;
    });
}

#[cfg(all(target_os = "linux", test))]
fn read_connect_request(
    stream: &mut std::net::TcpStream,
    routes: &PinnedConnectRoutes,
    deadline: std::time::Instant,
) -> Result<ConnectRequest, ()> {
    use std::io::Read;
    let mut bytes = Vec::with_capacity(MAX_CONNECT_HEADER_BYTES.min(1024));
    let mut chunk = [0u8; 1024];
    let mut reader = DeadlineTcpReader { stream, deadline };
    loop {
        if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let end = end + 4;
            if end != bytes.len() {
                return Err(());
            }
            return routes.parse_request(&bytes);
        }
        if bytes.len() >= MAX_CONNECT_HEADER_BYTES {
            return Err(());
        }
        let remaining = MAX_CONNECT_HEADER_BYTES - bytes.len();
        let read_capacity = remaining.min(chunk.len());
        let count = reader.read(&mut chunk[..read_capacity]).map_err(|_| ())?;
        if count == 0 {
            return Err(());
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
}

#[cfg(target_os = "linux")]
struct DeadlineTcpReader<'a> {
    stream: &'a mut std::net::TcpStream,
    deadline: std::time::Instant,
}

#[cfg(target_os = "linux")]
impl std::io::Read for DeadlineTcpReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        set_read_timeout_before_deadline(self.stream, self.deadline)?;
        std::io::Read::read(self.stream, buffer)
    }
}

#[cfg(target_os = "linux")]
fn set_read_timeout_before_deadline(
    stream: &std::net::TcpStream,
    deadline: std::time::Instant,
) -> std::io::Result<()> {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "proxy request header deadline expired",
        ));
    }
    stream.set_read_timeout(Some(remaining))
}

#[cfg(target_os = "linux")]
fn relay_direction(
    mut source: std::net::TcpStream,
    mut destination: std::net::TcpStream,
    total_bytes: &std::sync::atomic::AtomicUsize,
    byte_limit: Option<usize>,
) -> std::io::Result<()> {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            let _ = destination.shutdown(Shutdown::Write);
            return Ok(());
        }
        if byte_limit.is_some_and(|maximum| !reserve_relay_bytes(total_bytes, count, maximum)) {
            return Err(std::io::Error::other("managed network byte limit exceeded"));
        }
        destination.write_all(&buffer[..count])?;
    }
}

#[cfg(target_os = "linux")]
fn reserve_relay_bytes(
    total_bytes: &std::sync::atomic::AtomicUsize,
    count: usize,
    maximum: usize,
) -> bool {
    use std::sync::atomic::Ordering;
    let mut current = total_bytes.load(Ordering::SeqCst);
    loop {
        let Some(next) = current.checked_add(count).filter(|next| *next <= maximum) else {
            return false;
        };
        match total_bytes.compare_exchange_weak(current, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{
        absolute_dns_name, hand_listener_to_broker, handle_connect_routes, handle_connect_with,
        is_public_address, parse_connect_request, pin_scoped_domains_after_authorization,
        read_connect_request, read_proxy_header, read_socks5_no_auth_greeting_before_deadline,
        read_socks5_tcp_destination_before_deadline, receive_listener, reserve_relay_bytes,
        resolve_authorized_addresses, ConnectBackend, ManagedConnectPolicy,
        ManagedConnectPolicyError, PinnedConnectRoutes, FIXED_MAX_ACCEPTED, FIXED_MAX_RELAY_BYTES,
    };
    use crate::runner_protocol::{
        encode_broker_ready, BrokerReady, SCOPED_BROKER_AUTHORIZATION_FRAME,
        SCOPED_BROKER_DNS_READY_FRAME,
    };
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[derive(Clone)]
    struct TestConnector {
        answers: Vec<SocketAddr>,
        connect_expected: Vec<SocketAddr>,
        upstream: SocketAddr,
        resolve_calls: Arc<AtomicUsize>,
        connect_calls: Arc<AtomicUsize>,
    }

    impl ConnectBackend for TestConnector {
        fn resolve(&self, _hostname: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
            self.resolve_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.answers.clone())
        }

        fn connect(
            &self,
            addresses: &[SocketAddr],
            _timeout: Duration,
        ) -> std::io::Result<TcpStream> {
            self.connect_calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(addresses, self.connect_expected);
            TcpStream::connect(self.upstream)
        }
    }

    fn read_response_head(stream: &mut TcpStream) -> Vec<u8> {
        let mut response = Vec::new();
        let mut byte = [0u8; 1];
        while !response.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            response.push(byte[0]);
            assert!(response.len() <= 8 * 1024);
        }
        response
    }

    fn slow_trickle_connection(
        payload: &'static [u8],
        interval: Duration,
    ) -> (TcpStream, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let (first_byte_sent, received_first_byte) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            let mut stream = TcpStream::connect(address).unwrap();
            for (index, byte) in payload.iter().enumerate() {
                if stream.write_all(std::slice::from_ref(byte)).is_err() {
                    break;
                }
                if index == 0 {
                    first_byte_sent.send(()).unwrap();
                }
                std::thread::sleep(interval);
            }
        });
        let (reader, _) = listener.accept().unwrap();
        received_first_byte.recv().unwrap();
        (reader, writer)
    }

    #[test]
    fn slow_trickled_http_header_obeys_one_absolute_deadline() {
        let (mut client, writer) = slow_trickle_connection(
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            Duration::from_millis(40),
        );
        let started = Instant::now();
        assert!(read_proxy_header(&mut client, started + Duration::from_millis(100)).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(client);
        writer.join().unwrap();
    }

    #[test]
    fn slow_trickled_socks_handshake_obeys_one_absolute_deadline() {
        let (mut client, writer) = slow_trickle_connection(
            &[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80],
            Duration::from_millis(40),
        );
        let started = Instant::now();
        let deadline = started + Duration::from_millis(100);
        assert!(read_socks5_no_auth_greeting_before_deadline(&mut client, deadline).unwrap());
        assert!(read_socks5_tcp_destination_before_deadline(&mut client, deadline).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(client);
        writer.join().unwrap();
    }

    #[test]
    fn scoped_dns_waits_for_owner_authorization_before_resolving() {
        use std::os::unix::net::UnixStream;

        let policy = crate::ScopedTcpPolicy::parse(["allow:example.com:443"]).unwrap();
        let backend = TestConnector {
            answers: vec!["8.8.8.8:443".parse().unwrap()],
            connect_expected: vec![],
            upstream: "127.0.0.1:1".parse().unwrap(),
            resolve_calls: Arc::new(AtomicUsize::new(0)),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        };
        let (mut owner, mut broker) = UnixStream::pair().unwrap();
        let resolver = backend.clone();
        let pending = std::thread::spawn(move || {
            pin_scoped_domains_after_authorization(&mut broker, &policy, &resolver)
        });
        assert_eq!(backend.resolve_calls.load(Ordering::SeqCst), 0);
        owner.write_all(SCOPED_BROKER_AUTHORIZATION_FRAME).unwrap();
        let mut ready = [0u8; 8];
        owner.read_exact(&mut ready).unwrap();
        assert_eq!(&ready, SCOPED_BROKER_DNS_READY_FRAME);
        let domains = pending.join().unwrap().unwrap();
        assert_eq!(domains.len(), 1);
        assert_eq!(backend.resolve_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn scoped_dns_is_not_resolved_when_authorization_channel_closes() {
        use std::os::unix::net::UnixStream;

        let policy = crate::ScopedTcpPolicy::parse(["allow:example.com:443"]).unwrap();
        let backend = TestConnector {
            answers: vec!["8.8.8.8:443".parse().unwrap()],
            connect_expected: vec![],
            upstream: "127.0.0.1:1".parse().unwrap(),
            resolve_calls: Arc::new(AtomicUsize::new(0)),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        };
        let (owner, mut broker) = UnixStream::pair().unwrap();
        let resolver = backend.clone();
        let pending = std::thread::spawn(move || {
            pin_scoped_domains_after_authorization(&mut broker, &policy, &resolver)
        });
        drop(owner);
        assert!(pending.join().unwrap().is_err());
        assert_eq!(backend.resolve_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn finite_scope_pins_only_approved_dns_and_checks_each_dial() {
        use super::{pin_scoped_domains, PinnedConnectRoutes};
        let policy = crate::ScopedTcpPolicy::parse([
            "allow:example.com:443",
            "allow:8.8.0.0/16:443",
            "deny:8.8.4.0/24:443",
            "allow-local:127.0.0.1:8080",
        ])
        .unwrap();
        let mut backend = TestConnector {
            answers: vec!["8.8.8.8:443".parse().unwrap()],
            connect_expected: vec![],
            upstream: "127.0.0.1:1".parse().unwrap(),
            resolve_calls: Arc::new(AtomicUsize::new(0)),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        };
        let domains = pin_scoped_domains(&policy, &backend).unwrap();
        assert_eq!(backend.resolve_calls.load(Ordering::SeqCst), 1);
        let routes = PinnedConnectRoutes::Scoped {
            policy: policy.clone(),
            domains,
        };
        for (authority, permit) in [
            ("example.com:443", true),
            ("8.8.8.9:443", true),
            ("8.8.4.4:443", false),
            ("127.0.0.1:8080", true),
            ("127.0.0.1:443", false),
            ("example.com:444", false),
            ("unknown.example.com:443", false),
        ] {
            let request = routes
                .parse_request(
                    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
                )
                .unwrap();
            assert_eq!(routes.addresses(&request).is_some(), permit, "{authority}");
        }
        assert_eq!(backend.resolve_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.connect_calls.load(Ordering::SeqCst), 0);
        assert!(routes
            .parse_request(b"CONNECT example.com:443 HTTP/1.1\r\nHost: 8.8.8.8:443\r\n\r\n")
            .is_err());
        for bad in ["127.0.0.1:443", "8.8.4.4:443", "8.8.8.8:444"] {
            backend.answers.push(bad.parse().unwrap());
            assert!(pin_scoped_domains(&policy, &backend).is_err(), "{bad}");
            backend.answers.pop();
        }
    }

    #[test]
    fn exact_connect_policy_canonicalizes_dns_and_requires_port() {
        let policy = ManagedConnectPolicy::new("Api.Example.COM.", 443).unwrap();
        assert_eq!(policy.hostname(), "api.example.com");
        assert_eq!(policy.port(), 443);
        assert!(policy.permits("API.example.com", 443));
        assert!(!policy.permits("api.example.com", 80));
        assert!(!policy.permits("other.example.com", 443));
        assert_eq!(
            ManagedConnectPolicy::new("example.com", 0).unwrap_err(),
            ManagedConnectPolicyError::InvalidPort
        );
    }

    #[test]
    fn resolver_receives_the_exact_name_without_search_domain_expansion() {
        assert_eq!(absolute_dns_name("api.example.com"), "api.example.com.");
    }

    #[test]
    fn exact_connect_policy_rejects_ambiguous_hosts() {
        for hostname in [
            "",
            "localhost",
            "0x7f000001",
            "127.0.0.1",
            "0177.0.0.1",
            "2130706433",
            "[::1]",
            "user@example.com",
            "example.com:443",
            "example.com/path",
            "exa_mple.com",
            "-example.com",
            "example-.com",
            "éxample.com",
            "a..example.com",
        ] {
            assert_eq!(
                ManagedConnectPolicy::new(hostname, 443).unwrap_err(),
                ManagedConnectPolicyError::InvalidHostname,
                "accepted {hostname:?}"
            );
        }
    }

    #[test]
    fn connect_parser_accepts_only_one_matching_http11_connect_authority() {
        let request = parse_connect_request(
            b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: API.example.com.:443\r\nUser-Agent: test\r\n\r\n",
        )
        .unwrap();
        assert_eq!(request.hostname, "api.example.com");
        assert_eq!(request.port, 443);
    }

    #[test]
    fn connect_parser_rejects_tunnel_widening_and_ambiguous_requests() {
        for request in [
            &b"GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n"[..],
            b"CONNECT api.example.com HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
            b"CONNECT api.example.com:0443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n",
            b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nHost: api.example.com:443\r\n\r\n",
            b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: other.example.com:443\r\n\r\n",
            b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nContent-Length: 0\r\n\r\n",
            b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: Basic abc\r\n\r\n",
            b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\nextra",
        ] {
            assert!(parse_connect_request(request).is_err(), "accepted {request:?}");
        }
    }

    #[test]
    fn public_address_classifier_denies_special_ranges_and_allows_global_samples() {
        for address in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "10.0.0.1".parse().unwrap(),
            "100.64.0.1".parse().unwrap(),
            "169.254.1.1".parse().unwrap(),
            "172.16.0.1".parse().unwrap(),
            "168.63.129.16".parse().unwrap(),
            "::ffff:168.63.129.16".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
            "198.18.0.1".parse().unwrap(),
            "198.51.100.1".parse().unwrap(),
            "203.0.113.1".parse().unwrap(),
            "224.0.0.1".parse().unwrap(),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            "::".parse().unwrap(),
            "fc00::1".parse().unwrap(),
            "fe80::1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "ff02::1".parse().unwrap(),
        ] {
            assert!(!is_public_address(address), "accepted {address}");
        }
        for address in [
            "1.1.1.1".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
        ] {
            assert!(is_public_address(address), "rejected {address}");
        }
    }

    #[test]
    fn broker_handoff_transfers_listener_and_validates_readiness_evidence() {
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (runner, mut broker) = UnixStream::pair().unwrap();
        let receiver = std::thread::spawn(move || {
            let listener = receive_listener(&broker).unwrap();
            assert_eq!(listener.local_addr().unwrap().port(), port);
            broker
                .write_all(&encode_broker_ready(BrokerReady {
                    landlock_abi: 3,
                    filesystem_confined: true,
                    seccomp_applied: true,
                    proxy_port: port,
                }))
                .unwrap();
            listener
        });

        let ready = hand_listener_to_broker(runner.into_raw_fd(), &listener).unwrap();
        assert_eq!(ready.landlock_abi, 3);
        assert!(ready.filesystem_confined);
        assert!(ready.seccomp_applied);
        assert_eq!(ready.proxy_port, port);
        let transferred = receiver.join().unwrap();
        assert_eq!(
            transferred.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn broker_handoff_fails_closed_on_malformed_or_missing_readiness() {
        use std::net::Shutdown;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        for response in [
            Some(b"bad-frame".to_vec()),
            Some(
                encode_broker_ready(BrokerReady {
                    landlock_abi: 3,
                    filesystem_confined: false,
                    seccomp_applied: true,
                    proxy_port: listener.local_addr().unwrap().port(),
                })
                .to_vec(),
            ),
            Some(
                encode_broker_ready(BrokerReady {
                    landlock_abi: 3,
                    filesystem_confined: true,
                    seccomp_applied: true,
                    proxy_port: listener.local_addr().unwrap().port().wrapping_add(1).max(1),
                })
                .to_vec(),
            ),
            Some({
                let mut response = encode_broker_ready(BrokerReady {
                    landlock_abi: 3,
                    filesystem_confined: true,
                    seccomp_applied: true,
                    proxy_port: listener.local_addr().unwrap().port(),
                })
                .to_vec();
                response.push(0);
                response
            }),
            None,
        ] {
            let (runner, mut broker) = UnixStream::pair().unwrap();
            let receiver = std::thread::spawn(move || {
                let _listener = receive_listener(&broker).unwrap();
                if let Some(response) = response {
                    broker.write_all(&response).unwrap();
                }
                broker.shutdown(Shutdown::Write).unwrap();
            });
            assert!(hand_listener_to_broker(runner.into_raw_fd(), &listener).is_err());
            receiver.join().unwrap();
        }
    }

    #[test]
    fn broker_pins_only_public_addresses_and_rejects_wrong_host_before_dial() {
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mixed_answers = TestConnector {
            answers: vec![
                "93.184.216.34:443".parse().unwrap(),
                "127.0.0.1:443".parse().unwrap(),
            ],
            connect_expected: vec![
                "93.184.216.34:443".parse().unwrap(),
                "127.0.0.1:443".parse().unwrap(),
            ],
            upstream: upstream.local_addr().unwrap(),
            resolve_calls: Arc::new(AtomicUsize::new(0)),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        };
        let policy = ManagedConnectPolicy::new("api.example.com", 443).unwrap();
        assert!(resolve_authorized_addresses(&mixed_answers, &policy).is_err());
        assert_eq!(mixed_answers.resolve_calls.load(Ordering::SeqCst), 1);
        assert_eq!(mixed_answers.connect_calls.load(Ordering::SeqCst), 0);

        let wrong_port = TestConnector {
            answers: vec!["93.184.216.34:8443".parse().unwrap()],
            connect_expected: vec!["93.184.216.34:8443".parse().unwrap()],
            upstream: upstream.local_addr().unwrap(),
            resolve_calls: Arc::new(AtomicUsize::new(0)),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        };
        assert!(resolve_authorized_addresses(&wrong_port, &policy).is_err());

        let too_many = TestConnector {
            answers: vec!["93.184.216.34:443".parse().unwrap(); 9],
            connect_expected: vec!["93.184.216.34:443".parse().unwrap(); 9],
            upstream: upstream.local_addr().unwrap(),
            resolve_calls: Arc::new(AtomicUsize::new(0)),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        };
        assert!(resolve_authorized_addresses(&too_many, &policy).is_err());

        let connector = TestConnector {
            answers: vec!["93.184.216.34:443".parse().unwrap()],
            connect_expected: vec!["93.184.216.34:443".parse().unwrap()],
            upstream: upstream.local_addr().unwrap(),
            resolve_calls: Arc::new(AtomicUsize::new(0)),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        };
        let pinned_addresses = resolve_authorized_addresses(&connector, &policy).unwrap();
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
        let (server, _) = proxy.accept().unwrap();
        let handler = std::thread::spawn({
            let connector = connector.clone();
            let policy = policy.clone();
            let pinned_addresses = pinned_addresses.clone();
            move || {
                handle_connect_with(
                    server,
                    &policy,
                    &pinned_addresses,
                    &AtomicUsize::new(0),
                    &connector,
                )
            }
        });
        let mut client = client;
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client
            .write_all(
                b"CONNECT other.example.com:443 HTTP/1.1\r\nHost: other.example.com:443\r\n\r\n",
            )
            .unwrap();
        assert!(read_response_head(&mut client).starts_with(b"HTTP/1.1 403"));
        handler.join().unwrap();
        assert_eq!(connector.resolve_calls.load(Ordering::SeqCst), 1);
        assert_eq!(connector.connect_calls.load(Ordering::SeqCst), 0);

        let mut client = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (server, _) = proxy.accept().unwrap();
        let handler = std::thread::spawn({
            let connector = connector.clone();
            let policy = policy.clone();
            let pinned_addresses = pinned_addresses.clone();
            move || {
                handle_connect_with(
                    server,
                    &policy,
                    &pinned_addresses,
                    &AtomicUsize::new(0),
                    &connector,
                )
            }
        });
        client
            .write_all(
                b"CONNECT api.example.com:8443 HTTP/1.1\r\nHost: api.example.com:8443\r\n\r\n",
            )
            .unwrap();
        assert!(read_response_head(&mut client).starts_with(b"HTTP/1.1 403"));
        handler.join().unwrap();
        assert_eq!(connector.resolve_calls.load(Ordering::SeqCst), 1);
        assert_eq!(connector.connect_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn broker_relays_a_pinned_connect_and_enforces_a_combined_byte_budget() {
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let upstream_thread = std::thread::spawn(move || {
            let (mut stream, _) = upstream.accept().unwrap();
            let mut request = [0; 4];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"ping");
            stream.write_all(b"pong").unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
        });
        let public_target: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let connector = TestConnector {
            answers: vec![public_target],
            connect_expected: vec![public_target],
            upstream: upstream_address,
            resolve_calls: Arc::new(AtomicUsize::new(0)),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        };
        let policy = ManagedConnectPolicy::new("api.example.com", 443).unwrap();
        let pinned_addresses = resolve_authorized_addresses(&connector, &policy).unwrap();
        // A later DNS change does not alter the socket addresses that this broker will dial.
        let mut connector = connector;
        connector.answers = vec!["1.1.1.1:443".parse().unwrap()];
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (server, _) = proxy.accept().unwrap();
        let handler = std::thread::spawn({
            let connector = connector.clone();
            let policy = policy.clone();
            let pinned_addresses = pinned_addresses.clone();
            move || {
                handle_connect_with(
                    server,
                    &policy,
                    &pinned_addresses,
                    &AtomicUsize::new(0),
                    &connector,
                )
            }
        });
        client
            .write_all(b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n")
            .unwrap();
        let response = read_response_head(&mut client);
        assert!(response.starts_with(b"HTTP/1.1 200"));
        client.write_all(b"ping").unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut body = [0; 4];
        client.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"pong");
        drop(client);
        handler.join().unwrap();
        upstream_thread.join().unwrap();
        assert_eq!(connector.resolve_calls.load(Ordering::SeqCst), 1);
        assert_eq!(connector.connect_calls.load(Ordering::SeqCst), 1);

        let budget = AtomicUsize::new(0);
        assert!(reserve_relay_bytes(&budget, 6, 10));
        assert!(reserve_relay_bytes(&budget, 4, 10));
        assert!(!reserve_relay_bytes(&budget, 1, 10));
        assert!(!reserve_relay_bytes(
            &AtomicUsize::new(usize::MAX),
            1,
            usize::MAX
        ));
    }

    #[test]
    fn scoped_routes_do_not_inherit_fixed_broker_lifetime_quotas() {
        let fixed = PinnedConnectRoutes::Fixed {
            policy: ManagedConnectPolicy::new("api.example.com", 443).unwrap(),
            addresses: Vec::new(),
        };
        let scoped = PinnedConnectRoutes::Scoped {
            policy: crate::ScopedTcpPolicy::parse(["allow-local:127.0.0.1:1"]).unwrap(),
            domains: Vec::new(),
        };

        assert_eq!(fixed.accepted_connection_limit(), Some(FIXED_MAX_ACCEPTED));
        assert_eq!(fixed.relay_byte_limit(), Some(FIXED_MAX_RELAY_BYTES));
        assert_eq!(scoped.accepted_connection_limit(), None);
        assert_eq!(scoped.relay_byte_limit(), None);
    }

    #[test]
    fn scoped_connect_relays_more_than_the_fixed_managed_connect_byte_limit() {
        const PAYLOAD_BYTES: usize = FIXED_MAX_RELAY_BYTES + 1;

        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let upstream_thread = std::thread::spawn(move || {
            let (mut stream, _) = upstream.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut received = 0usize;
            let mut buffer = [0u8; 16 * 1024];
            loop {
                let count = stream.read(&mut buffer).unwrap();
                if count == 0 {
                    break;
                }
                received += count;
            }
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            received
        });

        let route = format!(
            "allow-local:{}:{}",
            upstream_address.ip(),
            upstream_address.port()
        );
        let policy = crate::ScopedTcpPolicy::parse([route.as_str()]).unwrap();
        let routes = PinnedConnectRoutes::Scoped {
            policy,
            domains: Vec::new(),
        };
        let connector = TestConnector {
            answers: Vec::new(),
            connect_expected: vec![upstream_address],
            upstream: upstream_address,
            resolve_calls: Arc::new(AtomicUsize::new(0)),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        };
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let (server, _) = proxy.accept().unwrap();
        let connector_for_handler = connector.clone();
        let handler = std::thread::spawn({
            let bytes = Arc::new(AtomicUsize::new(0));
            move || handle_connect_routes(server, &routes, &bytes, &connector_for_handler)
        });
        let authority = format!("{}:{}", upstream_address.ip(), upstream_address.port());
        write!(
            client,
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n"
        )
        .unwrap();
        assert!(read_response_head(&mut client).starts_with(b"HTTP/1.1 200"));

        let chunk = [0x5au8; 16 * 1024];
        let mut sent = 0usize;
        while sent < PAYLOAD_BYTES {
            let count = (PAYLOAD_BYTES - sent).min(chunk.len());
            client.write_all(&chunk[..count]).unwrap();
            sent += count;
        }
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = [0u8; 1];
        assert_eq!(client.read(&mut response).unwrap(), 0);

        handler.join().unwrap();
        assert_eq!(upstream_thread.join().unwrap(), PAYLOAD_BYTES);
        assert_eq!(connector.connect_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn slow_trickled_connect_header_obeys_one_absolute_deadline() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let (first_byte_sent, received_first_byte) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            let mut stream = TcpStream::connect(address).unwrap();
            let payload =
                b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n";
            for (index, byte) in payload.iter().enumerate() {
                if stream.write_all(std::slice::from_ref(byte)).is_err() {
                    break;
                }
                if index == 0 {
                    first_byte_sent.send(()).unwrap();
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        });
        let (mut client, _) = listener.accept().unwrap();
        received_first_byte.recv().unwrap();
        let routes = PinnedConnectRoutes::Fixed {
            policy: ManagedConnectPolicy::new("api.example.com", 443).unwrap(),
            addresses: Vec::new(),
        };
        let started = std::time::Instant::now();
        assert!(
            read_connect_request(&mut client, &routes, started + Duration::from_millis(100))
                .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(client);
        writer.join().unwrap();
    }

    #[test]
    fn scoped_http_forward_uses_the_same_destination_policy_and_forwards_one_request() {
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target = upstream.local_addr().unwrap();
        let port = target.port();
        let upstream_thread = std::thread::spawn(move || {
            let (mut stream, _) = upstream.accept().unwrap();
            let request = read_response_head(&mut stream);
            assert!(request.starts_with(b"GET /safe?q=1 HTTP/1.1\r\n"));
            assert!(request
                .windows(b"Host: 127.0.0.1:".len())
                .any(|part| { part == b"Host: 127.0.0.1:" }));
            assert!(request
                .windows(b"Authorization: user-secret".len())
                .any(|part| { part == b"Authorization: user-secret" }));
            assert!(!request
                .windows(b"Proxy-Authorization".len())
                .any(|part| part.eq_ignore_ascii_case(b"Proxy-Authorization")));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        let route = PinnedConnectRoutes::Scoped {
            policy: crate::ScopedTcpPolicy::parse([
                &format!("allow-local:127.0.0.1:{port}"),
                "protocols:http",
            ])
            .unwrap(),
            domains: vec![],
        };
        let connector = TestConnector {
            answers: vec![],
            connect_expected: vec![target],
            upstream: target,
            resolve_calls: Arc::new(AtomicUsize::new(0)),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        };
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (server, _) = proxy.accept().unwrap();
        let handler = std::thread::spawn({
            let route = route.clone();
            let connector = connector.clone();
            move || handle_connect_routes(server, &route, &AtomicUsize::new(0), &connector)
        });
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{port}/safe?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: user-secret\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 OK"));
        assert!(response.ends_with(b"ok"));
        handler.join().unwrap();
        upstream_thread.join().unwrap();
        assert_eq!(connector.connect_calls.load(Ordering::SeqCst), 1);

        let denied_route = route;
        let denied_connector = connector.clone();
        let mut denied = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
        denied
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (server, _) = proxy.accept().unwrap();
        let handler = std::thread::spawn(move || {
            handle_connect_routes(
                server,
                &denied_route,
                &AtomicUsize::new(0),
                &denied_connector,
            )
        });
        denied
            .write_all(
                format!(
                    "GET http://127.0.0.1:{}/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                    port + 1,
                    port + 1
                )
                .as_bytes(),
            )
            .unwrap();
        assert!(read_response_head(&mut denied).starts_with(b"HTTP/1.1 403"));
        handler.join().unwrap();
        assert_eq!(connector.connect_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn scoped_socks5_connect_uses_the_same_destination_policy_and_rejects_denied_port() {
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = upstream.local_addr().unwrap().port();
        let upstream_thread = std::thread::spawn(move || {
            let (mut stream, _) = upstream.accept().unwrap();
            let mut request = [0; 4];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"ping");
            stream.write_all(b"pong").unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
        });
        let route = PinnedConnectRoutes::Scoped {
            policy: crate::ScopedTcpPolicy::parse([
                &format!("allow-local:127.0.0.1:{port}"),
                "protocols:socks5",
            ])
            .unwrap(),
            domains: vec![],
        };
        let endpoint: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let connector = TestConnector {
            answers: vec![],
            connect_expected: vec![endpoint],
            upstream: endpoint,
            resolve_calls: Arc::new(AtomicUsize::new(0)),
            connect_calls: Arc::new(AtomicUsize::new(0)),
        };
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (server, _) = proxy.accept().unwrap();
        let handler = std::thread::spawn({
            let route = route.clone();
            let connector = connector.clone();
            move || handle_connect_routes(server, &route, &AtomicUsize::new(0), &connector)
        });
        client.write_all(&[5, 1, 0]).unwrap();
        let mut greeting = [0; 2];
        client.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 0]);
        client
            .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, (port >> 8) as u8, port as u8])
            .unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply[0..4], [5, 0, 0, 1]);
        client.write_all(b"ping").unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = [0; 4];
        client.read_exact(&mut response).unwrap();
        assert_eq!(&response, b"pong");
        handler.join().unwrap();
        upstream_thread.join().unwrap();
        assert_eq!(connector.connect_calls.load(Ordering::SeqCst), 1);

        let denied_route = route;
        let denied_connector = connector.clone();
        let mut denied = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
        denied
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (server, _) = proxy.accept().unwrap();
        let handler = std::thread::spawn(move || {
            handle_connect_routes(
                server,
                &denied_route,
                &AtomicUsize::new(0),
                &denied_connector,
            )
        });
        denied.write_all(&[5, 1, 0]).unwrap();
        denied.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 0]);
        let denied_port = port.wrapping_add(1).max(1);
        denied
            .write_all(&[
                5,
                1,
                0,
                1,
                127,
                0,
                0,
                1,
                (denied_port >> 8) as u8,
                denied_port as u8,
            ])
            .unwrap();
        denied.read_exact(&mut reply).unwrap();
        assert_eq!(reply[1], 2);
        handler.join().unwrap();
        assert_eq!(connector.connect_calls.load(Ordering::SeqCst), 1);
    }
}
