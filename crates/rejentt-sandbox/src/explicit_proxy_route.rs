//! Staged explicit proxy bootstrap, adapted from pinned OpenAI Codex
//! linux-sandbox/src/proxy_routing.rs (68d847b07bcc38a7ca8cbf623f74bb0abefcf962,
//! Apache-2.0). No native managed-network permission selects this stage yet.
//! The caller must pin the inner helper and prove its namespace before activation;
//! the outer supervisor must retain the host endpoint, authenticate upstream
//! connections with the host-only attribution token, and own relay lifetimes.

use crate::proxy_lifecycle::{private_control_pair, receive_listener, send_listener};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const HOST_BRIDGE_READY: u8 = 1;
const HANDOFF_TIMEOUT: Duration = Duration::from_secs(30);

/// Each distinct endpoint has an exclusive anonymous channel. This descriptor
/// stays with the host-owned bridge; no endpoint or attribution credential is
/// transferred to the isolated payload.
pub(super) struct HostRoute {
    endpoint: SocketAddr,
    control: UnixStream,
}

/// Only the channel travels with the trusted inner bootstrap. Its private
/// socketpair origin authenticates the readiness byte, not a payload-supplied
/// environment string or a connectable Unix socket pathname.
pub(super) struct InnerRoute {
    control: UnixStream,
}

/// Deduplicate by exact endpoint, as the pinned source does for proxy aliases.
/// The authorized endpoints must come from the existing host-owned proxy
/// instance, not command environment or an arbitrary loopback port grant.
pub(super) fn prepare_routes(
    requested: impl IntoIterator<Item = SocketAddr>,
    authorized: &BTreeSet<SocketAddr>,
) -> io::Result<Vec<(HostRoute, InnerRoute)>> {
    let endpoints: BTreeSet<_> = requested.into_iter().collect();
    if endpoints.is_empty()
        || endpoints.iter().any(|endpoint| {
            !endpoint.ip().is_loopback() || endpoint.port() == 0 || !authorized.contains(endpoint)
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "explicit proxy endpoint is outside the host-owned listener set",
        ));
    }

    endpoints
        .into_iter()
        .map(|endpoint| {
            let (host, sandbox) = private_control_pair()?;
            Ok((
                HostRoute {
                    endpoint,
                    control: host,
                },
                InnerRoute { control: sandbox },
            ))
        })
        .collect()
}

impl HostRoute {
    /// Transfer listener ownership to the host supervisor. Only after the
    /// listener is validated is readiness sent and the bootstrap channel closed.
    /// The returned listener may belong to a different network namespace; the
    /// endpoint is the already validated host-side upstream.
    pub(super) fn receive(mut self) -> io::Result<(SocketAddr, TcpListener)> {
        self.control.set_read_timeout(Some(HANDOFF_TIMEOUT))?;
        self.control.set_write_timeout(Some(HANDOFF_TIMEOUT))?;
        let listener = receive_listener(&self.control)?;
        self.control.write_all(&[HOST_BRIDGE_READY])?;
        drop(self.control);
        Ok((self.endpoint, listener))
    }
}

impl InnerRoute {
    pub(super) fn into_control(self) -> UnixStream {
        self.control
    }

    #[cfg(feature = "explicit-proxy-host-fixture")]
    pub(super) fn from_control(control: UnixStream) -> Self {
        Self { control }
    }

    /// Called only by the mounted, pinned, trusted inner helper after network
    /// namespace setup. The trusted caller owns the descriptor and consumes it.
    /// Neither the control nor listener descriptor survives a successful return.
    pub(super) fn activate(mut self) -> io::Result<u16> {
        self.control.set_read_timeout(Some(HANDOFF_TIMEOUT))?;
        self.control.set_write_timeout(Some(HANDOFF_TIMEOUT))?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        send_listener(&self.control, &listener)?;
        let mut ready = [0u8; 1];
        self.control.read_exact(&mut ready)?;
        if ready != [HOST_BRIDGE_READY] {
            return Err(io::Error::other("host bridge did not accept its listener"));
        }
        // Require the expected supervisor to release its bootstrap channel,
        // rather than accepting an ACK followed by arbitrary trailing bytes.
        if self.control.read(&mut ready)? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected trailing proxy readiness data",
            ));
        }
        Ok(port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;

    #[test]
    fn only_exact_host_listener_endpoints_can_allocate_private_routes() {
        let accepted = "127.0.0.1:4321".parse().unwrap();
        let authorized = BTreeSet::from([accepted]);
        for denied in [
            "127.0.0.1:4322",
            "127.0.0.2:4321",
            "127.0.0.1:0",
            "192.0.2.1:4321",
        ] {
            assert!(prepare_routes([denied.parse().unwrap()], &authorized).is_err());
        }
        assert!(prepare_routes([], &authorized).is_err());
        assert_eq!(
            prepare_routes([accepted, accepted], &authorized)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn activated_listener_is_owned_only_by_host_and_can_exchange_bytes() {
        let endpoint = "127.0.0.1:4321".parse().unwrap();
        let (host, inner) = prepare_routes([endpoint], &BTreeSet::from([endpoint]))
            .unwrap()
            .pop()
            .unwrap();
        let receiver = std::thread::spawn(move || host.receive().unwrap());
        let port = inner.activate().unwrap();
        let (actual, listener) = receiver.join().unwrap();
        assert_eq!(actual, endpoint);
        assert_eq!(listener.local_addr().unwrap().port(), port);
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        let (mut received, _) = listener.accept().unwrap();
        client.write_all(b"hello").unwrap();
        let mut data = [0; 5];
        received.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"hello");
        drop(listener);
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err());
    }

    #[test]
    fn missing_invalid_or_trailing_ready_fails_closed() {
        for response in [&[][..], &[0][..], &[HOST_BRIDGE_READY, 0][..]] {
            let (host, inner) = private_control_pair().unwrap();
            let receiver = std::thread::spawn(move || {
                let mut host = host;
                let _listener = receive_listener(&host).unwrap();
                host.write_all(response).unwrap();
            });
            assert!(InnerRoute { control: inner }.activate().is_err());
            receiver.join().unwrap();
        }
    }
}
