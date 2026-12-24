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

/// Readiness for a listener received from the trusted inner process. Keeping
/// this separate lets the supervisor activate the complete HTTP+SOCKS bridge
/// before acknowledging either channel.
pub(super) struct PendingHostReady(UnixStream);

impl PendingHostReady {
    pub(super) fn acknowledge(mut self) -> io::Result<()> {
        self.0.write_all(&[HOST_BRIDGE_READY])
    }
}

impl HostRoute {
    #[cfg(feature = "explicit-proxy-host-fixture")]
    pub(super) fn clone_control(&self) -> io::Result<UnixStream> {
        self.control.try_clone()
    }

    pub(super) fn receive_pending(self) -> io::Result<(SocketAddr, TcpListener, PendingHostReady)> {
        self.control.set_read_timeout(Some(HANDOFF_TIMEOUT))?;
        self.control.set_write_timeout(Some(HANDOFF_TIMEOUT))?;
        let listener = receive_listener(&self.control)?;
        Ok((self.endpoint, listener, PendingHostReady(self.control)))
    }

    /// Preserve the existing single-listener echo fixture.
    pub(super) fn receive(self) -> io::Result<(SocketAddr, TcpListener)> {
        let (endpoint, listener, ready) = self.receive_pending()?;
        ready.acknowledge()?;
        Ok((endpoint, listener))
    }
}

/// Until the owner acknowledges the entire set, the trusted helper retains
/// the listener and control. Any error drops both and must prevent literal exec.
pub(super) struct PendingInnerReady {
    control: UnixStream,
    listener: TcpListener,
}

impl PendingInnerReady {
    pub(super) fn finish(mut self) -> io::Result<u16> {
        let mut ready = [0u8; 1];
        self.control.read_exact(&mut ready)?;
        if ready != [HOST_BRIDGE_READY] {
            return Err(io::Error::other("host bridge did not accept its listener"));
        }
        if self.control.read(&mut ready)? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected trailing proxy readiness data",
            ));
        }
        Ok(self.listener.local_addr()?.port())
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

    /// Send each private listener before awaiting the complete host bridge.
    pub(super) fn begin(self) -> io::Result<PendingInnerReady> {
        self.control.set_read_timeout(Some(HANDOFF_TIMEOUT))?;
        self.control.set_write_timeout(Some(HANDOFF_TIMEOUT))?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        send_listener(&self.control, &listener)?;
        Ok(PendingInnerReady {
            control: self.control,
            listener,
        })
    }

    /// Existing single-listener qualification; no descriptor survives return.
    pub(super) fn activate(self) -> io::Result<u16> {
        self.begin()?.finish()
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
    fn both_listeners_transfer_before_full_owner_acknowledgment() {
        let http = "127.0.0.1:4321".parse().unwrap();
        let socks = "127.0.0.1:4322".parse().unwrap();
        let authorized = BTreeSet::from([http, socks]);
        let (hosts, inners): (Vec<_>, Vec<_>) = prepare_routes([http, socks], &authorized)
            .unwrap()
            .into_iter()
            .unzip();
        let pending = inners
            .into_iter()
            .map(InnerRoute::begin)
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        let received = hosts
            .into_iter()
            .map(HostRoute::receive_pending)
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        let mut ports = Vec::new();
        for (endpoint, listener, ready) in received {
            assert!(authorized.contains(&endpoint));
            ports.push((listener.local_addr().unwrap().port(), listener));
            ready.acknowledge().unwrap();
        }
        let acknowledged = pending
            .into_iter()
            .map(PendingInnerReady::finish)
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            acknowledged,
            ports.iter().map(|(port, _)| *port).collect::<Vec<_>>()
        );
        assert_ne!(acknowledged[0], acknowledged[1]);
    }

    #[cfg(feature = "explicit-proxy-host-fixture")]
    #[test]
    fn supervisor_duplicate_interrupts_private_receive_before_ack() {
        let endpoint = "127.0.0.1:4321".parse().unwrap();
        let (host, inner) = prepare_routes([endpoint], &BTreeSet::from([endpoint]))
            .unwrap()
            .pop()
            .unwrap();
        let cancel = host.clone_control().unwrap();
        let worker = std::thread::spawn(move || host.receive_pending().is_err());
        cancel.shutdown(std::net::Shutdown::Both).unwrap();
        assert!(worker.join().unwrap());
        assert!(inner.activate().is_err());
    }

    #[test]
    fn partial_owner_acknowledgment_fails_closed() {
        let http = "127.0.0.1:4321".parse().unwrap();
        let socks = "127.0.0.1:4322".parse().unwrap();
        let (hosts, inners): (Vec<_>, Vec<_>) =
            prepare_routes([http, socks], &BTreeSet::from([http, socks]))
                .unwrap()
                .into_iter()
                .unzip();
        let pending = inners
            .into_iter()
            .map(InnerRoute::begin)
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        let mut received = hosts
            .into_iter()
            .map(HostRoute::receive_pending)
            .collect::<io::Result<Vec<_>>>()
            .unwrap()
            .into_iter();
        let (_, first, ready) = received.next().unwrap();
        ready.acknowledge().unwrap();
        drop(received); // second listener rejected, no second ready
        assert!(pending
            .into_iter()
            .map(PendingInnerReady::finish)
            .collect::<io::Result<Vec<_>>>()
            .is_err());
        drop(first);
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
