//! Pinned runner and broker descriptors for the optional generic Linux network scope.
use std::{
    fs::File,
    io,
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::Path,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

/// Opaque native setup descriptors; only the trusted route owner constructs these.
#[doc(hidden)]
pub struct LinuxNetworkBootstrap {
    pub(crate) parent_namespace: String,
    pub(crate) scoped: bool,
    pub(crate) listeners: bool,
    pub(crate) protocols: String,
    pub(crate) runner: File,
    pub(crate) status: File,
    pub(crate) ack: File,
    pub(crate) handoff: Option<UnixStream>,
}

/// Owns pre-ACK native network readiness; never grants task authority.
#[doc(hidden)]
pub struct LinuxNetworkRoute {
    runner: crate::SandboxRunnerPin,
    handshake: crate::runner_handshake::RunnerHandshakePipes,
    parent_namespace: String,
    scope: Option<Arc<crate::ScopedTcpPolicy>>,
    runner_stream: Option<UnixStream>,
    broker_stream: Option<UnixStream>,
    broker_authorization: Option<UnixStream>,
    ready: bool,
}

impl LinuxNetworkRoute {
    pub fn prepare(scope: Option<Arc<crate::ScopedTcpPolicy>>) -> io::Result<Self> {
        let runner = crate::SandboxRunnerPin::resolve_sibling()?;
        let handshake = crate::runner_handshake::RunnerHandshakePipes::new()?;
        let namespace = std::fs::metadata("/proc/self/ns/net")?;
        let (runner_stream, broker_stream) = if scope.is_some() {
            let (a, b) = UnixStream::pair()?;
            (Some(a), Some(b))
        } else {
            (None, None)
        };
        Ok(Self {
            runner,
            handshake,
            parent_namespace: format!("{}:{}", namespace.dev(), namespace.ino()),
            scope,
            runner_stream,
            broker_stream,
            broker_authorization: None,
            ready: false,
        })
    }

    pub fn is_scoped(&self) -> bool {
        self.scope.is_some()
    }

    /// Begin DNS authorization under the current-generation TaskSession gate.
    ///
    /// Keep this operation short so the shared permission lock is not held while the resolver
    /// runs. The caller waits for the broker's pinned-DNS result after leaving that gate.
    #[doc(hidden)]
    pub fn authorize_scoped_broker(&mut self) -> io::Result<()> {
        use std::io::Write;

        if !self.is_scoped() {
            return Ok(());
        }
        let authorization = self
            .broker_authorization
            .as_mut()
            .ok_or_else(|| io::Error::other("scoped broker authorization unavailable"))?;
        authorization.write_all(crate::runner_protocol::SCOPED_BROKER_AUTHORIZATION_FRAME)?;
        authorization.flush()?;

        Ok(())
    }

    /// Wait outside the permission lock for pinned DNS, while preserving prompt cancellation.
    #[doc(hidden)]
    pub fn wait_for_scoped_broker_dns(
        &mut self,
        cancelled: &AtomicBool,
        timeout: Duration,
    ) -> io::Result<()> {
        use std::io::Read;

        if !self.is_scoped() {
            return Ok(());
        }
        let mut authorization = self
            .broker_authorization
            .take()
            .ok_or_else(|| io::Error::other("scoped broker authorization unavailable"))?;
        let deadline = std::time::Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "scoped broker DNS timeout is outside the clock range",
                )
            })?;
        let mut frame = [0u8; 8];
        let mut received = 0;
        while received < frame.len() {
            if cancelled.load(Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "scoped broker DNS wait was cancelled",
                ));
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "scoped broker DNS authorization timed out",
                ));
            }
            authorization.set_read_timeout(Some(remaining.min(Duration::from_millis(100))))?;
            match authorization.read(&mut frame[received..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "scoped broker closed before confirming DNS pinning",
                    ));
                }
                Ok(count) => received += count,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        if &frame != crate::runner_protocol::SCOPED_BROKER_DNS_READY_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "scoped broker did not confirm approved DNS pinning",
            ));
        }
        Ok(())
    }

    pub fn bootstrap(&self) -> io::Result<LinuxNetworkBootstrap> {
        Ok(LinuxNetworkBootstrap {
            parent_namespace: self.parent_namespace.clone(),
            scoped: self.is_scoped(),
            listeners: self
                .scope
                .as_ref()
                .is_none_or(|scope| scope.isolated_loopback_listeners()),
            protocols: self
                .scope
                .as_ref()
                .map_or_else(String::new, |scope| scope.encoded_protocols()),
            runner: self.runner.executable().try_clone()?,
            status: self.handshake.status_writer()?.try_clone()?,
            ack: self.handshake.acknowledgement_reader()?.try_clone()?,
            handoff: self
                .runner_stream
                .as_ref()
                .map(UnixStream::try_clone)
                .transpose()?,
        })
    }

    pub(crate) fn take_broker_command(&mut self, group: &Path) -> io::Result<Command> {
        use std::os::fd::OwnedFd;
        let scope = self
            .scope
            .as_ref()
            .ok_or_else(|| io::Error::other("no scoped broker selected"))?;
        let stream = self
            .broker_stream
            .take()
            .ok_or_else(|| io::Error::other("broker already consumed"))?;
        let (authorization, broker_authorization) = UnixStream::pair()?;
        self.broker_authorization = Some(authorization);
        let args = std::iter::once("--rejentt-scoped-tcp-broker-v1".to_owned())
            .chain(scope.encoded_rules());
        let mut command = crate::managed_connect::build_broker_command(
            &self.runner,
            args,
            group,
            Some(broker_authorization.into()),
        )?;
        command.stdin(Stdio::from(OwnedFd::from(stream)));
        Ok(command)
    }

    /// Accept only the exact requested native readiness before the owner rechecks its grant.
    pub fn confirm(&mut self, cancelled: &AtomicBool, timeout: Duration) -> io::Result<()> {
        use crate::runner_protocol::RunnerStatus;
        self.handshake.close_child_ends();
        self.runner_stream.take();
        if self.ready {
            return Err(io::Error::other("readiness already received"));
        }
        match self.handshake.receive_status(cancelled, timeout)? {
            RunnerStatus::GeneralLoopbackApplied if !self.is_scoped() => {}
            RunnerStatus::GeneralScopedTcpApplied {
                isolated_loopback_listeners,
                ..
            } if self.scope.as_ref().is_some_and(|scope| {
                scope.isolated_loopback_listeners() == isolated_loopback_listeners
            }) => {}
            RunnerStatus::Failed { errno } => return Err(io::Error::from_raw_os_error(errno)),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "native scope readiness does not match selection",
                ))
            }
        }
        self.ready = true;
        Ok(())
    }

    /// The existing task owner must make the final current-generation authorization check.
    pub fn acknowledge(&mut self) -> io::Result<()> {
        if !std::mem::replace(&mut self.ready, false) {
            return Err(io::Error::other("no verified readiness"));
        }
        self.handshake.acknowledge()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner_protocol::{
        encode_status, BrokerReady, RunnerStatus, ACK_FRAME, SCOPED_BROKER_AUTHORIZATION_FRAME,
        SCOPED_BROKER_DNS_READY_FRAME,
    };
    use std::io::{Read, Write};

    #[test]
    fn scoped_broker_authorization_uses_its_private_control_channel() {
        let (authorization, mut broker) = UnixStream::pair().unwrap();
        let responder = std::thread::spawn(move || {
            let mut frame = [0u8; 8];
            broker.read_exact(&mut frame).unwrap();
            assert_eq!(&frame, SCOPED_BROKER_AUTHORIZATION_FRAME);
            broker.write_all(SCOPED_BROKER_DNS_READY_FRAME).unwrap();
        });
        let mut route = LinuxNetworkRoute {
            runner: crate::SandboxRunnerPin::from_open_file(
                File::open(std::env::current_exe().unwrap()).unwrap(),
            )
            .unwrap(),
            handshake: crate::runner_handshake::RunnerHandshakePipes::new().unwrap(),
            parent_namespace: "1:2".into(),
            scope: Some(Arc::new(
                crate::ScopedTcpPolicy::parse(["allow:example.com:443"]).unwrap(),
            )),
            runner_stream: None,
            broker_stream: None,
            broker_authorization: Some(authorization),
            ready: false,
        };
        route.authorize_scoped_broker().unwrap();
        route
            .wait_for_scoped_broker_dns(&AtomicBool::new(false), Duration::from_secs(1))
            .unwrap();
        responder.join().unwrap();
    }

    #[test]
    fn scoped_broker_dns_wait_is_cancellable_after_short_authorization_gate() {
        let (authorization, mut broker) = UnixStream::pair().unwrap();
        let responder = std::thread::spawn(move || {
            let mut frame = [0u8; 8];
            broker.read_exact(&mut frame).unwrap();
            assert_eq!(&frame, SCOPED_BROKER_AUTHORIZATION_FRAME);
            let mut trailing = [0u8; 1];
            assert_eq!(broker.read(&mut trailing).unwrap(), 0);
        });
        let mut route = LinuxNetworkRoute {
            runner: crate::SandboxRunnerPin::from_open_file(
                File::open(std::env::current_exe().unwrap()).unwrap(),
            )
            .unwrap(),
            handshake: crate::runner_handshake::RunnerHandshakePipes::new().unwrap(),
            parent_namespace: "1:2".into(),
            scope: Some(Arc::new(
                crate::ScopedTcpPolicy::parse(["allow:example.com:443"]).unwrap(),
            )),
            runner_stream: None,
            broker_stream: None,
            broker_authorization: Some(authorization),
            ready: false,
        };
        route.authorize_scoped_broker().unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_after = Arc::clone(&cancelled);
        let cancellation = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            cancel_after.store(true, Ordering::SeqCst);
        });
        let started = std::time::Instant::now();
        let error = route
            .wait_for_scoped_broker_dns(&cancelled, Duration::from_secs(1))
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
        assert!(started.elapsed() < Duration::from_millis(500));
        cancellation.join().unwrap();
        drop(route);
        responder.join().unwrap();
    }

    #[test]
    fn wrong_generic_scope_proof_cannot_release_payload() {
        let setup = || LinuxNetworkRoute {
            runner: crate::SandboxRunnerPin::from_open_file(
                File::open(std::env::current_exe().unwrap()).unwrap(),
            )
            .unwrap(),
            handshake: crate::runner_handshake::RunnerHandshakePipes::new().unwrap(),
            parent_namespace: "1:2".into(),
            scope: Some(Arc::new(
                crate::ScopedTcpPolicy::parse(["allow:example.com:443"]).unwrap(),
            )),
            runner_stream: None,
            broker_stream: None,
            broker_authorization: None,
            ready: false,
        };
        let broker = BrokerReady {
            landlock_abi: 4,
            filesystem_confined: true,
            seccomp_applied: true,
            proxy_port: 12345,
        };
        for proof in [
            RunnerStatus::GeneralLoopbackApplied,
            RunnerStatus::Applied { abi: 4 },
            RunnerStatus::GeneralScopedTcpApplied {
                broker,
                isolated_loopback_listeners: true,
            },
        ] {
            let mut route = setup();
            assert!(route.acknowledge().is_err());
            let mut writer = route
                .handshake
                .status_writer()
                .unwrap()
                .try_clone()
                .unwrap();
            let mut ack = route
                .handshake
                .acknowledgement_reader()
                .unwrap()
                .try_clone()
                .unwrap();
            writer.write_all(&encode_status(proof)).unwrap();
            drop(writer);
            assert!(route
                .confirm(&AtomicBool::new(false), Duration::from_secs(1))
                .is_err());
            assert!(route.acknowledge().is_err());
            drop(route);
            assert_eq!(ack.read(&mut [0]).unwrap(), 0);
        }
        let mut route = setup();
        let mut writer = route
            .handshake
            .status_writer()
            .unwrap()
            .try_clone()
            .unwrap();
        let mut ack = route
            .handshake
            .acknowledgement_reader()
            .unwrap()
            .try_clone()
            .unwrap();
        writer
            .write_all(&encode_status(RunnerStatus::GeneralScopedTcpApplied {
                broker,
                isolated_loopback_listeners: false,
            }))
            .unwrap();
        drop(writer);
        route
            .confirm(&AtomicBool::new(false), Duration::from_secs(1))
            .unwrap();
        route.acknowledge().unwrap();
        let mut frame = [0; ACK_FRAME.len()];
        ack.read_exact(&mut frame).unwrap();
        assert_eq!(&frame, ACK_FRAME);
        assert!(route.acknowledge().is_err());
    }
}
