//! Descriptor ownership for Linux's private managed route handoff.
//!
//! Adapted from OpenAI Codex `codex-rs/linux-sandbox/src/proxy_lifecycle.rs`
//! at commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0).
//! Rejentt retains its versioned broker readiness and one-byte wire marker.
//! Received descriptors are CLOEXEC and owned even when validation rejects
//! them. Validation does not authenticate a sender: only the existing trusted
//! supervisor creates the exclusive channel and assigns it to the fixed
//! runner/broker before the payload starts.
//!
//! No network authorization, sandbox mode or backend is enabled here.

use rustix::io::retry_on_intr;
use rustix::net::ipproto;
use rustix::net::sockopt;
use rustix::net::RecvAncillaryBuffer;
use rustix::net::RecvAncillaryMessage;
use rustix::net::RecvFlags;
use rustix::net::ReturnFlags;
use rustix::net::SendAncillaryBuffer;
use rustix::net::SendAncillaryMessage;
use rustix::net::SendFlags;
use rustix::net::SocketType;
use std::io;
use std::io::IoSlice;
use std::io::IoSliceMut;
use std::mem::MaybeUninit;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::net::TcpListener;
use std::os::fd::AsFd;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

const LISTENER_MESSAGE: u8 = b'L';

/// Allocate the exclusive bootstrap pair before spawning either helper.
pub(crate) fn private_control_pair() -> io::Result<(UnixStream, UnixStream)> {
    let (host, sandbox) = UnixStream::pair()?;
    Ok((
        UnixStream::from(move_fd_above_stdio(host.into())?),
        UnixStream::from(move_fd_above_stdio(sandbox.into())?),
    ))
}

pub(crate) fn send_listener(channel: &UnixStream, listener: &TcpListener) -> io::Result<()> {
    let descriptors = [listener.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&descriptors)) {
        return Err(io::Error::other("missing proxy listener control header"));
    }
    // rustix surfaces EINTR on both its libc and raw-syscall backends.
    // Retry interrupted sends so a handled signal does not abort the handoff.
    let sent = retry_on_intr(|| {
        rustix::net::sendmsg(
            channel,
            &[IoSlice::new(&[LISTENER_MESSAGE])],
            &mut control,
            SendFlags::NOSIGNAL,
        )
    })?;
    if sent != 1 {
        return Err(io::Error::other("failed to transfer proxy listener"));
    }
    Ok(())
}

pub(crate) fn receive_listener(channel: &UnixStream) -> io::Result<TcpListener> {
    let mut byte = [0_u8];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    // rustix surfaces EINTR on both its libc and raw-syscall backends.
    // Retry interrupted receives so a handled signal does not abort the handoff.
    let message = retry_on_intr(|| {
        rustix::net::recvmsg(
            channel,
            &mut [IoSliceMut::new(&mut byte)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )
    })?;

    // Alignment headroom can fit extra descriptors. Own all of them before checking
    // the count; rustix also closes any descriptors left undrained on error paths.
    let mut descriptors = Vec::new();
    let mut unexpected_message = false;
    for ancillary in control.drain() {
        match ancillary {
            RecvAncillaryMessage::ScmRights(received) => descriptors.extend(received),
            _ => unexpected_message = true,
        }
    }
    if message.bytes != 1
        || byte != [LISTENER_MESSAGE]
        || message
            .flags
            .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC)
        || unexpected_message
        || descriptors.len() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid proxy listener handoff",
        ));
    }

    let listener = TcpListener::from(descriptors.remove(/*index*/ 0));
    if sockopt::socket_type(&listener)? != SocketType::STREAM
        || sockopt::socket_protocol(&listener)? != Some(ipproto::TCP)
        || !sockopt::socket_acceptconn(&listener)?
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxy handoff requires a TCP listener",
        ));
    }
    if !matches!(listener.local_addr()?, SocketAddr::V4(address)
        if *address.ip() == Ipv4Addr::LOCALHOST && address.port() != 0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxy listener must be bound to IPv4 loopback",
        ));
    }
    Ok(listener)
}

pub(crate) fn move_fd_above_stdio(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() > libc::STDERR_FILENO {
        return Ok(fd);
    }

    // SAFETY: F_DUPFD_CLOEXEC takes an integer lower bound, not a pointer;
    // `fd` owns the live descriptor throughout the call.
    let relocated_fd = unsafe {
        libc::fcntl(
            fd.as_raw_fd(),
            libc::F_DUPFD_CLOEXEC,
            libc::STDERR_FILENO + 1,
        )
    };
    if relocated_fd < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: F_DUPFD_CLOEXEC returned a new descriptor; the original owner drops here.
    Ok(unsafe { OwnedFd::from_raw_fd(relocated_fd) })
}

#[cfg(test)]
#[path = "proxy_lifecycle_tests.rs"]
mod tests;
