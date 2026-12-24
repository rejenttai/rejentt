//! Controlled CLI host qualification only. The ordinary action prompter
//! owns the terminal exclusively; no concurrent terminal input reader or
//! model WorkspaceAction is created by this adapter.

use super::{escape_terminal_argument, OfflinePermissionPrompter};
use crate::contracts::network_approval::{
    NetworkApprovalIdentity, NetworkApprovalProtocol, PendingNetworkApproval,
};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Clone, Copy, Debug)]
pub(crate) struct NetworkApprovalHostTurn {
    pub(crate) session_id: Uuid,
    pub(crate) task_id: Uuid,
    pub(crate) turn_id: Uuid,
}

impl NetworkApprovalHostTurn {
    fn matches(self, identity: NetworkApprovalIdentity) -> bool {
        self.session_id == identity.session_id
            && self.task_id == identity.current_task
            && self.turn_id == identity.current_turn
    }
}

fn check_live(pending: &PendingNetworkApproval, cancelled: &AtomicBool) -> io::Result<()> {
    if cancelled.load(Ordering::SeqCst) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "host turn cancelled",
        ));
    }
    if Instant::now() >= pending.view().deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "network approval expired",
        ));
    }
    if !pending.is_live() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "network approval revoked",
        ));
    }
    Ok(())
}

/// The host owns the terminal description for this whole scope. Discard
/// trailing/partial input before returning it to the ordinary prompt owner.
struct FlushApprovalInput(libc::c_int);

impl Drop for FlushApprovalInput {
    fn drop(&mut self) {
        // SAFETY: the terminal File remains borrowed by the caller until
        // after this local guard drops; this only flushes input.
        unsafe {
            libc::tcflush(self.0, libc::TCIFLUSH);
        }
    }
}

impl OfflinePermissionPrompter {
    /// The caller owns an idle, separate open file description for its
    /// controlling terminal. Requiring `&mut self` serializes this prompt
    /// with normal action confirmation in the same host. The qualified
    /// adapter never changes terminal mode or descriptor flags.
    pub(crate) fn confirm_qualified_network_with_terminal(
        &mut self,
        terminal: &mut File,
        expected: NetworkApprovalHostTurn,
        pending: PendingNetworkApproval,
        cancelled: &AtomicBool,
    ) -> io::Result<bool> {
        if !self.enabled {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "no terminal approval channel",
            ));
        }
        let identity = pending.view().identity;
        if !expected.matches(identity) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "network approval belongs to another host turn",
            ));
        }
        check_live(&pending, cancelled)?;
        let fd = terminal.as_raw_fd();
        // SAFETY: F_GETFL only reads flags on the exclusively held terminal descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "network approval requires a nonblocking terminal descriptor",
            ));
        }
        let mut settings = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: tcgetattr initializes the provided structure on success.
        if unsafe { libc::tcgetattr(fd, settings.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: tcgetattr just initialized settings successfully.
        let settings = unsafe { settings.assume_init() };
        if settings.c_lflag & libc::ICANON == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "network approval requires an idle canonical terminal",
            ));
        }
        // Discard any answer typed before this exact prompt, never changing
        // cooked/raw mode or flags. The caller must own the idle terminal.
        // SAFETY: scalar fd and TCIFLUSH on its own controlling terminal.
        if unsafe { libc::tcflush(fd, libc::TCIFLUSH) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let _flush_input = FlushApprovalInput(fd);
        check_live(&pending, cancelled)?;
        let view = pending.view();
        let protocol = match view.protocol {
            NetworkApprovalProtocol::Http => "HTTP",
            NetworkApprovalProtocol::HttpsConnect => "HTTPS CONNECT",
            NetworkApprovalProtocol::Socks5Tcp => "SOCKS5 TCP",
        };
        writeln!(terminal, "Approve one held network attempt only?")?;
        writeln!(
            terminal,
            "Destination: {protocol} {}:{}",
            escape_terminal_argument(&view.host),
            view.port
        )?;
        writeln!(
            terminal,
            "Session: {}; current task: {}; turn: {}",
            identity.session_id, identity.current_task, identity.current_turn
        )?;
        writeln!(
            terminal,
            "Origin task: {}; turn: {}; run: {}; request: {}",
            identity.origin_task, identity.origin_turn, identity.run_id, identity.request_id
        )?;
        writeln!(
            terminal,
            "This answer does not change the network policy or authorize future attempts."
        )?;
        // A delayed reply to an earlier prompt must not approve a different
        // request, even if no other reader owns this terminal.
        let exact_reply = format!("yes {}", identity.request_id);
        write!(
            terminal,
            "Type {exact_reply} to approve this attempt only: "
        )?;
        terminal.flush()?;

        let mut answer = Vec::with_capacity(exact_reply.len());
        let mut byte = [0_u8];
        let approved = loop {
            check_live(&pending, cancelled)?;
            let remaining = view.deadline.saturating_duration_since(Instant::now());
            let wait = remaining.min(Duration::from_millis(50)).as_millis().max(1) as i32;
            let mut descriptor = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll receives an initialized single descriptor and a bounded timeout.
            let status = unsafe { libc::poll(&mut descriptor, 1, wait) };
            if status < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if status == 0 {
                continue;
            }
            if descriptor.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "network approval terminal disconnected",
                ));
            }
            check_live(&pending, cancelled)?;
            match terminal.read(&mut byte) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "network approval terminal closed",
                    ))
                }
                Ok(_) if byte[0] == b'\n' => {
                    break answer.eq_ignore_ascii_case(exact_reply.as_bytes())
                }
                Ok(_) if byte[0] == b'\r' => continue,
                Ok(_) => {
                    answer.push(byte[0]);
                    if answer.len() > exact_reply.len() {
                        break false;
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue
                }
                Err(error) => return Err(error),
            }
        };
        check_live(&pending, cancelled)?;
        pending.respond(identity, approved).map_err(|error| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("network approval unavailable: {error:?}"),
            )
        })?;
        Ok(approved)
    }
}
