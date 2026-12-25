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

/// Exact admitted host context and one held Core request only. A handler may
/// transfer the pending reply to the existing frontend event queue or respond
/// synchronously, but must return within its cancellation/approval deadline.
#[cfg(feature = "linked-managed-runtime-qualification")]
pub(crate) type NetworkOwnerHandler<'a> =
    dyn FnMut(NetworkApprovalHostTurn, PendingNetworkApproval, &AtomicBool) -> io::Result<()> + 'a;

#[cfg(feature = "linked-managed-runtime-qualification")]
struct OwnerTurn {
    guard_id: Uuid,
    context: NetworkApprovalHostTurn,
    cancelled: std::sync::Arc<AtomicBool>,
    registration: crate::task_lifecycle::ApprovalRegistration,
}

/// One existing Core approval registration per admitted host turn. The
/// callback polls nonblocking and releases all registration borrows before
/// calling the host handler; it must not reenter a process/session/turn or
/// mutate the workspace.
#[cfg(feature = "linked-managed-runtime-qualification")]
pub(crate) struct NetworkApprovalOwnerPump<'a> {
    turn: std::cell::RefCell<Option<OwnerTurn>>,
    handler: std::cell::RefCell<&'a mut NetworkOwnerHandler<'a>>,
}

#[cfg(feature = "linked-managed-runtime-qualification")]
pub(crate) struct NetworkOwnerTurnGuard<'a, 'handler>(&'a NetworkApprovalOwnerPump<'handler>, Uuid);

#[cfg(feature = "linked-managed-runtime-qualification")]
impl Drop for NetworkOwnerTurnGuard<'_, '_> {
    fn drop(&mut self) {
        let mut turn = self.0.turn.borrow_mut();
        if turn
            .as_ref()
            .is_some_and(|active| active.guard_id == self.1)
        {
            turn.take();
        }
    }
}

#[cfg(feature = "linked-managed-runtime-qualification")]
impl<'a> NetworkApprovalOwnerPump<'a> {
    pub(crate) fn new(handler: &'a mut NetworkOwnerHandler<'a>) -> Self {
        Self {
            turn: std::cell::RefCell::new(None),
            handler: std::cell::RefCell::new(handler),
        }
    }

    pub(crate) fn begin_turn(
        &self,
        session: &crate::task_lifecycle::TaskSession,
        task_id: Uuid,
        turn_id: Uuid,
    ) -> io::Result<NetworkOwnerTurnGuard<'_, 'a>> {
        if self.turn.borrow().is_some() {
            return Err(io::Error::other("another network owner turn is active"));
        }
        let (authority, _) = session
            .task_qualified_network_rules(task_id, turn_id)
            .ok_or_else(|| io::Error::other("managed network approval has no exact live turn"))?;
        let cancelled = session
            .task_cancellation_flag(task_id)
            .ok_or_else(|| io::Error::other("managed network cancellation unavailable"))?;
        let registration = session
            .register_qualified_network_approval(&authority)
            .map_err(io::Error::other)?;
        let guard_id = Uuid::new_v4();
        self.turn.replace(Some(OwnerTurn {
            guard_id,
            context: NetworkApprovalHostTurn {
                session_id: session.id(),
                task_id,
                turn_id,
            },
            cancelled,
            registration,
        }));
        Ok(NetworkOwnerTurnGuard(self, guard_id))
    }

    pub(crate) fn close(&self) {
        self.turn.replace(None);
    }

    pub(crate) fn poll(&self) -> std::ops::ControlFlow<()> {
        use std::ops::ControlFlow;
        use tokio::sync::mpsc::error::TryRecvError;
        let item = {
            let mut turn = self.turn.borrow_mut();
            let Some(active) = turn.as_mut() else {
                return ControlFlow::Continue(());
            };
            if active.cancelled.load(Ordering::SeqCst) {
                turn.take();
                return ControlFlow::Break(());
            }
            match active.registration.try_recv() {
                Ok(pending) => Some((
                    active.context,
                    std::sync::Arc::clone(&active.cancelled),
                    pending,
                )),
                Err(TryRecvError::Empty) => return ControlFlow::Continue(()),
                Err(TryRecvError::Disconnected) => None,
            }
        };
        let Some((context, cancelled, pending)) = item else {
            self.close();
            return ControlFlow::Break(());
        };
        if !context.matches(pending.view().identity) || check_live(&pending, &cancelled).is_err() {
            // Dropping this stale attempt denies it without invoking a host.
            return ControlFlow::Continue(());
        }
        let result = self
            .handler
            .try_borrow_mut()
            .map_err(|_| io::Error::other("network host callback reentered"))
            .and_then(|mut handler| handler(context, pending, &cancelled));
        if result.is_err() {
            self.close();
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }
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
