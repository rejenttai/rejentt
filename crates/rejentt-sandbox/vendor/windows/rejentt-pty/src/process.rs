use core::fmt;
use std::io;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::fd::RawFd;
use std::process::ExitStatus;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::OnceLock;

use anyhow::anyhow;
#[cfg(not(unix))]
use portable_pty::MasterPty;
use portable_pty::PtySize;
#[cfg(windows)]
use portable_pty::SlavePty;
use tokio::sync::Semaphore;
use tokio::sync::broadcast;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::task::JoinHandle;

use crate::process_group::CANCELLATION_TERMINATION_GRACE_PERIOD;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessSignal {
    Interrupt,
}

pub(crate) fn unsupported_signal(signal: ProcessSignal) -> io::Error {
    match signal {
        ProcessSignal::Interrupt => io::Error::new(
            io::ErrorKind::Unsupported,
            "process interrupt is not supported by this process backend",
        ),
    }
}

pub(crate) fn exit_code_from_status(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }

    -1
}

pub(crate) trait ChildTerminator: Send + Sync {
    fn signal(&mut self, signal: ProcessSignal) -> io::Result<()>;

    /// Return true if the child was asked to exit and needs time to clean up.
    fn request_exit(&self) -> bool {
        false
    }

    fn kill(&mut self) -> io::Result<()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalSize {
    pub rows: u16,
    pub cols: u16,
}

impl Default for TerminalSize {
    fn default() -> Self {
        Self { rows: 24, cols: 80 }
    }
}

impl From<TerminalSize> for PtySize {
    fn from(value: TerminalSize) -> Self {
        Self {
            rows: value.rows,
            cols: value.cols,
            pixel_width: 0,
            pixel_height: 0,
        }
    }
}

pub struct PtyHandles {
    #[cfg(windows)]
    pub _slave: Box<dyn SlavePty + Send>,
    #[cfg(not(unix))]
    pub master: Box<dyn MasterPty + Send>,
    #[cfg(unix)]
    pub master: Arc<std::fs::File>,
}

impl fmt::Debug for PtyHandles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PtyHandles").finish()
    }
}

/// Callback used by driver-backed sessions to resize a PTY-like backend when
/// there is no local `PtyHandles` instance to resize directly.
pub type ResizeFn = Box<dyn FnMut(TerminalSize) -> anyhow::Result<()> + Send>;

/// Handle for driving an interactive process (PTY or pipe).
pub struct ProcessHandle {
    #[cfg(windows)]
    pub(crate) native_pid: Option<u32>,
    #[cfg(windows)]
    pub(crate) windows_job: Option<Arc<crate::JobObject>>,
    writer_tx: StdMutex<Option<mpsc::Sender<Vec<u8>>>>,
    killer: StdMutex<Option<Box<dyn ChildTerminator>>>,
    graceful_termination: Semaphore,
    stdout_reader: Option<JoinHandle<()>>,
    stderr_reader: Option<JoinHandle<()>>,
    writer_handle: StdMutex<Option<JoinHandle<()>>>,
    wait_handle: StdMutex<Option<JoinHandle<()>>>,
    exit_code: Arc<OnceLock<i32>>,
    // PtyHandles must be preserved because the process will receive Control+C if the
    // slave is closed
    _pty_handles: StdMutex<Option<PtyHandles>>,
    // Optional resize hook for driver-backed sessions that proxy PTY control to
    // another backend instead of owning local PTY handles.
    resizer: StdMutex<Option<ResizeFn>>,
    cleanup_confirmation: StdMutex<Option<Arc<std::sync::atomic::AtomicBool>>>,
}

impl fmt::Debug for ProcessHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessHandle").finish()
    }
}

impl ProcessHandle {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        writer_tx: mpsc::Sender<Vec<u8>>,
        killer: Box<dyn ChildTerminator>,
        stdout_reader: Option<JoinHandle<()>>,
        stderr_reader: Option<JoinHandle<()>>,
        writer_handle: JoinHandle<()>,
        wait_handle: JoinHandle<()>,
        exit_code: Arc<OnceLock<i32>>,
        pty_handles: Option<PtyHandles>,
        resizer: Option<ResizeFn>,
    ) -> Self {
        Self {
            writer_tx: StdMutex::new(Some(writer_tx)),
            killer: StdMutex::new(Some(killer)),
            graceful_termination: Semaphore::new(/*permits*/ 1),
            stdout_reader,
            stderr_reader,
            writer_handle: StdMutex::new(Some(writer_handle)),
            wait_handle: StdMutex::new(Some(wait_handle)),
            exit_code,
            _pty_handles: StdMutex::new(pty_handles),
            resizer: StdMutex::new(resizer),
            cleanup_confirmation: StdMutex::new(None),
            #[cfg(windows)]
            native_pid: None,
            #[cfg(windows)]
            windows_job: None,
        }
    }

    /// Kernel PID captured from the child object at spawn, not a workload-supplied identity.
    #[cfg(windows)]
    pub fn windows_process_id(&self) -> Option<u32> {
        self.native_pid
    }

    /// The exact Job assigned during this direct pipe or ConPTY spawn.
    #[cfg(windows)]
    pub fn windows_job(&self) -> Option<Arc<crate::JobObject>> {
        self.windows_job.clone()
    }

    /// Attach explicit native backend cleanup evidence to this process handle.
    pub fn set_cleanup_confirmation(&self, cleanup_confirmed: Arc<std::sync::atomic::AtomicBool>) {
        if let Ok(mut slot) = self.cleanup_confirmation.lock() {
            *slot = Some(cleanup_confirmed);
        }
    }

    /// Shared cleanup evidence, when the backend exposes it.
    pub fn cleanup_confirmation(&self) -> Option<Arc<std::sync::atomic::AtomicBool>> {
        self.cleanup_confirmation
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(Arc::clone))
    }

    pub fn stdout_reader(&self) -> Option<AbortHandle> {
        self.stdout_reader.as_ref().map(JoinHandle::abort_handle)
    }

    pub fn stderr_reader(&self) -> Option<AbortHandle> {
        self.stderr_reader.as_ref().map(JoinHandle::abort_handle)
    }

    /// Returns a channel sender for writing raw bytes to the child stdin.
    pub fn writer_sender(&self) -> mpsc::Sender<Vec<u8>> {
        if let Ok(writer_tx) = self.writer_tx.lock()
            && let Some(writer_tx) = writer_tx.as_ref()
        {
            return writer_tx.clone();
        }

        let (writer_tx, writer_rx) = mpsc::channel(1);
        drop(writer_rx);
        writer_tx
    }

    /// Once this returns true, the exit code is available.
    pub fn has_exited(&self) -> bool {
        self.exit_code.get().is_some()
    }

    /// Returns the exit code if known.
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code.get().copied()
    }

    /// Resize the PTY in character cells.
    pub fn resize(&self, size: TerminalSize) -> anyhow::Result<()> {
        {
            let handles = self
                ._pty_handles
                .lock()
                .map_err(|_| anyhow!("failed to lock PTY handles"))?;
            if let Some(handles) = handles.as_ref() {
                #[cfg(unix)]
                return resize_raw_pty(handles.master.as_raw_fd(), size);
                #[cfg(not(unix))]
                return handles.master.resize(size.into());
            }
        }

        let mut resizer = self
            .resizer
            .lock()
            .map_err(|_| anyhow!("failed to lock PTY resizer"))?;
        if let Some(resizer) = resizer.as_mut() {
            resizer(size)
        } else {
            Err(anyhow!("process is not attached to a PTY"))
        }
    }

    /// Close the child's stdin channel.
    pub fn close_stdin(&self) {
        if let Ok(mut writer_tx) = self.writer_tx.lock() {
            writer_tx.take();
        }
    }

    /// Attempts to kill the child while leaving the reader/writer tasks alive
    /// so callers can still drain output until EOF.
    pub fn request_terminate(&self) {
        if let Ok(mut killer_opt) = self.killer.lock()
            && let Some(mut killer) = killer_opt.take()
        {
            let _ = killer.kill();
        }
    }

    /// Rejentt adaptation: disarm a retired process-group terminator after the host has proved
    /// complete native cleanup. Caller owns the cleanup proof; leader exit
    /// alone is not sufficient because descendants may still be running.
    /// A subsequent handle drop must not signal a possibly reused group.
    pub fn disarm_termination_after_confirmed_cleanup(&self) -> bool {
        if !self.has_exited() {
            return false;
        }
        self.killer.lock().is_ok_and(|mut killer| {
            killer.take();
            true
        })
    }

    pub fn signal(&self, signal: ProcessSignal) -> io::Result<()> {
        let Ok(mut killer_opt) = self.killer.lock() else {
            return Ok(());
        };
        let Some(killer) = killer_opt.as_mut() else {
            return Ok(());
        };

        let result = killer.signal(signal);
        #[cfg(windows)]
        if result.is_ok() {
            killer_opt.take();
        }
        result
    }

    /// Give the whole group time to handle TERM, even if its leader exits first.
    /// The first stop holds the only permit and closes the semaphore when done.
    pub async fn terminate_gracefully(&self) {
        let Ok(_permit) = self.graceful_termination.acquire().await else {
            return;
        };
        let sent = !self.has_exited()
            && self
                .killer
                .lock()
                .is_ok_and(|killer| killer.as_deref().is_some_and(ChildTerminator::request_exit));
        if sent {
            tokio::time::sleep(CANCELLATION_TERMINATION_GRACE_PERIOD).await;
        }
        self.terminate();
        self.graceful_termination.close();
    }

    /// The leader can exit on TERM. Wait for the final group signal before reporting completion.
    pub async fn wait_for_graceful_termination(&self) {
        drop(self.graceful_termination.acquire().await);
    }

    /// Attempts to kill the child and abort I/O helper tasks.
    pub fn terminate(&self) {
        self.request_terminate();

        for reader in [&self.stdout_reader, &self.stderr_reader]
            .into_iter()
            .flatten()
        {
            reader.abort();
        }
        if let Ok(mut h) = self.writer_handle.lock()
            && let Some(handle) = h.take()
        {
            handle.abort();
        }
        if let Ok(mut h) = self.wait_handle.lock()
            && let Some(handle) = h.take()
        {
            // Even a queued PTY waiter must run to reap the terminated child.
            drop(handle);
        }
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        self.terminate();
    }
}

/// Adapts a closure into a `ChildTerminator` implementation.
struct ClosureTerminator {
    inner: Option<Box<dyn FnMut() + Send + Sync>>,
    #[cfg(windows)]
    interrupt_terminates: bool,
}

impl ChildTerminator for ClosureTerminator {
    fn signal(&mut self, signal: ProcessSignal) -> io::Result<()> {
        #[cfg(windows)]
        if self.interrupt_terminates {
            return self.kill();
        }

        Err(unsupported_signal(signal))
    }

    fn kill(&mut self) -> io::Result<()> {
        if let Some(inner) = self.inner.as_mut() {
            (inner)();
        }
        Ok(())
    }
}

#[cfg(unix)]
fn resize_raw_pty(raw_fd: RawFd, size: TerminalSize) -> anyhow::Result<()> {
    let mut winsize = libc::winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let result = unsafe { libc::ioctl(raw_fd, libc::TIOCSWINSZ, &mut winsize) };
    if result == -1 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Combine split stdout/stderr receivers into a single broadcast receiver.
pub fn combine_output_receivers(
    mut stdout_rx: mpsc::Receiver<Vec<u8>>,
    mut stderr_rx: mpsc::Receiver<Vec<u8>>,
) -> broadcast::Receiver<Vec<u8>> {
    let (combined_tx, combined_rx) = broadcast::channel(256);
    tokio::spawn(async move {
        let mut stdout_open = true;
        let mut stderr_open = true;

        loop {
            tokio::select! {
                stdout = stdout_rx.recv(), if stdout_open => match stdout {
                    Some(chunk) => {
                        let _ = combined_tx.send(chunk);
                    }
                    None => {
                        stdout_open = false;
                    }
                },
                stderr = stderr_rx.recv(), if stderr_open => match stderr {
                    Some(chunk) => {
                        let _ = combined_tx.send(chunk);
                    }
                    None => {
                        stderr_open = false;
                    }
                },
                else => break,
            }
        }
    });
    combined_rx
}

/// Return value from PTY or pipe spawn helpers.
#[derive(Debug)]
pub struct SpawnedProcess {
    pub session: ProcessHandle,
    pub stdout_rx: mpsc::Receiver<Vec<u8>>,
    pub stderr_rx: mpsc::Receiver<Vec<u8>>,
    pub exit_rx: oneshot::Receiver<i32>,
}

/// Driver-backed process handles for non-standard spawn backends.
pub struct ProcessDriver {
    pub writer_tx: mpsc::Sender<Vec<u8>>,
    pub stdout_rx: broadcast::Receiver<Vec<u8>>,
    pub stderr_rx: Option<broadcast::Receiver<Vec<u8>>>,
    pub exit_rx: oneshot::Receiver<i32>,
    pub terminator: Option<Box<dyn FnMut() + Send + Sync>>,
    pub writer_handle: Option<JoinHandle<()>>,
    pub resizer: Option<ResizeFn>,
    /// Whether this Windows process is attached to a pseudo-console.
    #[cfg(windows)]
    pub tty: bool,
}

/// Build a `SpawnedProcess` from a driver that supplies stdin/output/exit channels.
pub fn spawn_from_driver(driver: ProcessDriver) -> SpawnedProcess {
    let ProcessDriver {
        writer_tx,
        stdout_rx: stdout_driver_rx,
        stderr_rx: mut stderr_driver_rx,
        exit_rx,
        terminator,
        writer_handle,
        resizer,
        #[cfg(windows)]
        tty,
    } = driver;

    #[cfg(windows)]
    let interrupt_terminates = terminator.is_some() && !tty;

    let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>(256);
    let (stderr_tx, stderr_rx) = mpsc::channel::<Vec<u8>>(256);
    let (exit_seen_tx, exit_seen_rx) = watch::channel(false);
    let spawn_stream_reader =
        |mut output_rx: broadcast::Receiver<Vec<u8>>,
         output_tx: mpsc::Sender<Vec<u8>>,
         mut exit_seen_rx: watch::Receiver<bool>| {
            tokio::spawn(async move {
                loop {
                    let recv_result = if *exit_seen_rx.borrow() {
                        // Once exit has been observed, we no longer want a timer here. Some
                        // backends publish the exit code before their final stdout/stderr bytes
                        // have been forwarded through the broadcast channel, so a fixed grace
                        // period can still drop the tail of the stream under load.
                        //
                        // Instead, keep waiting until the driver closes the broadcast sender.
                        // That makes the shutdown contract explicit: the backend is responsible
                        // for dropping its sender when it has truly finished forwarding output.
                        output_rx.recv().await
                    } else {
                        tokio::select! {
                            _ = exit_seen_rx.changed() => {
                                continue;
                            }
                            result = output_rx.recv() => result,
                        }
                    };
                    match recv_result {
                        Ok(chunk) => {
                            if output_tx.send(chunk).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            })
        };
    let reader_handle = spawn_stream_reader(stdout_driver_rx, stdout_tx, exit_seen_rx.clone());
    let stderr_reader_handle = stderr_driver_rx
        .take()
        .map(|rx| spawn_stream_reader(rx, stderr_tx, exit_seen_rx));

    let writer_handle = writer_handle.unwrap_or_else(|| tokio::spawn(async {}));

    let (exit_tx, exit_rx_out) = oneshot::channel::<i32>();
    let exit_code = Arc::new(OnceLock::new());
    let wait_exit_code = Arc::clone(&exit_code);
    let wait_handle = tokio::spawn(async move {
        let code = exit_rx.await.unwrap_or(-1);
        let _ = wait_exit_code.set(code);
        let _ = exit_seen_tx.send(true);
        let _ = exit_tx.send(code);
    });

    let handle = ProcessHandle::new(
        writer_tx,
        Box::new(ClosureTerminator {
            inner: terminator,
            #[cfg(windows)]
            interrupt_terminates,
        }),
        Some(reader_handle),
        stderr_reader_handle,
        writer_handle,
        wait_handle,
        exit_code,
        /*pty_handles*/ None,
        resizer,
    );

    SpawnedProcess {
        session: handle,
        stdout_rx,
        stderr_rx,
        exit_rx: exit_rx_out,
    }
}

/// Attach the Codex process-session transport to a child that was started by an
/// external, already-authorized launcher.
///
/// The caller configures and starts the command at its own final authorization
/// boundary, then supplies only the resulting child and its process-tree
/// terminator here. The adapter owns piped stdin/stdout/stderr, drains output
/// continuously, and exposes the same resumable handle as the native pipe and
/// PTY launchers.
pub fn spawn_from_std_child(
    mut child: std::process::Child,
    mut terminator: Box<dyn FnMut() + Send + Sync>,
    tty: bool,
) -> io::Result<SpawnedProcess> {
    #[cfg(not(windows))]
    let _ = tty;
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (Some(stdout), Some(stderr)) = (stdout, stderr) else {
        terminator();
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other(
            "session child must provide piped stdout and stderr",
        ));
    };

    let (writer_tx, mut writer_rx) = mpsc::channel::<Vec<u8>>(128);
    let writer_handle = match stdin {
        Some(mut stdin) => tokio::task::spawn_blocking(move || {
            while let Some(bytes) = writer_rx.blocking_recv() {
                if stdin.write_all(&bytes).is_err() || stdin.flush().is_err() {
                    break;
                }
            }
        }),
        None => {
            drop(writer_rx);
            tokio::task::spawn(async {})
        }
    };

    let (stdout_tx, stdout_rx) = broadcast::channel::<Vec<u8>>(256);
    let (stderr_tx, stderr_rx) = broadcast::channel::<Vec<u8>>(256);
    let _stdout_handle = tokio::task::spawn_blocking(move || {
        forward_blocking_output(stdout, stdout_tx);
    });
    let _stderr_handle = tokio::task::spawn_blocking(move || {
        forward_blocking_output(stderr, stderr_tx);
    });

    let (exit_tx, exit_rx) = oneshot::channel::<i32>();
    let exit_code = Arc::new(OnceLock::new());
    let wait_exit_code = Arc::clone(&exit_code);
    let _wait_handle = tokio::task::spawn_blocking(move || {
        let code = child.wait().map(exit_code_from_status).unwrap_or(-1);
        let _ = wait_exit_code.set(code);
        let _ = exit_tx.send(code);
    });

    Ok(spawn_from_driver(ProcessDriver {
        writer_tx,
        stdout_rx,
        stderr_rx: Some(stderr_rx),
        exit_rx,
        terminator: Some(terminator),
        writer_handle: Some(writer_handle),
        resizer: None,
        #[cfg(windows)]
        tty,
    }))
}

/// The process-owned driver runtime must progress even when a synchronous
/// caller is blocking its own Tokio event loop during polling or cleanup.
fn blocking_process_runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Codex process session runtime must be available")
    })
}

/// Synchronous adapter for applications whose process supervisor is synchronous.
///
/// Enter the existing process-owned runtime to schedule driver work, without
/// blocking on a nested runtime. Asynchronous callers retain the separate
/// `spawn_from_std_child` entrypoint and their own runtime ownership.
pub fn spawn_from_std_child_blocking(
    child: std::process::Child,
    terminator: Box<dyn FnMut() + Send + Sync>,
    tty: bool,
) -> io::Result<SpawnedProcess> {
    let _driver = blocking_process_runtime().enter();
    spawn_from_std_child(child, terminator, tty)
}

/// Attach the Codex process-session transport to a child connected to a private Unix PTY.
#[cfg(unix)]
pub fn spawn_from_std_child_with_pty(
    mut child: std::process::Child,
    master: std::fs::File,
    mut terminator: Box<dyn FnMut() + Send + Sync>,
) -> io::Result<SpawnedProcess> {
    if child.stdin.is_some() || child.stdout.is_some() || child.stderr.is_some() {
        terminator();
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other(
            "PTY session child must attach all standard streams to its terminal",
        ));
    }
    // All three operations use the same duplex descriptor. No fallible fd
    // duplication may separate an already-launched child from its terminator.
    let master = Arc::new(master);
    let input_master = Arc::clone(&master);
    let output_master = Arc::clone(&master);
    let (writer_tx, mut writer_rx) = mpsc::channel::<Vec<u8>>(128);
    let writer_handle = tokio::task::spawn_blocking(move || {
        let mut writer = input_master.as_ref();
        while let Some(bytes) = writer_rx.blocking_recv() {
            if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
                break;
            }
        }
    });

    let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>(256);
    let stdout_reader = tokio::task::spawn_blocking(move || {
        let mut reader = output_master.as_ref();
        let mut buffer = vec![0_u8; 8_192];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(length) => {
                    if stdout_tx.blocking_send(buffer[..length].to_vec()).is_err() {
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                #[cfg(target_os = "linux")]
                Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
                Err(_) => break,
            }
        }
    });

    let (child_exit_tx, child_exit_rx) = oneshot::channel::<i32>();
    tokio::task::spawn_blocking(move || {
        let code = child.wait().map(exit_code_from_status).unwrap_or(-1);
        let _ = child_exit_tx.send(code);
    });
    let (exit_tx, exit_rx) = oneshot::channel::<i32>();
    let exit_code = Arc::new(OnceLock::new());
    let wait_exit_code = Arc::clone(&exit_code);
    let wait_handle = tokio::spawn(async move {
        let code = child_exit_rx.await.unwrap_or(-1);
        let _ = wait_exit_code.set(code);
        let _ = exit_tx.send(code);
    });
    let handle = ProcessHandle::new(
        writer_tx,
        Box::new(ClosureTerminator {
            inner: Some(terminator),
            #[cfg(windows)]
            interrupt_terminates: false,
        }),
        Some(stdout_reader),
        None,
        writer_handle,
        wait_handle,
        exit_code,
        Some(PtyHandles { master }),
        None,
    );
    Ok(SpawnedProcess {
        session: handle,
        stdout_rx,
        stderr_rx: {
            let (_tx, rx) = mpsc::channel::<Vec<u8>>(1);
            rx
        },
        exit_rx,
    })
}

/// Synchronous adapter for PTY sessions from a synchronous process supervisor.
#[cfg(unix)]
pub fn spawn_from_std_child_with_pty_blocking(
    child: std::process::Child,
    master: std::fs::File,
    terminator: Box<dyn FnMut() + Send + Sync>,
) -> io::Result<SpawnedProcess> {
    let _driver = blocking_process_runtime().enter();
    spawn_from_std_child_with_pty(child, master, terminator)
}

fn forward_blocking_output(mut reader: impl Read, output_tx: broadcast::Sender<Vec<u8>>) {
    let mut buffer = vec![0_u8; 8_192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(length) => {
                let _ = output_tx.send(buffer[..length].to_vec());
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}
