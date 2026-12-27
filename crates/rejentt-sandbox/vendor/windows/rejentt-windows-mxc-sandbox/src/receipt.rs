//! A per-launch local pipe connects the host to its exact CLI wrapper, never to
//! workload stdio. The wrapper opens it before preparing the SDK request. Each
//! receipt is acknowledged after publication, so even an immediate exit cannot
//! race the host's session snapshot.
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Storage::FileSystem::{SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};

const READY: u8 = 1;
const REJECTED: u8 = 2;
const FINISHED: u8 = 3;
const WAIT_FAILED: u8 = 4;
const ACK: u8 = 0xAC;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Endpoint {
    id: u128,
    wrapper_key: [u8; 16],
    host_key: [u8; 16],
    host_pid: u32,
}

impl Endpoint {
    fn path(&self) -> String {
        format!(r"\\.\pipe\rejentt-mxc-status-{:032x}", self.id)
    }
}

/// Evidence emitted by the trusted wrapper, never inferred from exit codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MxcReceipt {
    AwaitingWrapper,
    Preparing,
    Rejected,
    Started,
    Exited(i32),
    WaitFailed,
    UnverifiedMembership,
}

pub struct MxcReceiptTracker {
    pub(super) endpoint: Endpoint,
    state: Arc<Mutex<MxcReceipt>>,
    listener: Mutex<Option<tokio::task::AbortHandle>>,
}

impl MxcReceiptTracker {
    pub fn new(id: u128, wrapper_key: [u8; 16], host_key: [u8; 16]) -> Self {
        Self {
            endpoint: Endpoint {
                id,
                wrapper_key,
                host_key,
                host_pid: std::process::id(),
            },
            state: Arc::new(Mutex::new(MxcReceipt::AwaitingWrapper)),
            listener: Mutex::new(None),
        }
    }
    pub fn current(&self) -> MxcReceipt {
        *self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Bind before the authorized wrapper is started. No remote connections,
    /// further instances, or inherited handles.
    pub fn bind(&self) -> io::Result<NamedPipeServer> {
        ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .max_instances(1)
            .create(self.endpoint.path())
    }
    pub fn monitor(
        &self,
        mut pipe: NamedPipeServer,
        wrapper_pid: Option<u32>,
        job: Arc<rejentt_pty::JobObject>,
    ) {
        let Some(wrapper_pid) = wrapper_pid else {
            return;
        };
        let wrapper_key = self.endpoint.wrapper_key;
        let host_key = self.endpoint.host_key;
        let state = Arc::clone(&self.state);
        let listener = tokio::spawn(async move {
            pipe.connect().await?;
            let mut peer = 0;
            // SAFETY: pipe owns the connected handle; peer is writable.
            if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut peer) } == 0
                || peer != wrapper_pid
            {
                return Err(io::Error::other(
                    "MXC receipt peer is not the spawned wrapper",
                ));
            }
            let mut actual = [0u8; 16];
            pipe.read_exact(&mut actual).await?;
            if actual != wrapper_key {
                return Err(io::Error::other("invalid MXC launch receipt"));
            }
            async fn publish(
                pipe: &mut NamedPipeServer,
                state: &Mutex<MxcReceipt>,
                next: MxcReceipt,
            ) -> io::Result<()> {
                *state.lock().unwrap_or_else(|e| e.into_inner()) = next;
                pipe.write_u8(ACK).await
            }
            *state.lock().unwrap_or_else(|e| e.into_inner()) = MxcReceipt::Preparing;
            pipe.write_all(&host_key).await?;
            match pipe.read_u8().await? {
                REJECTED => return publish(&mut pipe, &state, MxcReceipt::Rejected).await,
                READY => {
                    let child_pid = pipe.read_u32_le().await?;
                    if !matches!(job.contains_process(child_pid), Ok(true)) {
                        *state.lock().unwrap_or_else(|e| e.into_inner()) =
                            MxcReceipt::UnverifiedMembership;
                        return Err(io::Error::other(
                            "native MXC process is not verified in its wrapper job",
                        ));
                    }
                    publish(&mut pipe, &state, MxcReceipt::Started).await?
                }
                _ => return Err(io::Error::other("unexpected MXC startup receipt")),
            }
            let end = match pipe.read_u8().await? {
                FINISHED => MxcReceipt::Exited(pipe.read_i32_le().await?),
                WAIT_FAILED => MxcReceipt::WaitFailed,
                _ => return Err(io::Error::other("unexpected MXC wait receipt")),
            };
            publish(&mut pipe, &state, end).await
        });
        *self.listener.lock().unwrap_or_else(|e| e.into_inner()) = Some(listener.abort_handle());
    }
}

impl Drop for MxcReceiptTracker {
    fn drop(&mut self) {
        if let Some(listener) = self
            .listener
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            listener.abort();
        }
    }
}

pub(super) struct Writer(File);
impl Writer {
    pub(super) fn connect(endpoint: &Endpoint) -> io::Result<Self> {
        // OpenOptions makes a non-inheritable handle by default. Anonymous
        // SQOS prevents a pipe server from impersonating this wrapper.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS)
            .open(endpoint.path())?;
        let mut peer = 0;
        // Do not disclose the client credential to a replacement server.
        // The independent server credential also binds admission if an old
        // controller PID is ever recycled after its pipe has been closed.
        if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut peer) } == 0
            || peer != endpoint.host_pid
        {
            return Err(io::Error::other("unexpected MXC receipt controller"));
        }
        let mut writer = Self(file);
        writer.0.write_all(&endpoint.wrapper_key)?;
        let mut proof = [0; 16];
        writer.0.read_exact(&mut proof)?;
        if proof != endpoint.host_key {
            return Err(io::Error::other("invalid MXC receipt controller"));
        }
        Ok(writer)
    }
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.0.write_all(data)?;
        let mut ack = [0];
        self.0.read_exact(&mut ack)?;
        if ack != [ACK] {
            return Err(io::Error::other("invalid MXC receipt acknowledgement"));
        }
        Ok(())
    }
    pub(super) fn rejected(&mut self) -> io::Result<()> {
        self.send(&[REJECTED])
    }
    pub(super) fn started(&mut self, pid: u32) -> io::Result<()> {
        let mut frame = [READY, 0, 0, 0, 0];
        frame[1..].copy_from_slice(&pid.to_le_bytes());
        self.send(&frame)
    }
    pub(super) fn finished(&mut self, code: i32) -> io::Result<()> {
        let mut frame = [FINISHED, 0, 0, 0, 0];
        frame[1..].copy_from_slice(&code.to_le_bytes());
        self.send(&frame)
    }
    pub(super) fn wait_failed(&mut self) -> io::Result<()> {
        self.send(&[WAIT_FAILED])
    }
}
