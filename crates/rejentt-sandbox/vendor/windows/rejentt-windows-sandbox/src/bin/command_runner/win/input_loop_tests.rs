// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::FromRawHandle;
use std::os::windows::io::OwnedHandle;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context;
use rejentt_pty::JobObject;
use tokio::io::AsyncBufReadExt;
use tokio::io::BufReader;
use tokio::process::Command;
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::System::Threading::OpenProcess;
use windows_sys::Win32::System::Threading::PROCESS_SYNCHRONIZE;
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use super::NonOwningProcessHandle;
use super::spawn_input_loop;

#[tokio::test]
async fn disconnected_control_pipe_terminates_elevated_helper_and_descendants() -> anyhow::Result<()>
{
    let mut command = Command::new("python");
    command
        .args([
            "-u",
            "-c",
            "import subprocess,sys; child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); print(child.pid,flush=True); child.wait()",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let job = Arc::new(JobObject::create_without_breakaway()?);
    let mut helper = job.spawn_contained(&mut command)?;
    let stdout = helper.stdout.take().context("helper stdout")?;
    let mut stdout = BufReader::new(stdout);
    let mut descendant_pid = String::new();
    tokio::time::timeout(
        Duration::from_secs(/*secs*/ 10),
        stdout.read_line(&mut descendant_pid),
    )
    .await??;
    let descendant_pid = descendant_pid.trim().parse()?;
    let descendant = unsafe {
        OpenProcess(
            PROCESS_SYNCHRONIZE,
            /*bInheritHandle*/ 0,
            descendant_pid,
        )
    };
    anyhow::ensure!(!descendant.is_null(), "failed to open sandbox descendant");
    let descendant = unsafe { OwnedHandle::from_raw_handle(descendant as _) };
    let process = helper.raw_handle().context("helper process handle")?;

    let termination_requested = Arc::new(AtomicBool::new(false));
    let input_loop = spawn_input_loop(
        tempfile::tempfile()?,
        /*stdin_handle*/ None,
        Arc::new(Mutex::new(None)),
        Arc::clone(&job),
        NonOwningProcessHandle(process),
        Arc::clone(&termination_requested),
        /*log_dir*/ None,
    );
    input_loop
        .join()
        .expect("elevated runner input loop should stop after pipe disconnect");
    anyhow::ensure!(
        termination_requested.load(Ordering::SeqCst),
        "control-pipe disconnect did not mark the process tree for cleanup"
    );

    let status = tokio::time::timeout(Duration::from_secs(/*secs*/ 2), helper.wait())
        .await
        .context("elevated helper survived control-pipe disconnect")??;
    anyhow::ensure!(!status.success(), "elevated helper unexpectedly succeeded");
    let descendant_status = unsafe {
        WaitForSingleObject(
            descendant.as_raw_handle() as _,
            /*dwMilliseconds*/ 2_000,
        )
    };
    anyhow::ensure!(
        descendant_status == WAIT_OBJECT_0,
        "elevated descendant survived control-pipe disconnect"
    );

    Ok(())
}

#[tokio::test]
async fn elevated_drain_revokes_live_descendants_after_leader_exit() -> anyhow::Result<()> {
    use std::io::Seek as _;
    use std::os::windows::io::BorrowedHandle;
    use tokio::io::AsyncReadExt as _;
    use windows_sys::Win32::Foundation::WAIT_TIMEOUT;

    for cancel in [false, true] {
        let mut command = Command::new("python");
        command.args(["-u", "-c",
            "import subprocess,sys; c=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)'],stdout=sys.stdout); print(c.pid,flush=True)"])
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        let job = Arc::new(JobObject::create_without_breakaway()?);
        let mut root = job.spawn_contained(&mut command)?;
        // The real runner keeps this handle alive while its input loop is active.
        let root_handle =
            unsafe { BorrowedHandle::borrow_raw(root.raw_handle().context("root handle")?) }
                .try_clone_to_owned()?;
        let mut stdout = BufReader::new(root.stdout.take().context("inherited output")?);
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), stdout.read_line(&mut line)).await??;
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, line.trim().parse()?) };
        anyhow::ensure!(!handle.is_null(), "failed to capture native child handle");
        let child = unsafe { OwnedHandle::from_raw_handle(handle as _) };
        let status = tokio::time::timeout(Duration::from_secs(5), root.wait()).await??;
        anyhow::ensure!(status.success(), "root did not exit normally before drain");
        assert_eq!(
            unsafe { WaitForSingleObject(child.as_raw_handle() as _, 0) },
            WAIT_TIMEOUT
        );

        let job_for_drain = Arc::clone(&job);
        let runtime = tokio::runtime::Handle::current();
        let (timed_out, cancelled, empty) =
            tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                let requested = Arc::new(AtomicBool::new(false));
                let mut pipe = tempfile::tempfile()?;
                super::write_frame(
                    &mut pipe,
                    &super::FramedMessage {
                        version: super::IPC_PROTOCOL_VERSION,
                        message: super::Message::Terminate {
                            payload: Default::default(),
                        },
                    },
                )?;
                pipe.rewind()?;
                let input_job = Arc::clone(&job_for_drain);
                let request_for_input = Arc::clone(&requested);
                Ok(super::finish_runner_output(
                    &job_for_drain,
                    false,
                    true,
                    (!cancel).then_some(Duration::from_millis(100)),
                    &requested,
                    None,
                    move |may_join| {
                        assert!(may_join);
                        if cancel {
                            spawn_input_loop(
                                pipe,
                                None,
                                Arc::new(Mutex::new(None)),
                                input_job,
                                NonOwningProcessHandle(root_handle.as_raw_handle().cast()),
                                request_for_input,
                                None,
                            )
                            .join()
                            .expect("terminate frame reader");
                        }
                        runtime.block_on(async {
                            tokio::time::timeout(
                                Duration::from_secs(5),
                                stdout.read_to_end(&mut Vec::new()),
                            )
                            .await
                            .is_ok_and(|r| r.is_ok())
                        })
                    },
                )?)
            })
            .await??;
        assert_eq!((timed_out, cancelled, empty), (!cancel, cancel, true));
        assert_eq!(
            unsafe { WaitForSingleObject(child.as_raw_handle() as _, 2_000) },
            WAIT_OBJECT_0
        );
        assert_eq!(job.active_process_count()?, 0);
    }
    Ok(())
}
