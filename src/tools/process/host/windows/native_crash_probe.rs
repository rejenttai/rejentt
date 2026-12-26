//! Verify that a sandbox runner stops its payload when its controller dies.

use super::{run_sandboxed_exec_command_observed, HostProcessRequest};
use crate::tools::{capture_workspace_root_at, permission_policy::TaskExecutionPolicy};
use std::io::{BufRead, BufReader, Read, Write};
use std::ops::ControlFlow;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{atomic::AtomicBool, mpsc, Arc};
use std::time::Duration;
use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{
    OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
};

const CONTROLLER: &str = "REJENTT_WINDOWS_SANDBOX_CRASH_CONTROLLER";
const PID_PREFIX: &str = "native-crash-payload-pid=";
const FIXTURE: &str =
    "tools::process::host::windows::tests::real_windows_sandbox_enforces_filesystem_network_and_cleanup";
const CONTROLLER_READY_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CONTROLLER_DIAGNOSTIC_BYTES: usize = 16 * 1024;

pub(super) fn is_controller() -> bool {
    std::env::var(CONTROLLER).as_deref() == Ok("1")
}

pub(super) fn run_controller() {
    let root = PathBuf::from(
        std::env::var_os("REJENTT_WINDOWS_SANDBOX_TEST_ROOT").expect("sandbox fixture root"),
    );
    std::env::set_var("XDG_CONFIG_HOME", root.join("config"));
    let workspace_path = root.join("workspace");
    let workspace = capture_workspace_root_at(&workspace_path).expect("capture crash workspace");
    let request = HostProcessRequest::new(
        "powershell.exe".into(),
        vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            "Write-Output $PID; Start-Sleep -Seconds 30".into(),
        ],
        workspace_path.display().to_string(),
    )
    .expect("valid crash payload")
    // Keep an independent lifetime bound even if the CI fixture itself fails.
    .with_timeout_ms(Some(120_000));
    let mut pending = Vec::new();
    let mut observer = |_run_id, _sequence, stream, bytes: &[u8]| {
        if stream == rejentt_sandbox::ProcessOutputStream::Stdout {
            pending.extend_from_slice(bytes);
            if let Some(line_end) = pending.iter().position(|byte| *byte == b'\n') {
                let pid: u32 = std::str::from_utf8(&pending[..line_end])
                    .expect("ASCII payload readiness")
                    .trim()
                    .parse()
                    .expect("numeric payload ID");
                println!("{PID_PREFIX}{pid}");
                std::io::stdout()
                    .flush()
                    .expect("publish payload readiness");
                pending.clear();
            }
        }
        ControlFlow::Continue(())
    };
    let result = run_sandboxed_exec_command_observed(
        &request,
        &workspace,
        TaskExecutionPolicy::default(),
        Arc::new(AtomicBool::new(false)),
        Box::new(|command, spawn| spawn(command).map_err(rejentt_sandbox::SpawnGateError::Spawn)),
        &mut observer,
    );
    panic!("sandbox controller returned before it was terminated: {result:?}");
}

pub(super) fn verify_controller_crash(root: &Path) -> Result<(), String> {
    let mut controller = Command::new(std::env::current_exe().map_err(|error| error.to_string())?)
        .args([FIXTURE, "--ignored", "--exact", "--nocapture"])
        .env(CONTROLLER, "1")
        .env("REJENTT_WINDOWS_SANDBOX_TEST_ROOT", root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("start crash controller: {error}"))?;

    let stdout = controller.stdout.take().ok_or("no controller stdout")?;
    let stderr = controller.stderr.take().ok_or("no controller stderr")?;
    let (ready, receive) = mpsc::sync_channel(1);
    let (stdout_done, stdout_output) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut output = Vec::new();
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if output.len() < MAX_CONTROLLER_DIAGNOSTIC_BYTES {
                output.extend_from_slice(line.as_bytes());
                output.push(b'\n');
                output.truncate(MAX_CONTROLLER_DIAGNOSTIC_BYTES);
            }
            if let Some(pid) = line
                .strip_prefix(PID_PREFIX)
                .and_then(|pid| pid.parse().ok())
            {
                let _ = ready.send(pid);
            }
        }
        let _ = stdout_done.send(output);
    });
    let (stderr_done, stderr_output) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut output = Vec::new();
        let _ = BufReader::new(stderr)
            .take(MAX_CONTROLLER_DIAGNOSTIC_BYTES as u64)
            .read_to_end(&mut output);
        let _ = stderr_done.send(output);
    });

    let result = (|| -> Result<(), String> {
        let pid = receive
            .recv_timeout(CONTROLLER_READY_TIMEOUT)
            .map_err(|error| format!("sandboxed payload did not report readiness within {CONTROLLER_READY_TIMEOUT:?}: {error}"))?;
        // SAFETY: OpenProcess returns a new handle with only synchronization rights.
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if handle.is_null() {
            return Err(format!(
                "open fixture payload: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: The non-null handle is owned by this scope and anchors the observed PID.
        let process = unsafe { OwnedHandle::from_raw_handle(handle) };
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_TIMEOUT {
            return Err("sandbox payload was not running before controller termination".into());
        }
        controller
            .kill()
            .map_err(|error| format!("kill crash controller: {error}"))?;
        let status = controller
            .wait()
            .map_err(|error| format!("reap crash controller: {error}"))?;
        if status.success() {
            return Err("sandbox controller was not terminated".into());
        }
        // Verify that runner-owned cleanup, not the payload's 30-second timeout, stopped it.
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 5_000) } != WAIT_OBJECT_0 {
            return Err("sandbox payload stayed alive after its controller died".into());
        }
        eprintln!("Windows sandbox stopped the payload after forced controller termination");
        Ok(())
    })();

    let controller_status = if controller.try_wait().ok().flatten().is_none() {
        let _ = controller.kill();
        controller.wait().ok()
    } else {
        controller.try_wait().ok().flatten()
    };
    let stdout = stdout_output
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|_| b"controller stdout remained open after cleanup".to_vec());
    let stderr = stderr_output
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|_| b"controller stderr remained open after cleanup".to_vec());
    if let Err(error) = result {
        return Err(format!(
            "{error}; controller_status={controller_status:?}; controller_stdout={}; controller_stderr={}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        ));
    }
    Ok(())
}
