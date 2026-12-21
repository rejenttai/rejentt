//! Adapt native MXC pipe and PTY processes to Rejentt's shared process handle.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::Context;
use anyhow::Result;
use mxc_sdk::v1;

// The ETW functions used by tracelogging are documented Advapi32 exports on
// both Windows toolchains; 1.2.3 leaves their import library to the application.
#[link(name = "advapi32")]
unsafe extern "system" {}

/// Spawn a native SDK process and map its pipe/PTY lifecycle into Rejentt's
/// existing task-bound process-session transport.
pub(super) fn spawn(
    request: v1::ContainerRequest,
    tty: bool,
) -> Result<rejentt_pty::SpawnedProcess> {
    if tty {
        spawn_pty(request)
    } else {
        spawn_pipes(request)
    }
}

fn spawn_pipes(request: v1::ContainerRequest) -> Result<rejentt_pty::SpawnedProcess> {
    let mut process = v1::spawn(request, v1::SpawnOptions::default())
        .map_err(|error| anyhow::anyhow!("MXC native process spawn failed ({:?})", error.code))?;
    let stdin = process.take_stdin();
    let Some(stdout) = process.take_stdout() else {
        let _ = process.kill();
        let _ = process.wait();
        anyhow::bail!("MXC native process has no stdout pipe");
    };
    let Some(stderr) = process.take_stderr() else {
        let _ = process.kill();
        let _ = process.wait();
        anyhow::bail!("MXC native process has no stderr pipe");
    };
    let process = Arc::new(Mutex::new(process));
    let (writer_tx, mut writer_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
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
            tokio::spawn(async {})
        }
    };

    let (stdout_tx, stdout_rx) = tokio::sync::broadcast::channel::<Vec<u8>>(256);
    let (stderr_tx, stderr_rx) = tokio::sync::broadcast::channel::<Vec<u8>>(256);
    let stdout_reader = thread::Builder::new()
        .name("rejentt-mxc-stdout".to_owned())
        .spawn(move || forward_output(stdout, stdout_tx));
    let stdout_reader = match stdout_reader {
        Ok(reader) => reader,
        Err(error) => {
            terminate_pipes(&process);
            return Err(error).context("starting MXC stdout reader");
        }
    };
    let stderr_reader = thread::Builder::new()
        .name("rejentt-mxc-stderr".to_owned())
        .spawn(move || forward_output(stderr, stderr_tx));
    let stderr_reader = match stderr_reader {
        Ok(reader) => reader,
        Err(error) => {
            terminate_pipes(&process);
            let _ = stdout_reader.join();
            return Err(error).context("starting MXC stderr reader");
        }
    };

    let cleanup = Arc::new(AtomicBool::new(false));
    let wait_cleanup = Arc::clone(&cleanup);
    let wait_process = Arc::clone(&process);
    let (exit_tx, exit_rx) = tokio::sync::oneshot::channel::<i32>();
    let waiter = thread::Builder::new()
        .name("rejentt-mxc-wait".to_owned())
        .spawn(move || {
            let result = loop {
                let status = wait_process
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .try_wait();
                match status {
                    Ok(Some(_)) => {
                        break wait_process
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .wait()
                            .ok();
                    }
                    Ok(None) => thread::sleep(Duration::from_millis(10)),
                    Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                        break Some(v1::WaitResult::TimedOut);
                    }
                    Err(_) => break None,
                }
            };
            let code = match result {
                Some(v1::WaitResult::Exited(code)) => {
                    let warnings = wait_process
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .warnings();
                    wait_cleanup.store(warnings.is_empty(), Ordering::Release);
                    code
                }
                Some(v1::WaitResult::TimedOut) | None => -1,
            };
            let _ = exit_tx.send(code);
        });
    if let Err(error) = waiter {
        terminate_pipes(&process);
        let _ = stdout_reader.join();
        let _ = stderr_reader.join();
        return Err(error).context("starting MXC process waiter");
    }

    let terminate_process = Arc::clone(&process);
    let spawned = rejentt_pty::spawn_from_driver(rejentt_pty::ProcessDriver {
        writer_tx,
        stdout_rx,
        stderr_rx: Some(stderr_rx),
        exit_rx,
        terminator: Some(Box::new(move || {
            let _ = terminate_process
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .kill();
        })),
        writer_handle: Some(writer_handle),
        resizer: None,
        tty: false,
    });
    spawned
        .session
        .set_cleanup_confirmation(Arc::clone(&cleanup));
    drop(stdout_reader);
    drop(stderr_reader);
    Ok(spawned)
}

fn spawn_pty(request: v1::ContainerRequest) -> Result<rejentt_pty::SpawnedProcess> {
    let process = v1::spawn_with_pty(
        request,
        v1::SpawnWithPtyOptions {
            size: v1::MxcPtySize::default(),
            ..Default::default()
        },
    )
    .map_err(|error| anyhow::anyhow!("MXC native PTY spawn failed ({:?})", error.code))?;
    let process = Arc::new(process);
    let writer = match process.take_writer() {
        Ok(writer) => writer,
        Err(error) => {
            terminate_pty(&process);
            return Err(error).context("opening MXC PTY input");
        }
    };
    let reader = match process.try_clone_reader() {
        Ok(reader) => reader,
        Err(error) => {
            terminate_pty(&process);
            return Err(error).context("opening MXC PTY output");
        }
    };
    let (writer_tx, mut writer_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
    let writer_handle = tokio::task::spawn_blocking(move || {
        let mut writer = writer;
        while let Some(bytes) = writer_rx.blocking_recv() {
            if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
                break;
            }
        }
    });
    let (stdout_tx, stdout_rx) = tokio::sync::broadcast::channel::<Vec<u8>>(256);
    let stdout_reader = thread::Builder::new()
        .name("rejentt-mxc-pty-output".to_owned())
        .spawn(move || forward_output(reader, stdout_tx));
    let stdout_reader = match stdout_reader {
        Ok(reader) => reader,
        Err(error) => {
            let closer = process.stdout_closer();
            let _ = process.kill();
            if let Some(closer) = closer {
                closer.close();
            }
            let _ = process.wait();
            return Err(error).context("starting MXC PTY reader");
        }
    };
    let cleanup = Arc::new(AtomicBool::new(false));
    let wait_cleanup = Arc::clone(&cleanup);
    let wait_process = Arc::clone(&process);
    let (exit_tx, exit_rx) = tokio::sync::oneshot::channel::<i32>();
    let waiter = thread::Builder::new()
        .name("rejentt-mxc-pty-wait".to_owned())
        .spawn(move || {
            let result = wait_process.wait();
            let code = match result {
                Ok(v1::WaitResult::Exited(code)) => {
                    wait_cleanup.store(wait_process.warnings().is_empty(), Ordering::Release);
                    code
                }
                Ok(v1::WaitResult::TimedOut) | Err(_) => -1,
            };
            let _ = exit_tx.send(code);
        });
    if let Err(error) = waiter {
        let closer = process.stdout_closer();
        let _ = process.kill();
        if let Some(closer) = closer {
            closer.close();
        }
        let _ = process.wait();
        let _ = stdout_reader.join();
        return Err(error).context("starting MXC PTY waiter");
    }

    let terminate_process = Arc::clone(&process);
    let resize_process = Arc::clone(&process);
    let spawned = rejentt_pty::spawn_from_driver(rejentt_pty::ProcessDriver {
        writer_tx,
        stdout_rx,
        stderr_rx: None,
        exit_rx,
        terminator: Some(Box::new(move || {
            let _ = terminate_process.kill();
        })),
        writer_handle: Some(writer_handle),
        resizer: Some(Box::new(move |size| {
            resize_process
                .resize(v1::MxcPtySize {
                    rows: size.rows,
                    cols: size.cols,
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .map_err(anyhow::Error::from)
        })),
        tty: true,
    });
    spawned
        .session
        .set_cleanup_confirmation(Arc::clone(&cleanup));
    drop(stdout_reader);
    Ok(spawned)
}

fn terminate_pipes(process: &Arc<Mutex<v1::MxcProcess>>) {
    let mut process = process
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _ = process.kill();
    let _ = process.wait();
}

fn terminate_pty(process: &Arc<v1::MxcPtyProcess>) {
    let _ = process.kill();
    let _ = process.wait();
}

fn forward_output(mut reader: impl Read, sender: tokio::sync::broadcast::Sender<Vec<u8>>) {
    let mut buffer = vec![0_u8; 8_192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(length) => {
                let _ = sender.send(buffer[..length].to_vec());
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}
