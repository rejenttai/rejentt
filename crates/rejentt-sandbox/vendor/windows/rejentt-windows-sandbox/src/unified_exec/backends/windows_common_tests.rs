// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
//! The result-metric hook must preserve terminal exit codes and pipe-failure behavior.

use super::*;
use crate::ipc_framed::ExitPayload;
use crate::ipc_framed::write_frame;
use pretty_assertions::assert_eq;
use std::io::Seek;

#[test]
fn runner_result_reporting_preserves_exit_and_closed_pipe_results() -> Result<()> {
    for (exit_code, timed_out, process_tree_stopped, expected) in [
        (Some(0), false, true, 0),
        (Some(23), false, true, 23),
        // Normal sessions preserve descendants by Codex contract, so an unverified empty Job
        // Object does not turn a successfully exited foreground command into exit code -1.
        (Some(0), false, false, 0),
        (Some(192), true, false, -1),
        (Some(192), true, true, 192),
        (None, false, true, -1),
    ] {
        let mut frames = tempfile::tempfile()?;
        if let Some(exit_code) = exit_code {
            write_frame(
                &mut frames,
                &FramedMessage {
                    version: IPC_PROTOCOL_VERSION,
                    message: Message::Exit {
                        payload: ExitPayload {
                            exit_code,
                            timed_out,
                            process_tree_stopped,
                        },
                    },
                },
            )?;
        }
        frames.rewind()?;
        let (stdout_tx, _stdout_rx) = mpsc::channel(1);
        let (exit_tx, exit_rx) = oneshot::channel();
        start_runner_stdout_reader(
            frames, stdout_tx, /*stderr_tx*/ None, exit_tx, /*runner_process*/ None,
        );
        assert_eq!(exit_rx.blocking_recv()?, expected);
    }
    Ok(())
}

#[test]
fn runner_output_burst_preserves_both_streams_before_exit() -> Result<()> {
    let mut frames = tempfile::tempfile()?;
    let mut expected = Vec::new();
    for value in 0_u32..320 {
        let bytes = value.to_le_bytes();
        expected.extend(bytes);
        for stream in [OutputStream::Stdout, OutputStream::Stderr] {
            write_frame(
                &mut frames,
                &FramedMessage {
                    version: IPC_PROTOCOL_VERSION,
                    message: Message::Output {
                        payload: crate::ipc_framed::OutputPayload {
                            stream,
                            data_b64: encode_bytes(&bytes),
                        },
                    },
                },
            )?;
        }
    }
    write_frame(
        &mut frames,
        &FramedMessage {
            version: IPC_PROTOCOL_VERSION,
            message: Message::Exit {
                payload: ExitPayload {
                    exit_code: 0,
                    timed_out: false,
                    process_tree_stopped: true,
                },
            },
        },
    )?;
    frames.rewind()?;
    let (out, mut stdout) = mpsc::channel(1);
    let (err, mut stderr) = mpsc::channel(1);
    let (exit, status) = oneshot::channel();
    start_runner_stdout_reader(frames, out, Some(err), exit, None);
    // The runner reader owns a single IPC stream including the exit frame.
    // Drain both streams, never await exit first with full output queues.
    for bytes in expected.chunks_exact(4) {
        assert_eq!(stdout.blocking_recv().as_deref(), Some(bytes));
        assert_eq!(stderr.blocking_recv().as_deref(), Some(bytes));
    }
    assert_eq!(status.blocking_recv()?, 0);
    assert!(stdout.blocking_recv().is_none() && stderr.blocking_recv().is_none());
    Ok(())
}

#[test]
fn runner_completion_requires_tree_confirmation_for_timeout_or_cancellation() {
    for (exit, runner_stopped, termination_requested, expected) in [
        (Some((0, false, false)), true, false, true),
        (Some((0, false, false)), true, true, false),
        (Some((192, true, false)), true, false, false),
        (Some((192, true, true)), true, false, true),
        (Some((0, false, true)), true, true, true),
        (Some((0, false, true)), false, false, false),
        (None, true, false, false),
    ] {
        assert_eq!(
            runner_completion_confirmed(exit, runner_stopped, termination_requested),
            expected,
            "exit={exit:?}, runner_stopped={runner_stopped}, termination_requested={termination_requested}"
        );
    }
}
