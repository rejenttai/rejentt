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
        let (stdout_tx, _stdout_rx) = broadcast::channel(1);
        let (exit_tx, exit_rx) = oneshot::channel();
        start_runner_stdout_reader(
            frames, stdout_tx, /*stderr_tx*/ None, exit_tx, /*runner_process*/ None,
        );
        assert_eq!(exit_rx.blocking_recv()?, expected);
    }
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
