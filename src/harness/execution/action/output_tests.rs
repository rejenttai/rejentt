use super::*;
use crate::task_lifecycle::{TaskState, TurnState};
use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};
use crate::tools::process::HostProcessRequest;
use rejentt_sandbox::ProcessOutputStream;
use std::ops::ControlFlow;

#[test]
fn live_output_tracks_only_the_authorized_process_and_its_owner_continuation() {
    let root = crate::test_support::TempDir::with_prefix("rejentt-owner-tool-output-");
    let mut session = TaskSession::new_in_workspace(root.path()).unwrap();
    let task = session.create_task("owner stdout and stderr").id();
    let entry = session.get_task_mut(task).unwrap();
    entry.transition(TaskState::Running).unwrap();
    let turn = entry.create_turn().unwrap();
    entry.transition_turn(turn, TurnState::Running).unwrap();
    let action = WorkspaceAction::ExecCommand {
        request: HostProcessRequest::new_shell(
            r#"printf ready; IFS= read -r line; printf 'received:%s' "$line" >&2"#.into(),
            None,
            Some("/bin/sh".into()),
            Some(false),
        )
        .unwrap()
        .with_yield_time_ms(250),
    };
    // Providing a callback alone must never authorize a process or leak bytes.
    let mut leaked = false;
    let denied = execute_action_with_revision_and_output(
        &session,
        task,
        turn,
        &action,
        None,
        None,
        &mut |_, _, _, _: &[u8]| {
            leaked = true;
            ControlFlow::Continue(())
        },
    )
    .unwrap();
    assert!(matches!(denied, ActionExecution::Failed { .. }));
    assert!(!leaked);
    session
        .set_task_execution_policy(
            task,
            TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest),
        )
        .unwrap();
    let receive = |chunks: &mut Vec<(Uuid, u64, ProcessOutputStream, Vec<u8>)>,
                   action: &WorkspaceAction| {
        let mut observer = |id, seq, stream, bytes: &[u8]| {
            chunks.push((id, seq, stream, bytes.to_vec()));
            ControlFlow::Continue(())
        };
        let ActionExecution::Observation(WorkspaceObservation::ProcessFinished { result }) =
            execute_action_with_revision_and_output(
                &session,
                task,
                turn,
                action,
                None,
                None,
                &mut observer,
            )
            .unwrap()
        else {
            panic!("expected supervised process observation")
        };
        result
    };
    let mut start = Vec::new();
    let result = receive(&mut start, &action);
    assert_eq!(result.outcome, crate::ProcessOutcome::Running);
    let resume = WorkspaceAction::WriteStdin {
        session_id: result.session_id.unwrap(),
        chars: "ok\n".into(),
        yield_time_ms: 1_000,
        max_output_tokens: None,
    };
    let mut finish = Vec::new();
    let result = receive(&mut finish, &resume);
    assert_eq!(result.outcome, crate::ProcessOutcome::Exited(0));
    assert!(result.cleanup_confirmed);
    // Sequence is per interaction, while run_id is stable across owner polls.
    // Scheduling may defer a stdout read into the second poll; do not assume timing.
    for interaction in [&start, &finish] {
        for (i, (_, seq, _, _)) in interaction.iter().enumerate() {
            assert_eq!(*seq, i as u64 + 1);
        }
    }
    let chunks = [start, finish].concat();
    let bytes = |stream| {
        chunks
            .iter()
            .filter(|(_, _, s, _)| *s == stream)
            .flat_map(|(_, _, _, b)| b.iter().copied())
            .collect::<Vec<_>>()
    };
    assert_eq!(bytes(ProcessOutputStream::Stdout), b"ready");
    assert_eq!(bytes(ProcessOutputStream::Stderr), b"received:ok");
    assert!(chunks.iter().all(|(id, _, _, _)| *id == chunks[0].0));
}
