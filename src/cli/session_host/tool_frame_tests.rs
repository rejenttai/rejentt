// Real JSONL native frontend transport, including the bounded frame writer.
use super::*;
use crate::agent_loop::WorkspaceObservation;
use crate::streaming::{
    EventSink, JsonlSink, ProcessOutputStream, StreamEnvelope, StreamEvent, ToolOutputPreview,
    ToolPresentationDetail, ToolProgressPhase,
};

fn id() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[test]
fn escaped_live_and_settled_detail_fit_the_real_frontend_sink() {
    let mut got = Vec::new();
    let mut deliver = |event: StreamEnvelope| {
        got.push(event);
        Ok(())
    };
    let mut sink = JsonlSink::new(FrontendFrameSink::new(&mut deliver));
    let session = id();
    let task = id();
    let turn = id();
    let invocation = id();
    let run = id();
    let mut sequence = 0;
    let mut send = |event| {
        sequence += 1;
        let envelope = StreamEnvelope {
            version: crate::streaming::STREAM_ENVELOPE_VERSION,
            sequence,
            event,
        };
        let encoded = serde_json::to_vec(&envelope).unwrap();
        assert!(encoded.len() < FRONTEND_FRAME_LIMIT);
        sink.send(&envelope).unwrap();
    };

    let hostile = "\\\"\n".repeat(8192);
    let mut preview = ToolOutputPreview::default();
    let observed = format!("{hostile}ก😺_tail");
    let mut emitted = 0usize;
    for (index, bytes) in observed
        .as_bytes()
        .chunks(rejentt_sandbox::MAX_PROCESS_OUTPUT_CHUNK_BYTES)
        .enumerate()
    {
        preview
            .frames(ProcessOutputStream::Stdout, bytes, |part, text| {
                send(StreamEvent::TaskToolOutput {
                    session_id: session.clone(),
                    task_id: task.clone(),
                    turn_id: turn.clone(),
                    invocation_id: invocation.clone(),
                    run_id: run.clone(),
                    output_sequence: index as u64 + 1,
                    output_part: part,
                    stream: ProcessOutputStream::Stdout,
                    text,
                    truncated: false,
                });
                emitted += 1;
                Ok::<(), ()>(())
            })
            .unwrap();
    }

    let mut result = crate::ProcessResult::empty_for_profile(
        crate::ProcessOutcome::Exited(1),
        crate::ProcessExecutionProfile::SandboxedExecCommandV1,
    );
    result.stdout = hostile.clone();
    result.stderr = hostile.clone();
    result.combined_output = Some(hostile.clone());
    let details = [
        WorkspaceObservation::ProcessFinished { result },
        WorkspaceObservation::PatchApplied {
            path: std::path::PathBuf::from("not shown"),
            bytes_written: hostile.len(),
            before_diff: hostile.clone(),
            after_diff: hostile.clone(),
        },
        WorkspaceObservation::ExtensionCompleted {
            name: "extension".into(),
            result: hostile,
        },
    ];
    for observation in &details {
        send(StreamEvent::TaskToolProgress {
            session_id: session.clone(),
            task_id: task.clone(),
            turn_id: turn.clone(),
            invocation_id: invocation.clone(),
            run_id: Some(run.clone()),
            tool_call_id: Some("x".repeat(256)),
            operation: "bounded-output".into(),
            elapsed_ms: u64::MAX,
            phase: ToolProgressPhase::Completed,
            detail: ToolPresentationDetail::from_observation(observation),
        });
    }
    // A large authorized preview must not poison delivery of subsequent frames.
    send(StreamEvent::TurnCompleted {
        task_id: task,
        turn_id: turn,
        status: "completed".into(),
    });
    assert_eq!(got.len(), emitted + 4);
    let mut projected = String::new();
    let mut cursor = (0, 0);
    for envelope in &got[..emitted] {
        let StreamEvent::TaskToolOutput {
            output_sequence,
            output_part,
            stream,
            text,
            truncated,
            ..
        } = &envelope.event
        else {
            panic!("expected native output")
        };
        assert_eq!(*stream, ProcessOutputStream::Stdout);
        assert!(!truncated);
        let next = (*output_sequence, *output_part);
        assert!(next > cursor);
        if next.0 == cursor.0 {
            assert_eq!(next.1, cursor.1 + 1);
        } else {
            assert_eq!(next.1, 0);
        }
        cursor = next;
        projected.push_str(text);
    }
    assert_eq!(projected, observed);
}
