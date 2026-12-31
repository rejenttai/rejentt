//! Exercise production provider decoders through the existing CLI JSONL sink.

use super::{drive_text_source, drive_text_source_to_outputs, TestTaskOutput};
use crate::agent_loop::WorkspaceObservation;
use crate::brain::{
    AdapterId, ModelDecisionSource, OllamaDecisionSource, OpenAiCompatibleDecisionSource,
    OpenAiCompatibleProvider, ResponsesDecisionSource, ResponsesProvider,
};
use crate::streaming::{JsonlEventReader, StreamEvent, TaskInvocationOutcome};
use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::num::NonZeroUsize;
use std::sync::mpsc::{self, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(5);
const FRAME_LIMIT: usize = 4096;

fn accept(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + WAIT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => return stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "no loopback CLI request");
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept fixture request: {error}"),
        }
    }
}

fn read_request(stream: &mut TcpStream) -> Value {
    let mut reader = BufReader::new(stream).take(24 * 1024);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.starts_with("POST "));
    let mut body_len = None;
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        if let Some((key, value)) = line.split_once(':') {
            if key.eq_ignore_ascii_case("content-length") {
                body_len = Some(value.trim().parse::<usize>().unwrap());
            }
        }
    }
    let n = body_len.expect("request declares length");
    assert!(n <= 16 * 1024);
    let mut body = vec![0; n];
    reader.read_exact(&mut body).unwrap();
    serde_json::from_slice(&body).unwrap()
}

fn frame(event: &str, data: Value) -> String {
    format!("event: {event}\ndata: {data}\n\n")
}

fn text_frame(text: &str) -> String {
    frame(
        "response.output_text.delta",
        json!({
            "type": "response.output_text.delta",
            "output_index": 0,
            "item_id": "message_fixture",
            "content_index": 0,
            "delta": text
        }),
    )
}

fn completion() -> String {
    completion_with_usage(Value::Null)
}

fn completion_with_usage(usage: Value) -> String {
    completion_with_call(
        "call_fixture",
        "complete_task",
        json!({"result":"finish-fixture"}),
        usage,
    )
}

fn completion_with_call(call_id: &str, name: &str, arguments: Value, usage: Value) -> String {
    [
        frame(
            "response.output_item.added",
            json!({"output_index": 1, "item":{
                "type":"function_call", "call_id":call_id, "name":name
            }}),
        ),
        frame(
            "response.function_call_arguments.delta",
            json!({
                "output_index": 1, "delta": arguments.to_string()
            }),
        ),
        frame(
            "response.function_call_arguments.done",
            json!({"output_index": 1}),
        ),
        frame(
            "response.output_item.done",
            json!({"output_index": 1, "item":{
                "type":"function_call", "call_id":call_id, "name":name
            }}),
        ),
        frame(
            "response.completed",
            json!({"response":{"status":"completed", "usage": usage}}),
        ),
    ]
    .concat()
}

struct ObservedOutput {
    bytes: Vec<u8>,
    preview_observed: Option<SyncSender<()>>,
}

impl Write for ObservedOutput {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.preview_observed.is_some() {
            let mut reader = JsonlEventReader::new(
                self.bytes.as_slice(),
                NonZeroUsize::new(FRAME_LIMIT).unwrap(),
            );
            if let Some(first) = reader.next_event().expect("first well-formed event") {
                assert!(matches!(first.event,
                    StreamEvent::TextDelta { item_id, text } if item_id == "decision-1" && text == "ก่อน "
                ));
                if let Some(second) = reader.next_event().expect("second well-formed event") {
                    assert!(matches!(second.event,
                        StreamEvent::TextDelta { item_id, text } if item_id == "decision-1" && text == "เสร็จ"
                    ));
                    assert!(reader.next_event().unwrap().is_none());
                    self.preview_observed.take().unwrap().send(()).unwrap();
                }
            }
        }
        Ok(())
    }
}

#[test]
fn responses_text_reaches_cli_jsonl_before_the_provider_completes() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (preview_observed, preview_seen) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        stream.set_write_timeout(Some(WAIT)).unwrap();
        let request = read_request(&mut stream);
        assert_eq!(request["stream"], true);
        let partial = text_frame("ก่อน ") + &text_frame("เสร็จ");
        let final_frames = completion();
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{partial}",
            partial.len() + final_frames.len()).unwrap();
        preview_seen
            .recv_timeout(WAIT)
            .expect("CLI flushes both text events before completion");
        stream.write_all(final_frames.as_bytes()).unwrap();
    });

    let model = ResponsesDecisionSource::with_endpoint(
        "fixture-model",
        ResponsesProvider::OpenAi,
        "synthetic-key",
        1,
        endpoint,
    );
    let source = ModelDecisionSource::from_source_for_test(AdapterId::RESPONSES, model);
    let mut output = ObservedOutput {
        bytes: Vec::new(),
        preview_observed: Some(preview_observed),
    };
    let (result, _, _, _) = drive_text_source(source, true, None, false, true, &mut output);
    server.join().expect("bounded fixture completed");
    result.expect("CLI task completed");
    let mut reader = JsonlEventReader::new(
        output.bytes.as_slice(),
        NonZeroUsize::new(FRAME_LIMIT).unwrap(),
    );
    let mut last = None;
    let mut outcomes = 0;
    let mut text_deltas = 0;
    while let Some(event) = reader.next_event().unwrap() {
        if matches!(event.event, StreamEvent::TextDelta { .. }) {
            text_deltas += 1;
        }
        if matches!(event.event, StreamEvent::TaskOutcome { .. }) {
            outcomes += 1;
        }
        last = Some(event.event);
    }
    assert_eq!(outcomes, 1);
    assert_eq!(text_deltas, 2);
    assert!(matches!(
        last,
        Some(StreamEvent::TaskOutcome {
            outcome: TaskInvocationOutcome::Succeeded,
            ..
        })
    ));
    let raw = String::from_utf8(output.bytes).unwrap();
    assert!(!raw.contains("finish-fixture"));
    assert!(!raw.contains("synthetic-key"));
    assert!(!raw.contains("call_fixture"));
}

#[test]
fn responses_final_usage_reaches_the_cli_only_after_accepted_completion() {
    for (opt_in, completed) in [(true, true), (false, true), (true, false)] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let mut stream = accept(&listener);
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(WAIT)).unwrap();
            stream.set_write_timeout(Some(WAIT)).unwrap();
            assert_eq!(read_request(&mut stream)["stream"], true);
            let mut body = text_frame("preview");
            if completed {
                body.push_str(&completion_with_usage(json!({
                    "input_tokens": 12, "output_tokens": 0, "total_tokens": 12
                })));
            } else {
                body.push_str(&frame(
                    "response.incomplete",
                    json!({
                        "response":{"status":"incomplete", "usage":{"input_tokens":42}}
                    }),
                ));
            }
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        });
        let model = ResponsesDecisionSource::with_endpoint(
            "fixture-model",
            ResponsesProvider::OpenAi,
            "fixture-only-key",
            1,
            endpoint,
        );
        let mut source = ModelDecisionSource::from_source_for_test(AdapterId::RESPONSES, model);
        if opt_in {
            source.enable_final_token_usage();
        }
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let (run, _, task, _) = drive_text_source_to_outputs(
            source,
            true,
            None,
            true,
            true,
            TestTaskOutput {
                frontend_progress: false,
                stdout: &mut stdout,
                stderr: &mut stderr,
                usage_route: opt_in.then_some(("openai", "fixture-model")),
                model_usage_jsonl: false,
                task_start_event: true,
                cancellation: None,
            },
        );
        server.join().unwrap();
        let run = run.expect("task reaches an outcome");
        let mut reader =
            JsonlEventReader::new(stdout.as_slice(), NonZeroUsize::new(FRAME_LIMIT).unwrap());
        let (mut saw_text, mut reports, mut outcome) = (false, 0, None);
        while let Some(envelope) = reader.next_event().unwrap() {
            match envelope.event {
                StreamEvent::TextDelta { text, .. } if text == "preview" => saw_text = true,
                StreamEvent::TaskModelUsageFinal {
                    task_id,
                    turn_id,
                    provider,
                    model,
                    decision,
                    attempt,
                    prompt_tokens,
                    completion_tokens,
                    total_tokens,
                    ..
                } => {
                    assert!(saw_text && outcome.is_none());
                    assert_eq!(
                        (task_id, turn_id),
                        (task.to_string(), run.turn_id.to_string())
                    );
                    assert_eq!(
                        (provider.as_str(), model.as_str(), decision, attempt),
                        ("openai", "fixture-model", 1, 1)
                    );
                    assert_eq!(
                        (prompt_tokens, completion_tokens, total_tokens),
                        (Some(12), Some(0), Some(12))
                    );
                    reports += 1;
                }
                StreamEvent::TaskOutcome {
                    outcome: terminal, ..
                } => outcome = Some(terminal),
                _ => {}
            }
        }
        assert!(saw_text);
        assert_eq!(reports, usize::from(opt_in && completed));
        assert_eq!(
            outcome,
            Some(if completed {
                TaskInvocationOutcome::Succeeded
            } else {
                TaskInvocationOutcome::Failed
            })
        );
    }
}

#[test]
fn responses_final_usage_is_scoped_to_each_completed_decision() {
    for second_usage in [Value::Null, json!({"output_tokens":0})] {
        let second_reports_zero = !second_usage.is_null();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let replies = [
                completion_with_call(
                    "call_fixture_list",
                    "list_directory",
                    json!({"path":"."}),
                    json!({"input_tokens":7,"output_tokens":3,"total_tokens":10}),
                ),
                completion_with_call(
                    "call_fixture_complete",
                    "complete_task",
                    json!({"result":"finish-fixture"}),
                    second_usage,
                ),
            ];
            for body in replies {
                let mut stream = accept(&listener);
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                stream.set_write_timeout(Some(WAIT)).unwrap();
                let request = read_request(&mut stream);
                assert_eq!(request["stream"], true);
                assert_eq!(request["model"], "fixture-model");
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let model = ResponsesDecisionSource::with_endpoint(
            "fixture-model",
            ResponsesProvider::OpenAi,
            "fixture-only-key",
            2,
            endpoint,
        );
        let mut source = ModelDecisionSource::from_source_for_test(AdapterId::RESPONSES, model);
        source.enable_final_token_usage();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let (run, _, task, _) = drive_text_source_to_outputs(
            source,
            true,
            None,
            true,
            true,
            TestTaskOutput {
                frontend_progress: false,
                stdout: &mut stdout,
                stderr: &mut stderr,
                usage_route: Some(("openai", "fixture-model")),
                model_usage_jsonl: false,
                task_start_event: true,
                cancellation: None,
            },
        );
        server.join().expect("bounded Responses fixture completed");
        let run = run.expect("CLI records the terminal outcome");
        assert_eq!(run.actions_taken, 2);
        let mut reader =
            JsonlEventReader::new(stdout.as_slice(), NonZeroUsize::new(FRAME_LIMIT).unwrap());
        let mut samples = Vec::new();
        let mut outcome = None;
        while let Some(envelope) = reader.next_event().unwrap() {
            match envelope.event {
                StreamEvent::TaskModelUsageFinal {
                    task_id,
                    turn_id,
                    provider,
                    model,
                    decision,
                    attempt,
                    prompt_tokens,
                    completion_tokens,
                    total_tokens,
                    ..
                } => {
                    assert!(outcome.is_none());
                    assert_eq!(
                        (task_id, turn_id),
                        (task.to_string(), run.turn_id.to_string())
                    );
                    assert_eq!(
                        (provider.as_str(), model.as_str(), attempt),
                        ("openai", "fixture-model", 1)
                    );
                    samples.push((decision, prompt_tokens, completion_tokens, total_tokens));
                }
                StreamEvent::TaskOutcome {
                    outcome: terminal, ..
                } => {
                    assert!(outcome.replace(terminal).is_none());
                }
                _ => {}
            }
        }
        let mut expected = vec![(1, Some(7), Some(3), Some(10))];
        if second_reports_zero {
            expected.push((2, None, Some(0), None));
        }
        assert_eq!(samples, expected);
        assert_eq!(outcome, Some(TaskInvocationOutcome::Succeeded));
    }
}

#[test]
fn compatible_final_token_reports_remain_distinct_from_missing_data_and_failure() {
    verify_compatible_final_token_reports(
        OpenAiCompatibleProvider::Groq,
        "groq",
        "openai/gpt-oss-120b",
    );
}

#[test]
fn other_compatible_routes_reconcile_usage_without_rejecting_the_decision() {
    use OpenAiCompatibleProvider::*;
    for (route, selector, model) in [
        (Cloudflare, "cloudflare", "@cf/meta/llama-3.1-8b-instruct"),
        (
            CloudflareAiGateway,
            "cloudflare-ai-gateway",
            "@cf/meta/llama-3.1-8b-instruct",
        ),
        (OpenRouter, "openrouter", "vendor/fixture-model"),
        (DeepSeek, "deepseek", "deepseek-flash"),
        (Zai, "zai", "fixture-model"),
        (Mistral, "mistral", "fixture-model"),
    ] {
        verify_compatible_final_token_reports(route, selector, model);
    }
}

#[test]
fn nvidia_nim_final_token_reports_use_the_explicit_cli_route_without_streaming() {
    verify_compatible_final_token_reports(
        OpenAiCompatibleProvider::NvidiaNim,
        "nvidia_nim",
        "nvidia/fixture-model",
    );
}

#[test]
fn nvidia_sse_cli_reports_usage_only_after_done_without_replaying() {
    const MODEL: &str = "nvidia/nemotron-3.5-super-vl-120b-a12b";
    const PROVIDER: &str = "nvidia_nim";
    const REASONING: &str = "fixture-private-reasoning";
    const CALL: &str = "fixture-private-call";
    const KEY: &str = "fixture-private-synthetic-key";

    for complete in [false, true] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let (finished, task_finished) = mpsc::channel();

        let server = thread::spawn(move || {
            let mut stream = accept(&listener);
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(WAIT)).unwrap();
            stream.set_write_timeout(Some(WAIT)).unwrap();
            let request = read_request(&mut stream);
            assert_eq!(request["model"], MODEL);
            assert_eq!(request["stream"], true);
            assert_eq!(request["stream_options"]["include_usage"], true);
            assert!(request.get("parallel_tool_calls").is_none());
            let mut body = [
                json!({"choices":[{"index":0,"delta":{"reasoning_content":REASONING},"finish_reason":null}]}),
                json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":CALL,"type":"function","function":{"name":"complete_task","arguments":json!({"result":"fixture-completed"}).to_string()}}]},"finish_reason":null}]}),
                json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}),
                json!({"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}),
            ].iter().map(|value| format!("data: {value}\n\n")).collect::<String>();
            if complete {
                body.push_str("data: [DONE]\n\n");
            }
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            drop(stream);
            let deadline = Instant::now() + WAIT;
            loop {
                match listener.accept() {
                    Ok(_) => panic!("a completed or partial stream must not be replayed"),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => panic!("observe loopback fixture: {error}"),
                }
                if task_finished.try_recv().is_ok() {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "CLI did not finish after stream EOF"
                );
                thread::sleep(Duration::from_millis(5));
            }
        });
        let source = OpenAiCompatibleDecisionSource::with_streaming_endpoint_for_test(
            MODEL,
            OpenAiCompatibleProvider::NvidiaNim,
            KEY,
            1,
            endpoint,
        );
        let mut source =
            ModelDecisionSource::from_source_for_test(AdapterId::OPENAI_COMPATIBLE, source);
        source.enable_final_token_usage();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let (run, _, task, workspace) = drive_text_source_to_outputs(
            source,
            false,
            None,
            true,
            true,
            TestTaskOutput {
                frontend_progress: false,
                stdout: &mut stdout,
                stderr: &mut stderr,
                usage_route: Some((PROVIDER, MODEL)),
                model_usage_jsonl: false,
                task_start_event: true,
                cancellation: None,
            },
        );
        finished.send(()).unwrap();
        server
            .join()
            .expect("bounded NVIDIA fixture completed without replay");
        let run = run.expect("CLI emits a terminal outcome");
        assert!(std::fs::read_dir(workspace.path())
            .unwrap()
            .next()
            .is_none());
        for private in [KEY, CALL, REASONING] {
            assert!(!String::from_utf8_lossy(&stdout).contains(private));
            assert!(!String::from_utf8_lossy(&stderr).contains(private));
        }
        let mut reader =
            JsonlEventReader::new(stdout.as_slice(), NonZeroUsize::new(FRAME_LIMIT).unwrap());
        let mut usage = Vec::new();
        let mut outcome = None;
        while let Some(envelope) = reader.next_event().unwrap() {
            assert!(outcome.is_none(), "outcome is the last event");
            match envelope.event {
                StreamEvent::TaskModelUsageFinal {
                    task_id,
                    turn_id,
                    decision,
                    attempt,
                    provider,
                    model,
                    prompt_tokens,
                    completion_tokens,
                    total_tokens,
                    ..
                } => {
                    assert_eq!(
                        (task_id, turn_id),
                        (task.to_string(), run.turn_id.to_string())
                    );
                    assert_eq!(
                        (provider.as_str(), model.as_str(), decision, attempt),
                        (PROVIDER, MODEL, 1, 1)
                    );
                    usage.push((prompt_tokens, completion_tokens, total_tokens));
                }
                StreamEvent::TaskOutcome {
                    outcome: terminal, ..
                } => outcome = Some(terminal),
                _ => {}
            }
        }
        if complete {
            assert_eq!(usage, [(Some(7), Some(3), Some(10))]);
            assert_eq!(outcome, Some(TaskInvocationOutcome::Succeeded));
        } else {
            assert!(usage.is_empty(), "usage before DONE is not a final sample");
            assert_eq!(outcome, Some(TaskInvocationOutcome::Failed));
        }
    }
}

fn verify_compatible_final_token_reports(
    route: OpenAiCompatibleProvider,
    selector: &'static str,
    model_id: &'static str,
) {
    use crate::cli::task::options::parse_task_arguments;
    use std::ffi::OsString;

    let flags = [
        "--json",
        "--task-model-usage-events",
        "--provider",
        selector,
        "--model",
        model_id,
    ]
    .map(OsString::from);
    let arguments = parse_task_arguments(&flags).expect("typed usage accepts the built-in route");
    let usage_route = arguments.final_usage_route();
    assert_eq!(usage_route, Some((selector, model_id)));

    const KEY: &str = "synthetic-local-test-key";
    const ERROR_MARKER: &str = "fixture-private-provider-error";
    #[derive(Clone, Copy)]
    enum SecondReply {
        ReportedZero,
        OmittedUsage,
        ContradictoryUsage,
        Rejected,
    }
    for second in [
        SecondReply::ReportedZero,
        SecondReply::OmittedUsage,
        SecondReply::ContradictoryUsage,
        SecondReply::Rejected,
    ] {
        let second_has_usage = matches!(second, SecondReply::ReportedZero);
        let second_rejected = matches!(second, SecondReply::Rejected);
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let server = thread::spawn(move || {
            let calls = [
                (
                    "list_directory",
                    json!({"path":"."}),
                    Some(json!({
                        "prompt_tokens": 7,
                        "completion_tokens": 3,
                        "total_tokens": 10,
                        "prompt_tokens_details":{"cached_tokens":0},
                        "completion_tokens_details":{"reasoning_tokens":2},
                    })),
                ),
                (
                    "complete_task",
                    json!({"result":"fixture-completed"}),
                    match second {
                        SecondReply::ReportedZero => Some(json!({"completion_tokens":0})),
                        SecondReply::ContradictoryUsage => Some(json!({
                            "prompt_tokens":7, "completion_tokens":3, "total_tokens":9
                        })),
                        SecondReply::OmittedUsage | SecondReply::Rejected => None,
                    },
                ),
            ];
            for (index, (name, arguments, usage)) in calls.into_iter().enumerate() {
                let mut stream = accept(&listener);
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                stream.set_write_timeout(Some(WAIT)).unwrap();
                let request = read_request(&mut stream);
                assert_eq!(request["model"], model_id);
                assert_eq!(request["stream"], false);
                if route == OpenAiCompatibleProvider::NvidiaNim {
                    assert_eq!(request["tool_choice"], "auto");
                    assert!(request.get("parallel_tool_calls").is_none());
                    assert!(request.get("n").is_none());
                }
                assert!(request["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|tool| { tool["function"]["name"] == name }));
                if index == 1 && second_rejected {
                    // Even if a rejected HTTP response contains a usage-like
                    // field, it is not a completed provider decision.
                    let response = json!({
                        "error": {"message": ERROR_MARKER},
                        "usage": {"prompt_tokens": 999, "completion_tokens": 999, "total_tokens": 1998},
                    })
                    .to_string();
                    write!(stream, "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
                    continue;
                }
                let mut response = json!({
                    "choices":[{
                        "finish_reason":"tool_calls",
                        "message":{"role":"assistant","tool_calls":[{
                            "id":"private-fixture-call",
                            "type":"function",
                            "function":{"name":name,"arguments":arguments.to_string()}
                        }]}
                    }]
                });
                if let Some(usage) = usage {
                    response["usage"] = usage;
                }
                let response = response.to_string();
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
            }
        });

        let model =
            OpenAiCompatibleDecisionSource::with_endpoint(model_id, route, KEY, 2, endpoint);
        let source = ModelDecisionSource::from_source_for_test(AdapterId::OPENAI_COMPATIBLE, model);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let (run, _, task, workspace) = drive_text_source_to_outputs(
            source,
            false,
            None,
            true,
            true,
            TestTaskOutput {
                frontend_progress: false,
                stdout: &mut stdout,
                stderr: &mut stderr,
                usage_route,
                model_usage_jsonl: true,
                task_start_event: true,
                cancellation: None,
            },
        );
        server.join().expect("bounded compatible fixture completed");
        let run = run.expect("CLI task runner records a terminal outcome");
        assert_eq!(run.actions_taken, 2);
        assert!(run
            .turn_results
            .iter()
            .flat_map(|result| result.observations())
            .any(|observation| matches!(
                observation,
                WorkspaceObservation::DirectoryListed { .. }
            )));
        assert!(std::fs::read_dir(workspace.path())
            .unwrap()
            .next()
            .is_none());
        let task = task.to_string();
        let turn = run.turn_id.to_string();
        let mut reader =
            JsonlEventReader::new(stdout.as_slice(), NonZeroUsize::new(FRAME_LIMIT).unwrap());
        let (mut started, mut finished, mut sequence) = (false, false, 0);
        let mut samples = Vec::new();
        while let Some(envelope) = reader.next_event().unwrap() {
            sequence += 1;
            assert_eq!(envelope.sequence, sequence);
            assert!(!finished, "outcome must be the last frame");
            match envelope.event {
                StreamEvent::TurnStarted { task_id, turn_id } => {
                    assert!(!started);
                    assert_eq!((task_id, turn_id), (task.clone(), turn.clone()));
                    started = true;
                }
                StreamEvent::TaskModelUsageFinal {
                    task_id,
                    turn_id,
                    decision,
                    attempt,
                    provider,
                    model,
                    prompt_tokens,
                    completion_tokens,
                    total_tokens,
                    cached_prompt_tokens,
                    reasoning_completion_tokens,
                } => {
                    assert!(started);
                    assert_eq!((task_id, turn_id), (task.clone(), turn.clone()));
                    assert_eq!(
                        (provider.as_str(), model.as_str(), attempt),
                        (selector, model_id, 1)
                    );
                    samples.push((
                        decision,
                        prompt_tokens,
                        completion_tokens,
                        total_tokens,
                        cached_prompt_tokens,
                        reasoning_completion_tokens,
                    ));
                }
                StreamEvent::TaskOutcome {
                    task_id,
                    turn_id,
                    outcome,
                } => {
                    assert_eq!((task_id, turn_id), (task.clone(), turn.clone()));
                    let expected_outcome = if second_rejected {
                        TaskInvocationOutcome::Failed
                    } else {
                        TaskInvocationOutcome::Succeeded
                    };
                    assert_eq!(outcome, expected_outcome);
                    finished = true;
                }
                _ => {}
            }
        }
        assert!(started && finished);
        let mut expected = vec![(1, Some(7), Some(3), Some(10), Some(0), Some(2))];
        if second_has_usage {
            expected.push((2, None, Some(0), None, None, None));
        }
        assert_eq!(samples, expected);
        let raw = String::from_utf8(stdout).unwrap();
        // Typed Option fields cannot distinguish an absent key from null.
        let second_wire_sample = raw
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|event| event["type"] == "task_model_usage_final" && event["decision"] == 2);
        if second_has_usage {
            let event = second_wire_sample.expect("decision two emitted a raw usage envelope");
            let fields = event.as_object().unwrap();
            assert_eq!(
                fields.get("completion_tokens").and_then(Value::as_u64),
                Some(0)
            );
            for absent in [
                "prompt_tokens",
                "total_tokens",
                "cached_prompt_tokens",
                "reasoning_completion_tokens",
            ] {
                assert!(
                    !fields.contains_key(absent),
                    "{absent} must be absent, not null"
                );
            }
        } else {
            assert!(second_wire_sample.is_none());
        }
        for forbidden in [
            KEY,
            "private-fixture-call",
            "fixture-completed",
            "render the provider preview",
            ERROR_MARKER,
        ] {
            assert!(!raw.contains(forbidden));
        }
        let stderr = String::from_utf8(stderr).unwrap();
        assert!(!stderr.contains(KEY));
        let diagnostics: Vec<Value> = stderr
            .lines()
            .filter_map(|line| line.strip_prefix("REJENTT_MODEL_USAGE "))
            .map(|payload| serde_json::from_str(payload).unwrap())
            .collect();
        assert_eq!(diagnostics.len(), 2);
        for (index, diagnostic) in diagnostics.iter().enumerate() {
            let decision = index as u64 + 1;
            assert_eq!(diagnostic["decision"], decision);
            let sample = samples.iter().find(|sample| sample.0 == decision);
            for (key, count) in [
                ("prompt_tokens", sample.and_then(|s| s.1)),
                ("completion_tokens", sample.and_then(|s| s.2)),
                ("total_tokens", sample.and_then(|s| s.3)),
            ] {
                assert_eq!(diagnostic.get(key), Some(&json!(count)));
            }
            for (key, count) in [
                ("cached_prompt_tokens", sample.and_then(|s| s.4)),
                ("reasoning_completion_tokens", sample.and_then(|s| s.5)),
            ] {
                assert_eq!(diagnostic.get(key), count.map(Value::from).as_ref());
            }
        }
    }
}

#[test]
fn native_ollama_final_token_reports_use_the_existing_cli_event_sink() {
    const MODEL: &str = "fixture:8b";
    const PROVIDER_DETAIL: &str = "private-ollama-fixture-note";
    for streaming in [false, true] {
        for (opt_in, rejected) in [(true, false), (true, true), (false, false)] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                for index in 0..2 {
                    let mut stream = accept(&listener);
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(WAIT)).unwrap();
                    stream.set_write_timeout(Some(WAIT)).unwrap();
                    let request = read_request(&mut stream);
                    assert_eq!(request["model"], MODEL);
                    assert_eq!(request["stream"], streaming);
                    let call = if index == 0 {
                        json!({
                            "function": {"name":"list_directory","arguments":{"path":"."}}
                        })
                    } else {
                        json!({
                            "function": {"name":"complete_task","arguments":{"result":"done"}}
                        })
                    };
                    let mut terminal = if index == 0 {
                        json!({"done":true,"prompt_eval_count":0,"eval_count":4})
                    } else {
                        json!({"done":true,"prompt_eval_count":-1,"eval_count":"unknown"})
                    };
                    terminal["fixture_note"] = json!(PROVIDER_DETAIL);
                    if index == 1 && rejected {
                        terminal["done_reason"] = json!("length");
                        terminal["prompt_eval_count"] = json!(91);
                    }
                    let (body, mime) = if streaming {
                        let partial = json!({
                            "done":false,
                            "prompt_eval_count":99,
                            "eval_count":98,
                            "message":{"role":"assistant","tool_calls":[call]}
                        });
                        terminal["message"] = json!({"role":"assistant","content":""});
                        (format!("{partial}\n{terminal}\n"), "application/x-ndjson")
                    } else {
                        terminal["message"] = json!({"role":"assistant","tool_calls":[call]});
                        (terminal.to_string(), "application/json")
                    };
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                }
            });
            let provider = if streaming {
                OllamaDecisionSource::with_streaming_endpoint(MODEL, 2, address)
            } else {
                OllamaDecisionSource::with_endpoint(MODEL, 2, address)
            };
            let source = ModelDecisionSource::from_source_for_test(AdapterId::OLLAMA, provider);
            assert!(source.supports_final_token_usage());
            assert!(
                !source.supports_token_usage(),
                "legacy diagnostic remains compatible-only"
            );
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let (run, _, task, _workspace) = drive_text_source_to_outputs(
                source,
                false,
                None,
                true,
                true,
                TestTaskOutput {
                    frontend_progress: false,
                    stdout: &mut stdout,
                    stderr: &mut stderr,
                    usage_route: opt_in.then_some(("ollama", MODEL)),
                    model_usage_jsonl: false,
                    task_start_event: true,
                    cancellation: None,
                },
            );
            server.join().unwrap();
            let run = run.expect("CLI records a terminal outcome");
            let mut reader =
                JsonlEventReader::new(stdout.as_slice(), NonZeroUsize::new(FRAME_LIMIT).unwrap());
            let mut reports = 0;
            let mut started = false;
            let mut outcome = None;
            while let Some(frame) = reader.next_event().unwrap() {
                assert!(outcome.is_none());
                match frame.event {
                    StreamEvent::TurnStarted { .. } => started = true,
                    StreamEvent::TaskModelUsageFinal {
                        task_id,
                        turn_id,
                        decision,
                        attempt,
                        provider,
                        model,
                        prompt_tokens,
                        completion_tokens,
                        total_tokens,
                        cached_prompt_tokens,
                        reasoning_completion_tokens,
                    } => {
                        assert!(started);
                        assert_eq!(
                            (task_id, turn_id),
                            (task.to_string(), run.turn_id.to_string())
                        );
                        assert_eq!((decision, attempt), (1, 1));
                        assert_eq!((provider.as_str(), model.as_str()), ("ollama", MODEL));
                        assert_eq!((prompt_tokens, completion_tokens), (Some(0), Some(4)));
                        assert_eq!(
                            (
                                total_tokens,
                                cached_prompt_tokens,
                                reasoning_completion_tokens
                            ),
                            (None, None, None)
                        );
                        reports += 1;
                    }
                    StreamEvent::TaskOutcome {
                        outcome: result, ..
                    } => outcome = Some(result),
                    _ => {}
                }
            }
            assert_eq!(reports, usize::from(opt_in));
            assert_eq!(
                outcome,
                Some(if rejected {
                    TaskInvocationOutcome::Failed
                } else {
                    TaskInvocationOutcome::Succeeded
                })
            );
            assert!(started);
            let stdout = String::from_utf8(stdout).unwrap();
            let stderr = String::from_utf8(stderr).unwrap();
            assert!(!stdout.contains(PROVIDER_DETAIL));
            assert!(!stderr.contains(PROVIDER_DETAIL));
            assert!(!stderr.contains("REJENTT_MODEL_USAGE "));
            if opt_in {
                let event = stdout
                    .lines()
                    .map(|line| serde_json::from_str::<Value>(line).unwrap())
                    .find(|event| event["type"] == "task_model_usage_final")
                    .expect("a raw usage event was published");
                for field in [
                    "total_tokens",
                    "cached_prompt_tokens",
                    "reasoning_completion_tokens",
                ] {
                    assert!(!event.as_object().unwrap().contains_key(field), "{field}");
                }
            }
        }
    }
}

#[test]
fn nvidia_ask_requires_an_action_after_read_even_with_usage() {
    use crate::agent_loop::GoalTurnStopReason::{ActionBudgetExhausted, ActionFailed, Completed};
    const MARKER: &str = "owned-observation-1832";
    const MODEL: &str = "nvidia/fixture-model";
    let read = json!({"name":"read_file","arguments":json!({"path":"fixture.txt"}).to_string()});
    let complete = json!({"name":"complete_task","arguments":json!({"result":"done"}).to_string()});
    for (second, reason, outcome, reads) in [
        (
            Some(complete),
            Completed,
            TaskInvocationOutcome::Succeeded,
            1,
        ),
        (
            Some(read.clone()),
            ActionBudgetExhausted,
            TaskInvocationOutcome::Failed,
            2,
        ),
        (None, ActionFailed, TaskInvocationOutcome::Failed, 1),
    ] {
        let workspace = crate::test_support::TempDir::with_prefix("rejentt-nim-ask-");
        let file = workspace.path().join("fixture.txt");
        std::fs::write(&file, MARKER).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let replies = [Some(read.clone()), second];
        let server = thread::spawn(move || {
            for (i, function) in replies.into_iter().enumerate() {
                let mut stream = accept(&listener);
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                stream.set_write_timeout(Some(WAIT)).unwrap();
                let request = read_request(&mut stream);
                assert_eq!(request["model"], MODEL);
                assert_eq!(request["tool_choice"], "auto");
                let prompt = request["messages"][1]["content"].as_str().unwrap();
                assert_eq!(prompt.contains(MARKER), i == 1);
                let choice = if let Some(function) = function {
                    json!({"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[{
                        "id":format!("call_{i}"), "type":"function","function": function
                    }]}})
                } else {
                    json!({"finish_reason":"stop","message":{"role":"assistant","content":"done"}})
                };
                let body = json!({"choices":[choice],"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}).to_string();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
            }
            listener
        });
        let model = OpenAiCompatibleDecisionSource::with_endpoint(
            MODEL,
            OpenAiCompatibleProvider::NvidiaNim,
            "synthetic-only",
            2,
            endpoint,
        );
        let source = ModelDecisionSource::from_source_for_test(AdapterId::OPENAI_COMPATIBLE, model);
        let mut stdout = Vec::new();
        let (run, _, task, workspace) = super::drive_in_workspace(
            source,
            false,
            None,
            true,
            true,
            TestTaskOutput {
                frontend_progress: false,
                stdout: &mut stdout,
                stderr: &mut Vec::new(),
                usage_route: Some(("nvidia_nim", MODEL)),
                model_usage_jsonl: false,
                task_start_event: true,
                cancellation: None,
            },
            workspace,
        );
        let listener = server.join().unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let run = run.unwrap();
        assert_eq!(run.actions_taken, 2);
        let [turn] = run.turn_results.as_slice() else {
            panic!("expected one bounded turn")
        };
        assert_eq!(turn.stop_reason(), reason);
        if reason == ActionFailed {
            let Some(WorkspaceObservation::ActionFailed { error, .. }) = turn.observations().last()
            else {
                panic!("missing provider decision failure")
            };
            assert_eq!(
                error.decision_failure_code(),
                Some(crate::contracts::goal_turn::DecisionFailureCode::InvalidModelOutput)
            );
        }
        assert_eq!(turn.observations().iter().filter(|o| matches!(o,WorkspaceObservation::FileRead {contents,..} if contents == MARKER)).count(), reads);
        let mut reader =
            JsonlEventReader::new(stdout.as_slice(), NonZeroUsize::new(FRAME_LIMIT).unwrap());
        let mut finished = false;
        while let Some(frame) = reader.next_event().unwrap() {
            assert!(!finished);
            if let StreamEvent::TaskOutcome {
                task_id,
                turn_id,
                outcome: actual,
            } = frame.event
            {
                assert_eq!(task_id, task.to_string());
                assert_eq!(turn_id, run.turn_id.to_string());
                assert_eq!(actual, outcome);
                finished = true;
            }
        }
        assert!(finished);
        assert_eq!(std::fs::read_dir(workspace.path()).unwrap().count(), 1);
        assert!(file.symlink_metadata().unwrap().is_file());
        assert_eq!(std::fs::read_to_string(file).unwrap(), MARKER);
    }
}

#[test]
fn responses_cli_cancellation_after_first_delta_rejects_late_completion_and_usage() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct CancelOnPreview<'a> {
        bytes: Vec<u8>,
        flag: &'a AtomicBool,
        cancelled: Option<SyncSender<()>>,
        late_sent: mpsc::Receiver<()>,
    }
    impl Write for CancelOnPreview<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.cancelled.is_some() {
                let mut reader = JsonlEventReader::new(
                    self.bytes.as_slice(),
                    NonZeroUsize::new(FRAME_LIMIT).unwrap(),
                );
                while let Some(envelope) = reader.next_event().unwrap() {
                    if let StreamEvent::TextDelta { text, .. } = envelope.event {
                        assert_eq!(text, "preview");
                        self.flag.store(true, Ordering::SeqCst);
                        self.cancelled.take().unwrap().send(()).unwrap();
                        // Deliver the rest while the sink still owns the first delta.
                        self.late_sent.recv_timeout(WAIT).unwrap();
                        break;
                    }
                }
            }
            Ok(())
        }
    }

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (cancelled, cancellation_seen) = mpsc::sync_channel(1);
    let (late_sent, sent) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        stream.set_write_timeout(Some(WAIT)).unwrap();
        assert_eq!(read_request(&mut stream)["stream"], true);
        let first = text_frame("preview");
        let late = text_frame("late")
            + &completion_with_usage(json!({
                "input_tokens": 12, "output_tokens": 3, "total_tokens": 15
            }));
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{first}",
            first.len() + late.len()).unwrap();
        cancellation_seen.recv_timeout(WAIT).unwrap();
        stream.write_all(late.as_bytes()).unwrap();
        late_sent.send(()).unwrap();
        listener
    });

    let model = ResponsesDecisionSource::with_endpoint(
        "fixture-model",
        ResponsesProvider::OpenAi,
        "synthetic-key",
        2,
        endpoint,
    );
    let mut source = ModelDecisionSource::from_source_for_test(AdapterId::RESPONSES, model);
    source.enable_final_token_usage();
    let flag = AtomicBool::new(false);
    let mut output = CancelOnPreview {
        bytes: Vec::new(),
        flag: &flag,
        cancelled: Some(cancelled),
        late_sent: sent,
    };
    let mut stderr = Vec::new();
    let start = Instant::now();
    let (result, session, task, workspace) = drive_text_source_to_outputs(
        source,
        true,
        None,
        true,
        true,
        TestTaskOutput {
            frontend_progress: false,
            stdout: &mut output,
            stderr: &mut stderr,
            usage_route: Some(("openai", "fixture-model")),
            model_usage_jsonl: false,
            task_start_event: true,
            cancellation: Some(&flag),
        },
    );
    assert!(start.elapsed() < WAIT);
    let listener = server.join().unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(flag.load(Ordering::SeqCst));
    let turn = result.unwrap().turn_id;
    assert_eq!(
        session.get_task(task).unwrap().state(),
        super::TaskState::Cancelled
    );
    assert_eq!(workspace.path().read_dir().unwrap().count(), 0);
    let mut reader = JsonlEventReader::new(
        output.bytes.as_slice(),
        NonZeroUsize::new(FRAME_LIMIT).unwrap(),
    );
    let mut deltas = Vec::new();
    let mut terminal = false;
    while let Some(envelope) = reader.next_event().unwrap() {
        assert!(!terminal, "event after terminal outcome");
        match envelope.event {
            StreamEvent::TextDelta { text, .. } => deltas.push(text),
            StreamEvent::TaskModelUsageFinal { .. } => panic!("late usage accepted"),
            StreamEvent::TaskOutcome {
                task_id,
                turn_id,
                outcome,
            } => {
                assert_eq!(task_id, task.to_string());
                assert_eq!(turn_id, turn.to_string());
                assert_eq!(outcome, TaskInvocationOutcome::Cancelled);
                terminal = true;
            }
            _ => {}
        }
    }
    assert!(terminal);
    assert_eq!(deltas, ["preview"]);
    for bytes in [&output.bytes, &stderr] {
        let text = std::str::from_utf8(bytes).unwrap();
        for hidden in ["finish-fixture", "synthetic-key", "call_fixture"] {
            assert!(!text.contains(hidden));
        }
    }
}

struct FrontendTranscript {
    bytes: Vec<u8>,
    observed: Option<SyncSender<()>>,
}
impl Write for FrontendTranscript {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.observed.is_some() && String::from_utf8_lossy(&self.bytes).contains("สวัสดี")
        {
            self.observed.take().unwrap().send(()).unwrap();
        }
        Ok(())
    }
}

#[test]
fn frontend_anthropic_answer_precedes_terminal_event_without_decision_leakage() {
    // Exercise the actual native opt-in without mutating parallel tests' environment.
    if std::env::var_os("REJENTT_TEST_ANSWER_LOOPBACK").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", thread::current().name().unwrap()])
            .env("REJENTT_TEST_ANSWER_LOOPBACK", "1")
            .env_remove("REJENTT_ANTHROPIC_STREAM")
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && log.contains("1 passed"),
            "{log} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (observed, seen) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        stream.set_write_timeout(Some(WAIT)).unwrap();
        assert_eq!(read_request(&mut stream)["stream"], true);
        let event = |kind: &str, mut data: Value| {
            data["type"] = json!(kind);
            frame(kind, data)
        };
        let part = |text: &str| {
            event(
                "content_block_delta",
                json!({"index":1, "delta":{"type":"input_json_delta","partial_json":text}}),
            )
        };
        let before = [
            event("message_start",json!({"message":{"usage":{"input_tokens":9,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}})),
            event("content_block_start",json!({"index":0,"content_block":{"type":"text","text":""}})),
            event("content_block_delta",json!({"index":0,"delta":{"type":"text_delta","text":"private-preamble"}})),
            event("content_block_stop",json!({"index":0})),
            event("content_block_start",json!({"index":1,"content_block":{"type":"tool_use","name":"complete_task","id":"toolu_fixture","input":{}}})),
            part(r#"{"result":"สวัสดี"#),
        ].concat();
        let after = [
            part(r#"\nworld"}"#),
            event("content_block_stop", json!({"index":1})),
            event("message_delta", json!({"delta":{"stop_reason":"tool_use"}})),
            event("message_stop", json!({})),
        ]
        .concat();
        write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{before}", before.len()+after.len()).unwrap();
        seen.recv_timeout(WAIT)
            .expect("first decoded fragment flushed before completing the provider call");
        stream.write_all(after.as_bytes()).unwrap();
    });
    let model = crate::brain::AnthropicDecisionSource::with_endpoint(
        "fixture-model",
        "synthetic-key",
        1,
        endpoint,
    );
    let source = ModelDecisionSource::from_source_for_test(AdapterId::ANTHROPIC, model);
    let mut output = FrontendTranscript {
        bytes: vec![],
        observed: Some(observed),
    };
    let (run, _, task_id, _) = drive_text_source_to_outputs(
        source,
        false,
        None,
        false,
        true,
        TestTaskOutput {
            frontend_progress: true,
            stdout: &mut output,
            stderr: &mut Vec::new(),
            usage_route: None,
            model_usage_jsonl: false,
            task_start_event: true,
            cancellation: None,
        },
    );
    server.join().unwrap();
    let run = run.unwrap();
    let turn = run.turn_results.last().unwrap();
    let wire = std::str::from_utf8(&output.bytes).unwrap();
    assert!(wire.find("task_usage_progress").unwrap() < wire.find("assistant_text_delta").unwrap());
    assert_frontend_completion(&output, &task_id.to_string(), &turn.turn_id().to_string());
    assert!(
        matches!(turn.outcome(),Some(crate::task_lifecycle::TurnOutcome::Success{result}) if result=="สวัสดี\nworld")
    );
}

fn assert_frontend_completion(output: &FrontendTranscript, task_id: &str, expected_turn: &str) {
    let mut reader = JsonlEventReader::new(
        output.bytes.as_slice(),
        NonZeroUsize::new(FRAME_LIMIT).unwrap(),
    );
    let mut deltas = Vec::new();
    let mut seq = 0;
    let mut terminal = false;
    while let Some(frame) = reader.next_event().unwrap() {
        seq += 1;
        assert_eq!(frame.sequence, seq);
        assert!(!terminal);
        match frame.event {
            StreamEvent::AssistantTextDelta {
                task_id: id,
                turn_id,
                decision,
                text,
            } => {
                assert_eq!(id, task_id);
                assert_eq!(turn_id, expected_turn);
                assert_eq!(decision, 1);
                deltas.push(text);
            }
            StreamEvent::TextDelta { .. } => panic!("raw preview"),
            StreamEvent::TaskOutcome {
                outcome: TaskInvocationOutcome::Succeeded,
                ..
            } => terminal = true,
            _ => {}
        }
    }
    assert!(terminal);
    assert_eq!(deltas, ["สวัสดี", "\nworld"]);
    for hidden in [
        "private-preamble",
        "toolu_fixture",
        "call_fixture",
        "fixture-private-reasoning",
        "synthetic-key",
        "partial_json",
    ] {
        assert!(!String::from_utf8_lossy(&output.bytes).contains(hidden));
    }
}

#[test]
fn frontend_compatible_answer_precedes_terminal_event_without_reasoning_leakage() {
    for (provider, model) in [
        (OpenAiCompatibleProvider::Groq, "openai/gpt-oss-120b"),
        (OpenAiCompatibleProvider::DeepSeek, "deepseek-flash"),
        (
            OpenAiCompatibleProvider::NvidiaNim,
            "nvidia/nemotron-3.5-super-vl-120b-a12b",
        ),
    ] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (observed, seen) = mpsc::sync_channel(1);
        let server = thread::spawn(move || {
            let mut stream = accept(&listener);
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(WAIT)).unwrap();
            stream.set_write_timeout(Some(WAIT)).unwrap();
            let request = read_request(&mut stream);
            assert_eq!(request["stream"], true);
            assert_eq!(request["model"], model);
            let chunk = |delta: Value| {
                let value = json!({"choices":[{"index":0,"delta":delta,"finish_reason":null}]});
                format!("data: {value}\n\n")
            };
            let before = chunk(json!({"reasoning_content":"fixture-private-reasoning"}))
                + &chunk(
                    json!({"tool_calls":[{"index":0,"id":"call_fixture","type":"function","function":{"name":"complete_task","arguments":r#"{"result":"สวัสดี"#}}]}),
                );
            let mut terminal =
                json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]});
            if provider == OpenAiCompatibleProvider::DeepSeek {
                terminal["usage"] =
                    json!({"prompt_tokens":7,"completion_tokens":3,"total_tokens":10});
            }
            let after =
                chunk(json!({"tool_calls":[{"index":0,"function":{"arguments":r#"\nworld"}"#}}]}))
                    + &format!("data: {terminal}\n\ndata: [DONE]\n\n");
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{before}", before.len() + after.len()).unwrap();
            seen.recv_timeout(WAIT)
                .expect("first answer fragment delivered before terminal marker");
            stream.write_all(after.as_bytes()).unwrap();
        });
        let source = OpenAiCompatibleDecisionSource::with_streaming_endpoint_for_test(
            model,
            provider,
            "synthetic-key",
            1,
            endpoint,
        );
        let source =
            ModelDecisionSource::from_source_for_test(AdapterId::OPENAI_COMPATIBLE, source);
        let mut output = FrontendTranscript {
            bytes: Vec::new(),
            observed: Some(observed),
        };
        let (run, _, task_id, _) = drive_text_source_to_outputs(
            source,
            false,
            None,
            false,
            true,
            TestTaskOutput {
                frontend_progress: true,
                stdout: &mut output,
                stderr: &mut Vec::new(),
                usage_route: None,
                model_usage_jsonl: false,
                task_start_event: true,
                cancellation: None,
            },
        );
        server.join().unwrap();
        let run = run.unwrap();
        let turn = run.turn_results.last().unwrap();
        assert_frontend_completion(&output, &task_id.to_string(), &turn.turn_id().to_string());
        assert!(
            matches!(turn.outcome(),Some(crate::task_lifecycle::TurnOutcome::Success{result}) if result=="สวัสดี\nworld")
        );
    }
}

#[test]
fn frontend_responses_answer_precedes_terminal_event_without_preview_leakage() {
    if std::env::var_os("REJENTT_TEST_RESPONSES_FRONTEND_LOOPBACK").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", thread::current().name().unwrap()])
            .env("REJENTT_TEST_RESPONSES_FRONTEND_LOOPBACK", "1")
            .env_remove("REJENTT_RESPONSES_STREAM")
            .env("REJENTT_OPENAI_PUBLIC_SUMMARY_MODEL", "fixture-model")
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && log.contains("1 passed"),
            "{log} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (observed, seen) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        stream.set_write_timeout(Some(WAIT)).unwrap();
        let request = read_request(&mut stream);
        assert_eq!(request["stream"], true);
        assert_eq!(request["reasoning"]["summary"], "auto");
        let event = |kind: &str, mut data: Value| {
            data["type"] = json!(kind);
            frame(kind, data)
        };
        let part = |text: &str| {
            event(
                "response.function_call_arguments.delta",
                json!({"output_index":1,"delta":text}),
            )
        };
        let before = text_frame("private-preamble")
            + &event(
                "response.reasoning_text.delta",
                json!({"output_index":0, "summary_index":0, "delta":"fixture-private-reasoning"}),
            )
            + &event(
                "response.reasoning_summary_text.delta",
                json!({"output_index":0, "summary_index":0,
                "delta":"Public progress\u{202e}: ", "reasoning_content":"fixture-private-reasoning"}),
            )
            + &event(
                "response.reasoning_summary_text.delta",
                json!({"output_index":0, "summary_index":0, "delta":"ready"}),
            )
            + &event(
                "response.output_item.added",
                json!({"output_index":1,"item":{
                    "type":"function_call","call_id":"call_fixture",
                    "name":"complete_task","arguments":""
                }}),
            )
            + &part(r#"{"result":"สวัสดี"#);
        let after = part(r#"\nworld"}"#)
            + &event(
                "response.function_call_arguments.done",
                json!({"output_index":1}),
            )
            + &event(
                "response.output_item.done",
                json!({"output_index":1,"item":{
                    "type":"function_call","call_id":"call_fixture",
                    "name":"complete_task"
                }}),
            )
            + &event(
                "response.completed",
                json!({"response":{"status":"completed","usage":null}}),
            );
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{before}", before.len() + after.len()).unwrap();
        seen.recv_timeout(WAIT)
            .expect("first decoded response fragment before terminal event");
        stream.write_all(after.as_bytes()).unwrap();
    });
    let model = ResponsesDecisionSource::with_endpoint(
        "fixture-model",
        ResponsesProvider::OpenAi,
        "synthetic-key",
        1,
        endpoint,
    );
    let source = ModelDecisionSource::from_source_for_test(AdapterId::RESPONSES, model);
    let mut output = FrontendTranscript {
        bytes: Vec::new(),
        observed: Some(observed),
    };
    let (run, _, task_id, _) = drive_text_source_to_outputs(
        source,
        false,
        None,
        false,
        true,
        TestTaskOutput {
            frontend_progress: true,
            stdout: &mut output,
            stderr: &mut Vec::new(),
            usage_route: None,
            model_usage_jsonl: false,
            task_start_event: true,
            cancellation: None,
        },
    );
    server.join().unwrap();
    let run = run.unwrap();
    let turn = run.turn_results.last().unwrap();
    let summaries: Vec<_> = String::from_utf8(output.bytes.clone())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| event["type"] == "public_reasoning_summary_delta")
        .collect();
    assert_eq!(summaries.len(), 2);
    for event in &summaries {
        assert_eq!(event["task_id"], task_id.to_string());
        assert_eq!(event["turn_id"], turn.turn_id().to_string());
        assert_eq!(event["decision"], 1);
        assert_eq!(event["item_index"], 0);
        assert_eq!(event["part_index"], 0);
    }
    assert_eq!(summaries[0]["text"], "Public progress: ");
    assert_eq!(summaries[1]["text"], "ready");
    // Shared with the native chat consumer: only runtime-generated identity and
    // the envelope position are normalized. Fail on changed fields or contents.
    let fixture: Vec<Value> = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/cli/public-summary.jsonl"
    ))
    .lines()
    .map(|line| serde_json::from_str(line).unwrap())
    .collect();
    let normalized: Vec<_> = std::str::from_utf8(&output.bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| {
            event["type"] == "turn_started"
                || event["type"] == "public_reasoning_summary_delta"
                || event["type"] == "task_phase_changed"
                    && event["phase"]["type"] == "selecting_action"
        })
        .enumerate()
        .map(|(index, mut envelope)| {
            envelope["task_id"] = json!("task");
            envelope["turn_id"] = json!("turn");
            envelope["sequence"] = json!(index + 1);
            envelope
        })
        .collect();
    assert_eq!(normalized, fixture);
    assert_frontend_completion(&output, &task_id.to_string(), &turn.turn_id().to_string());
    assert!(
        matches!(turn.outcome(), Some(crate::task_lifecycle::TurnOutcome::Success { result }) if result == "สวัสดี\nworld")
    );
}

#[test]
fn frontend_responses_buffered_summary_requires_valid_completion() {
    // No global environment mutation: both switches are absent for this child.
    if std::env::var_os("REJENTT_TEST_BUFFERED_PUBLIC_SUMMARY").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", thread::current().name().unwrap()])
            .env("REJENTT_TEST_BUFFERED_PUBLIC_SUMMARY", "1")
            .env("REJENTT_RESPONSES_STREAM", "0")
            .env_remove("REJENTT_OPENAI_PUBLIC_SUMMARY_MODEL")
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && log.contains("1 passed"),
            "{log} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    for completed in [true, false] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let mut stream = accept(&listener);
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(WAIT)).unwrap();
            stream.set_write_timeout(Some(WAIT)).unwrap();
            let request = read_request(&mut stream);
            assert_ne!(request["stream"], true);
            assert!(request["reasoning"]["summary"].is_null());
            let body = json!({
                "status": if completed { "completed" } else { "incomplete" },
                "output":[{"type":"reasoning","encrypted_content":"private-marker",
                    "content":[{"type":"reasoning_text","text":"private-marker"}],
                    "summary":[{"type":"reasoning_text","text":"private-marker"},
                               {"type":"summary_text","text":"Public only"}]},
                    {"type":"function_call","call_id":"fixture-call","name":"complete_task",
                     "arguments":r#"{"result":"accepted answer"}"#}]
            })
            .to_string();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
        });
        let model = ResponsesDecisionSource::with_endpoint(
            "fixture-model",
            ResponsesProvider::OpenAi,
            "synthetic-key",
            1,
            endpoint,
        );
        let source = ModelDecisionSource::from_source_for_test(AdapterId::RESPONSES, model);
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let (run, _, task, _) = drive_text_source_to_outputs(
            source,
            false,
            None,
            false,
            true,
            TestTaskOutput {
                frontend_progress: true,
                stdout: &mut stdout,
                stderr: &mut stderr,
                usage_route: None,
                model_usage_jsonl: false,
                task_start_event: true,
                cancellation: None,
            },
        );
        server.join().unwrap();
        let run = run.unwrap();
        let mut events =
            JsonlEventReader::new(stdout.as_slice(), NonZeroUsize::new(FRAME_LIMIT).unwrap());
        let (mut count, mut terminal) = (0, None);
        while let Some(envelope) = events.next_event().unwrap() {
            match envelope.event {
                StreamEvent::PublicReasoningSummaryDelta {
                    task_id,
                    turn_id,
                    decision,
                    item_index,
                    part_index,
                    text,
                } => {
                    assert!(terminal.is_none());
                    assert_eq!(
                        (task_id, turn_id),
                        (task.to_string(), run.turn_id.to_string())
                    );
                    assert_eq!((decision, item_index, part_index), (1, 0, 1));
                    assert_eq!(text, "Public only");
                    count += 1;
                }
                StreamEvent::TaskOutcome { outcome, .. } => terminal = Some(outcome),
                _ => {}
            }
        }
        assert_eq!(
            terminal,
            Some(if completed {
                TaskInvocationOutcome::Succeeded
            } else {
                TaskInvocationOutcome::Failed
            })
        );
        assert_eq!(count, usize::from(completed));
        assert!(!String::from_utf8(stdout)
            .unwrap()
            .contains("private-marker"));
        assert!(!String::from_utf8(stderr)
            .unwrap()
            .contains("private-marker"));
    }
}

#[test]
fn structured_complete_results_preview_before_final_or_truncated_transport_only_once() {
    if std::env::var_os("REJENTT_TEST_STRUCTURED_PREVIEW").is_none() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", thread::current().name().unwrap()])
            .env("REJENTT_TEST_STRUCTURED_PREVIEW", "1")
            .env_remove("REJENTT_GEMINI_STREAM")
            .output()
            .unwrap();
        assert!(
            result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "{} {}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    for gemini in [false, true] {
        for success in [false, true] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let (observed, seen) = mpsc::sync_channel(1);
            let server = thread::spawn(move || {
                let mut socket = accept(&listener);
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(WAIT)).unwrap();
                socket.set_write_timeout(Some(WAIT)).unwrap();
                let _request = read_request(&mut socket);
                let text = "สวัสดี";
                let (before, after, mime) = if gemini {
                    let interim = json!({"usageMetadata":{"promptTokenCount":9,"totalTokenCount":12},"candidates":[{"content":{"role":"model","parts":[
                        {"thought":true,"text":"private-preamble"},{"functionCall":{"id":"call-fixture","name":"complete_task","args":{"result":text}},"thoughtSignature":"private-signature"}]}}]});
                    let final_event = json!({"candidates":[{"finishReason": if success {"STOP"} else {"MAX_TOKENS"}}]});
                    (
                        format!("data: {interim}\n\n"),
                        format!("data: {final_event}\n\n"),
                        "text/event-stream",
                    )
                } else {
                    let interim = json!({"done":false,"message":{"role":"assistant","content":"private-preamble","thinking":"private-signature","tool_calls":[{"id":"call-fixture","function":{"name":"complete_task","arguments":{"result":text}}}]}});
                    let final_event = json!({"done":true,"done_reason": if success {"stop"} else {"length"},"message":{"role":"assistant"}});
                    (
                        format!("{interim}\n"),
                        format!("{final_event}\n"),
                        "application/x-ndjson",
                    )
                };
                write!(socket,"HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{before}",before.len()+after.len()).unwrap();
                seen.recv_timeout(WAIT)
                    .expect("frontend must see the whole public argument before final completion");
                socket.write_all(after.as_bytes()).unwrap();
            });
            let source = if gemini {
                ModelDecisionSource::from_source_for_test(
                    AdapterId::GEMINI,
                    crate::brain::GeminiDecisionSource::with_stream_endpoint_for_test(
                        format!("http://{address}/unused"),
                        format!("http://{address}/stream"),
                    ),
                )
            } else {
                ModelDecisionSource::from_source_for_test(
                    AdapterId::OLLAMA,
                    OllamaDecisionSource::with_streaming_endpoint("fixture-model", 1, address),
                )
            };
            let mut out = FrontendTranscript {
                bytes: vec![],
                observed: Some(observed),
            };
            let (run, _, _, _) = drive_text_source_to_outputs(
                source,
                false,
                None,
                false,
                true,
                TestTaskOutput {
                    stdout: &mut out,
                    stderr: &mut Vec::new(),
                    frontend_progress: true,
                    usage_route: None,
                    model_usage_jsonl: false,
                    task_start_event: true,
                    cancellation: None,
                },
            );
            server.join().unwrap();
            let outcome = run.unwrap();
            assert_eq!(
                matches!(outcome.turn_results.last().unwrap().outcome(),Some(crate::task_lifecycle::TurnOutcome::Success{result}) if result == "สวัสดี"),
                success
            );
            let wire = String::from_utf8(out.bytes).unwrap();
            assert_eq!(wire.matches("assistant_text_delta").count(), 1);
            assert_eq!(
                wire.matches("task_usage_progress").count(),
                usize::from(gemini)
            );
            if gemini {
                assert!(
                    wire.find("task_usage_progress").unwrap()
                        < wire.find("assistant_text_delta").unwrap()
                );
            }
            for hidden in ["private-preamble", "private-signature", "call-fixture"] {
                assert!(!wire.contains(hidden));
            }
        }
    }
}
