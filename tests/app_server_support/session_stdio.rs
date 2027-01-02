//! Test driver for the installed persistent App Server. No test-only host,
//! network override, credentials or production permission bypass is used.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(15);
const MAX_FRAME: u64 = 1024 * 1024;

struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    output: Receiver<Result<Value, String>>,
    pending: Vec<Value>,
}

impl Server {
    fn start(workspace: &Path, config: &Path, args: &[&str]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rejentt-app-server"));
        command
            .args(args)
            .current_dir(workspace)
            .env_clear()
            .env("HOME", config)
            .env("XDG_CONFIG_HOME", config)
            .env("USERPROFILE", config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        let mut child = command.spawn().expect("start real App Server");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, output) = mpsc::sync_channel(32);
        thread::spawn(move || {
            let mut input = BufReader::new(stdout);
            loop {
                let mut bytes = Vec::new();
                match input
                    .by_ref()
                    .take(MAX_FRAME + 1)
                    .read_until(b'\n', &mut bytes)
                {
                    Ok(0) => break,
                    Ok(_) if bytes.len() as u64 > MAX_FRAME || bytes.last() != Some(&b'\n') => {
                        let _ = tx.send(Err("oversized/truncated stdout frame".into()));
                        break;
                    }
                    Ok(_) => {
                        let value = serde_json::from_slice(&bytes).map_err(|e| e.to_string());
                        if tx.send(value).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e.to_string()));
                        break;
                    }
                }
            }
        });
        Self {
            child,
            stdin: Some(stdin),
            output,
            pending: Vec::new(),
        }
    }

    fn send(&mut self, request: Value) {
        let stdin = self.stdin.as_mut().unwrap();
        serde_json::to_writer(&mut *stdin, &request).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    fn wait(&mut self, mut condition: impl FnMut(&Value) -> bool) -> Value {
        if let Some(index) = self.pending.iter().position(&mut condition) {
            return self.pending.remove(index);
        }
        let deadline = Instant::now() + WAIT;
        loop {
            let frame = self
                .output
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|e| {
                    panic!(
                        "App Server receive timeout/closed: {e}; pending {:?}",
                        self.pending
                    )
                })
                .expect("complete JSON frame");
            if condition(&frame) {
                return frame;
            }
            assert!(
                self.pending.len() < 256,
                "unbounded unexpected App Server frames"
            );
            self.pending.push(frame);
        }
    }

    fn reply(&mut self, request: Value) -> Value {
        let id = request["id"].clone();
        self.send(request);
        self.wait(|event| event["id"] == id)
    }

    fn close(&mut self) {
        drop(self.stdin.take());
        let end = Instant::now() + WAIT;
        loop {
            if let Some(exit) = self.child.try_wait().unwrap() {
                assert!(exit.success(), "unexpected exit: {exit}");
                return;
            }
            assert!(Instant::now() < end, "App Server did not exit after EOF");
            // Drain notifications: a full bounded channel may be backpressuring stdout.
            while self.output.try_recv().is_ok() {}
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Synthetic fixture only: expose last scoped protocol state on failure,
        // rather than an unexplained socket timeout with no admission evidence.
        if std::thread::panicking() {
            eprintln!("Stdio pending frames on failure: {:?}", self.pending);
            for frame in self.output.try_iter().take(32) {
                eprintln!("Stdio unread frame on failure: {frame:?}");
            }
        }
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

// The two installed transports share the built-in local Ollama port.
pub(super) static FIXTURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(super) struct ProviderRequest {
    connection: TcpStream,
    streaming: bool,
}

pub(super) struct Ollama {
    pub(super) workspace: tempfile::TempDir,
    pub(super) config: tempfile::TempDir,
    listener: TcpListener,
}

fn private(path: &Path, dir: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            path,
            std::fs::Permissions::from_mode(if dir { 0o700 } else { 0o600 }),
        )
        .unwrap();
    }
    #[cfg(not(unix))]
    let _ = (path, dir);
}

impl Ollama {
    pub(super) fn new() -> Self {
        let workspace = tempfile::tempdir().unwrap();
        let config = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 11434)).expect(
            "reserve the built-in local Ollama port without contacting any existing listener",
        );
        listener.set_nonblocking(true).unwrap();
        let user_config = config.path().join("rejentt");
        std::fs::create_dir_all(&user_config).unwrap();
        private(&user_config, true);
        let model_path = user_config.join("config.toml");
        std::fs::write(
            &model_path,
            "provider = \"ollama\"\nmodel = \"fixture-model\"\n",
        )
        .unwrap();
        private(&model_path, false);
        Self {
            workspace,
            config,
            listener,
        }
    }

    #[cfg(feature = "app-server-websocket")]
    pub(super) fn assert_no_pending_provider_request(&self) {
        assert!(
            matches!(self.listener.accept(), Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "unexpected new request after recovery or denied admission"
        );
    }

    fn accept(&self) -> (ProviderRequest, Value) {
        let end = Instant::now() + WAIT;
        let mut connection = loop {
            match self.listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => panic!("expected bound local provider request: {e}"),
            }
        };
        connection.set_nonblocking(false).unwrap();
        connection.set_read_timeout(Some(WAIT)).unwrap();
        connection.set_write_timeout(Some(WAIT)).unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            connection.read_exact(&mut byte).unwrap();
            headers.push(byte[0]);
            assert!(headers.len() < 16 * 1024);
        }
        let headers = String::from_utf8(headers).unwrap();
        assert!(
            headers.starts_with("POST /api/chat HTTP/1.1\r\n"),
            "{headers}"
        );
        assert!(
            !headers.to_ascii_lowercase().contains("\r\nauthorization:"),
            "credential sent to a local fixture"
        );
        let bytes: usize = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse().unwrap())
            })
            .unwrap();
        assert!(bytes > 0 && bytes <= 256 * 1024);
        let mut body = vec![0; bytes];
        connection.read_exact(&mut body).unwrap();
        let request: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(request["model"], "fixture-model");
        let streaming = request["stream"]
            .as_bool()
            .expect("explicit stream selection");
        (
            ProviderRequest {
                connection,
                streaming,
            },
            request,
        )
    }

    fn response(request: ProviderRequest, value: Value) {
        let (bytes, mime) = if request.streaming {
            // A real tool-call record precedes the distinct settlement record
            // in the streamed fixture. The buffered route remains one object.
            let partial = json!({"message":value["message"],"done":false});
            let terminal = json!({"message":{"role":"assistant","content":""},"done":true,"done_reason":"stop"});
            (
                format!("{partial}\n{terminal}\n").into_bytes(),
                "application/x-ndjson",
            )
        } else {
            (serde_json::to_vec(&value).unwrap(), "application/json")
        };
        let mut connection = request.connection;
        write!(connection,"HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",bytes.len()).unwrap();
        connection.write_all(&bytes).unwrap();
        connection.flush().unwrap();
    }

    pub(super) fn action(connection: ProviderRequest, name: &str, arguments: Value) {
        Self::response(
            connection,
            json!({"message":{"role":"assistant","tool_calls":[{"function":{"name":name,"arguments":arguments}}]},"done":true,"done_reason":"stop"}),
        );
    }

    pub(super) fn accept_action(&self, expected_goal: &str) -> (ProviderRequest, Value) {
        loop {
            let (connection, request) = self.accept();
            if request["messages"].as_array().unwrap().iter().any(|m| {
                m["role"] == "system"
                    && m["content"]
                        .as_str()
                        .is_some_and(|s| s.contains("short chat title"))
            }) {
                Self::response(
                    connection,
                    json!({"message":{"role":"assistant","content":"{\"title\":\"Fixture chat\"}"},"done":true,"done_reason":"stop"}),
                );
            } else {
                // Refuse to serve a stale request from a cancelled or other
                // session as evidence of this action's actual provider turn.
                let user = request["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .rev()
                    .find(|item| item["role"] == "user")
                    .expect("actual user goal");
                assert!(
                    user["content"]
                        .as_str()
                        .is_some_and(|text| text.contains(expected_goal)),
                    "Unexpected provider request for {expected_goal:?}: {user}"
                );
                return (connection, request);
            }
        }
    }
}

const SESSION: &str = "rejentt.session-rpc.v1";
const EVENTS: &str = "rejentt.live-events.v1";
const EVENTS_V2: &str = "rejentt.live-events.v2";
const APPROVAL: &str = "rejentt.approval.v1";
const HISTORY: &str = "rejentt.task-history.v1";
const HISTORY_V2: &str = "rejentt.task-history.v2";

fn req(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}

fn result(reply: Value) -> Value {
    assert_eq!(reply["jsonrpc"], "2.0");
    assert!(reply.get("error").is_none(), "{reply}");
    reply.get("result").expect("JSON-RPC result").clone()
}

fn notify(server: &mut Server, method: &str) -> Value {
    server.wait(|event| event["method"] == method)["params"].clone()
}

fn launch(fixture: &Ollama, permission: &str, capabilities: &[&str]) -> Server {
    let mut server = Server::start(
        fixture.workspace.path(),
        fixture.config.path(),
        &[
            "--stdio",
            "--workspace",
            fixture.workspace.path().to_str().unwrap(),
            "--provider",
            "ollama",
            "--model",
            "fixture-model",
            "--permission",
            permission,
        ],
    );
    assert_error(server.reply(req(99, "thread/start", json!({}))));
    let init = result(server.reply(req(
        1,
        "initialize",
        json!({
            "version":1,"required_capabilities":[SESSION],"optional_capabilities":capabilities,
        }),
    )));
    assert_eq!(init["version"], 1);
    let caps = init["capabilities"].as_array().unwrap();
    assert!(caps.contains(&json!(SESSION)));
    for capability in capabilities {
        assert!(caps.contains(&json!(capability)), "{init}");
    }
    server
}

fn task_start(server: &mut Server, thread: &Value, id: u64, goal: &str) -> Value {
    let accepted = result(server.reply(req(
        id,
        "turn/start",
        json!({
            "thread_id":thread,"text":goal,
        }),
    )));
    accepted
        .get("invocation_id")
        .expect("admitted turn correlation")
        .clone()
}

fn assert_error(reply: Value) {
    assert_eq!(reply["jsonrpc"], "2.0");
    assert!(reply.get("error").is_some(), "{reply}");
    assert!(reply.get("result").is_none(), "{reply}");
}

fn new_thread(server: &mut Server) -> (Value, Value) {
    let new = result(server.reply(req(2, "thread/start", json!({}))));
    (
        new.get("thread_id").unwrap().clone(),
        new.get("epoch").unwrap().clone(),
    )
}

fn read_file_then_hold(fixture: &Ollama, goal: &str) -> ProviderRequest {
    let (first, _) = fixture.accept_action(goal);
    Ollama::action(first, "read_file", json!({"path":"fixture.txt"}));
    eprintln!("stdio fixture: first read action sent; waiting for continuation request");
    fixture.accept_action(goal).0
}

fn task_outcome(server: &mut Server, invocation: &Value, expected: &str) {
    let outcome = server.wait(|frame| {
        frame["method"] == "event"
            && &frame["params"]["invocation_id"] == invocation
            && frame["params"]["event"]["type"] == "task_outcome"
    });
    assert_eq!(outcome["params"]["event"]["outcome"], expected, "{outcome}");
}

#[test]
#[cfg(unix)]
fn installed_session_rpc_negotiates_v2_event_and_history_contracts() {
    let _fixture_lock = FIXTURE_LOCK.lock().unwrap();
    let fixture = Ollama::new();
    let mut server = launch(&fixture, "read", &[EVENTS_V2, HISTORY_V2]);
    let (thread, epoch) = new_thread(&mut server);
    let page = result(server.reply(req(
        3,
        "event/read",
        json!({
            "thread_id":thread,"epoch":epoch,"after":0,"limit":1,
        }),
    )));
    assert_eq!(page["events"], json!([]));
    assert_eq!(page["next"], 0);
}

fn await_tool_progress(server: &mut Server, thread: &Value, epoch: &Value, invocation: &Value) {
    let progress = server.wait(|frame| {
        frame["method"] == "event"
            && frame["params"]["event"]["type"] == "task_tool_progress"
            && frame["params"]["event"]["phase"] == "completed"
    });
    let params = &progress["params"];
    assert_eq!(&params["thread_id"], thread);
    assert_eq!(&params["epoch"], epoch);
    assert_eq!(&params["invocation_id"], invocation);
    assert_eq!(params["event"]["operation"], "read_file");
    assert!(params["sequence"].as_u64().is_some_and(|n| n > 0));
    let detail = &params["event"]["detail"];
    assert!(!detail.is_null(), "owner detail missing: {progress}");
    assert!(
        !progress.to_string().contains("fixture-file-private-marker"),
        "raw file contents disclosed in progress"
    );
}

#[test]
#[cfg(unix)]
fn installed_session_rpc_streams_replays_resumes_interrupts_and_owns_permissions() {
    const RESULT: &str = "rejentt.turn-result-pages.v1";
    let _fixture_lock = FIXTURE_LOCK.lock().unwrap();
    let mut fixture = Ollama::new();
    let file = fixture.workspace.path().join("fixture.txt");
    std::fs::write(&file, "fixture-file-private-marker").unwrap();

    let mut owner = launch(&fixture, "read", &[EVENTS, APPROVAL]);
    let (thread, epoch) = new_thread(&mut owner);
    let foreign = json!("00000000-0000-4000-8000-000000000001");
    assert_error(owner.reply(req(3, "thread/read", json!({"thread_id":foreign}))));
    assert_error(owner.reply(req(
        4,
        "turn/start",
        json!({"thread_id":foreign,"text":"not admitted"}),
    )));
    // The owner launch policy cannot be broadened with a wire field.
    assert_error(owner.reply(req(
        90,
        "turn/start",
        json!({"thread_id":thread,"text":"escalate","permission":"full"}),
    )));
    eprintln!("stdio fixture phase: initial read");
    let invocation = task_start(&mut owner, &thread, 5, "Read the fixture");
    let held = read_file_then_hold(&fixture, "Read the fixture");
    // A second provider answer has not been sent. The worker must expose the
    // first action's actual completed observation while the turn is still live.
    await_tool_progress(&mut owner, &thread, &epoch, &invocation);
    assert_error(owner.reply(req(
        91,
        "turn/start",
        json!({"thread_id":thread,"text":"must not start concurrently"}),
    )));
    assert_error(owner.reply(req(92, "thread/start", json!({}))));

    assert_error(owner.reply(req(
        6,
        "turn/interrupt",
        json!({"thread_id":thread,"invocation_id":foreign}),
    )));
    assert_error(owner.reply(req(
        7,
        "event/read",
        json!({"thread_id":thread,"epoch":foreign,"after":0,"limit":8}),
    )));
    let first_page = result(owner.reply(req(
        8,
        "event/read",
        json!({"thread_id":thread,"epoch":epoch,"after":0,"limit":8}),
    )));
    let replay = first_page["events"].as_array().unwrap();
    assert!(!replay.is_empty());
    assert!(replay
        .windows(2)
        .all(|pair| pair[0]["sequence"].as_u64() < pair[1]["sequence"].as_u64()));
    assert!(replay.iter().all(|event| event["thread_id"] == thread
        && event["epoch"] == epoch
        && event["invocation_id"] == invocation));
    Ollama::action(
        held,
        "complete_task",
        json!({"result":"stdio native fixture completed"}),
    );
    let settled = notify(&mut owner, "turn/settled");
    assert_eq!(settled["thread_id"], thread);
    assert_eq!(settled["invocation_id"], invocation);
    assert_eq!(settled["exit_code"], 0);
    assert_eq!(settled["checkpoint_saved"], true);
    assert!(settled["final_message"]
        .to_string()
        .contains("stdio native fixture completed"));
    let page = result(owner.reply(req(9, "thread/read", json!({"thread_id":thread}))));
    assert!(!page["tasks"].as_array().unwrap().is_empty());

    // A stale response must not grant any host permission or affect a later turn.
    assert_error(owner.reply(req(
        10,
        "approval/response",
        json!({"thread_id":thread,"invocation_id":invocation,"approval_id":foreign,"approve":true}),
    )));
    eprintln!("stdio fixture phase: owner denial");
    let denied = task_start(&mut owner, &thread, 11, "Attempt an unauthorized write");
    let (request, _) = fixture.accept_action("Attempt an unauthorized write");
    Ollama::action(
        request,
        "create_file",
        json!({"path":"must-not-exist.txt","contents":"unauthorized"}),
    );
    let settled = notify(&mut owner, "turn/settled");
    assert_eq!(settled["invocation_id"], denied);
    task_outcome(&mut owner, &denied, "failed");
    assert!(!fixture.workspace.path().join("must-not-exist.txt").exists());

    eprintln!("stdio fixture phase: owner interrupt");
    let cancelled = task_start(
        &mut owner,
        &thread,
        12,
        "Interrupted before provider returns",
    );
    let held = fixture
        .accept_action("Interrupted before provider returns")
        .0;
    let _ = result(owner.reply(req(
        13,
        "turn/interrupt",
        json!({"thread_id":thread,"invocation_id":cancelled}),
    )));
    drop(held);
    let settled = notify(&mut owner, "turn/settled");
    assert_eq!(settled["invocation_id"], cancelled);
    task_outcome(&mut owner, &cancelled, "cancelled");
    owner.close();

    eprintln!("stdio fixture phase: resume");
    let mut minimal = launch(
        &fixture,
        "read",
        &[HISTORY, RESULT, "rejentt.retained-activity-pages.v1"],
    );
    let resumed = result(minimal.reply(req(2, "thread/resume", json!({"thread_id":thread}))));
    assert_eq!(resumed["thread_id"], thread);
    assert_ne!(resumed["epoch"], epoch);
    let history = result(minimal.reply(req(3, "thread/read", json!({"thread_id":thread}))));
    let tasks = history["tasks"].as_array().unwrap();
    assert!(
        tasks.len() >= 3,
        "retained read, denial, interruption missing: {history}"
    );
    let task_id = tasks[0]["task_id"].clone();
    // Cold restore is authorized by the new host, not by the previous epoch.
    let query = json!({"thread_id":thread,"task_id":task_id,"limit":1});
    let details = result(minimal.reply(req(94, "task/activities", query.clone())));
    let rows = details["entries"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["kind"], "file_read");
    assert_eq!(
        rows[0]["facts"]["bytes_read"],
        "fixture-file-private-marker".len()
    );
    assert!(!details.to_string().contains("fixture-file-private-marker"));
    assert_eq!(details["next"], 1);
    for (key, value) in [
        ("thread_id", foreign.clone()),
        ("task_id", foreign.clone()),
        ("after", json!(u64::MAX)),
        ("limit", json!(33)),
    ] {
        let mut invalid = query.clone();
        invalid[key] = value;
        assert_error(minimal.reply(req(95, "task/activities", invalid)));
    }
    let page = result(minimal.reply(req(38, "turn/result",
        json!({"thread_id":thread, "task_id":task_id, "turn_id":tasks[0]["turn_id"],"limit_bytes":5})
    )));
    assert_eq!(page["text"], "stdio");
    assert_eq!(page["next"], 5);
    let remainder = result(minimal.reply(req(
        39,
        "turn/result",
        json!({"thread_id":thread,"task_id":task_id,"turn_id":tasks[0]["turn_id"],"after":5}),
    )));
    assert_eq!(remainder["text"], " native fixture completed");
    assert!(remainder["next"].is_null());
    let other_task = tasks[1]["task_id"].clone();
    assert_ne!(task_id, other_task);
    assert_error(minimal.reply(req(
        37,
        "turn/result",
        json!({"thread_id":thread,"task_id":other_task,"turn_id":tasks[1]["turn_id"]}),
    )));
    let first = result(minimal.reply(req(
        40,
        "thread/history",
        json!({
            "thread_id":thread,"task_id":task_id,"limit":1
        }),
    )));
    let cursor = first["cursor"].clone();
    assert!(cursor
        .as_str()
        .is_some_and(|s| uuid::Uuid::parse_str(s).is_ok()));
    assert_eq!(first["has_more"], true);
    assert_error(minimal.reply(req(
        41,
        "thread/history",
        json!({"thread_id":thread,
        "task_id":other_task,"cursor":cursor,"limit":1}),
    )));
    assert_error(minimal.reply(req(
        42,
        "thread/history",
        json!({"thread_id":thread,
        "task_id":task_id,"cursor":foreign,"limit":1}),
    )));
    let mut page = first;
    let mut saw_activity = false;
    let mut saw_lifecycle = false;
    let mut complete = false;
    for id in 43..75 {
        let events = page["events"].as_array().unwrap();
        assert!(!events.is_empty() && events.len() <= 2);
        for event in events {
            assert_eq!(event["task_id"], task_id);
            match event["type"].as_str() {
                Some("task_activity_recorded") => saw_activity = true,
                Some("task_lifecycle_changed") => saw_lifecycle = true,
                other => panic!("non-metadata event in durable history: {other:?}"),
            }
            assert!(!event.to_string().contains("fixture-file-private-marker"));
            assert!(!event.to_string().contains("stdio native fixture completed"));
            assert!(event.get("detail").is_none() && event.get("text").is_none());
        }
        if page["has_more"] == false {
            complete = true;
            break;
        }
        let prior = (
            page["lifecycle_position"].as_u64().unwrap(),
            page["activity_position"].as_u64().unwrap(),
        );
        let next = result(minimal.reply(req(
            id,
            "thread/history",
            json!({
                "thread_id":thread,"task_id":task_id,"cursor":page["cursor"],"limit":1
            }),
        )));
        let positions = (
            next["lifecycle_position"].as_u64().unwrap(),
            next["activity_position"].as_u64().unwrap(),
        );
        assert!(positions.0 >= prior.0 && positions.1 >= prior.1 && positions != prior);
        page = next;
    }
    assert!(
        saw_activity && saw_lifecycle && complete,
        "incomplete retained metadata history"
    );
    assert_error(minimal.reply(req(
        4,
        "event/read",
        json!({"thread_id":thread,"epoch":resumed["epoch"],"after":0,"limit":8}),
    )));
    let invocation = task_start(&mut minimal, &thread, 5, "Read after resume");
    let held = read_file_then_hold(&fixture, "Read after resume");
    Ollama::action(
        held,
        "complete_task",
        json!({"result":"resumed fixture completed"}),
    );
    let settled = notify(&mut minimal, "turn/settled");
    assert_eq!(settled["invocation_id"], invocation);
    assert_eq!(settled["exit_code"], 0);
    assert!(
        minimal
            .pending
            .iter()
            .all(|frame| frame["method"] != "event"),
        "event payload leaked without negotiation"
    );
    // EOF while a real turn is waiting on its provider must cancel/reap the
    // worker instead of leaving an ownerless invocation.
    eprintln!("stdio fixture phase: disconnect");
    let _interrupted_by_eof = task_start(&mut minimal, &thread, 6, "Disconnect while waiting");
    let pending_provider = fixture.accept_action("Disconnect while waiting").0;
    minimal.close();
    drop(pending_provider);

    // Explicitly denying an Ask approval is a different host decision from
    // immutable Read denial. Neither response/request publishes authority
    // outside the current thread + invocation + approval identity.
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "fixture-file-private-marker"
    );
    // Ask begins a fresh host workspace; provider listener remains the
    // explicitly reserved socket across scenarios, including restart tests.
    fixture.workspace = tempfile::tempdir().unwrap();
    let mut unavailable_approval = launch(&fixture, "ask", &[EVENTS]);
    let (unavailable_thread, _) = new_thread(&mut unavailable_approval);
    assert_error(unavailable_approval.reply(req(3,"turn/start",json!({"thread_id":unavailable_thread,"text":"write without a negotiated approval channel"}))));
    unavailable_approval.close();
    eprintln!("stdio fixture phase: approval denial");
    let mut asking = launch(&fixture, "ask", &[EVENTS, APPROVAL]);
    let (asked_thread, _) = new_thread(&mut asking);
    let ask_turn = task_start(
        &mut asking,
        &asked_thread,
        3,
        "Ask before writing a fixture",
    );
    let (request, _) = fixture.accept_action("Ask before writing a fixture");
    Ollama::action(
        request,
        "create_file",
        json!({"path":"must-not-exist-after-denial.txt","contents":"must not write"}),
    );
    let approval = notify(&mut asking, "approval/request");
    assert_eq!(approval["thread_id"], asked_thread);
    assert_eq!(approval["invocation_id"], ask_turn);
    let approval_id = approval.get("approval_id").unwrap().clone();
    assert_error(asking.reply(req(4,"approval/response",json!({"thread_id":asked_thread,"invocation_id":ask_turn,"approval_id":foreign,"approve":true}))));
    let _ = result(asking.reply(req(5,"approval/response",json!({"thread_id":asked_thread,"invocation_id":ask_turn,"approval_id":approval_id,"approve":false}))));
    let outcome = notify(&mut asking, "turn/settled");
    assert_eq!(outcome["invocation_id"], ask_turn);
    task_outcome(&mut asking, &ask_turn, "failed");
    assert_error(asking.reply(req(6,"approval/response",json!({"thread_id":asked_thread,"invocation_id":ask_turn,"approval_id":approval_id,"approve":true}))));
    let revoked = task_start(
        &mut asking,
        &asked_thread,
        7,
        "Disconnect while approval is pending",
    );
    let (request, _) = fixture.accept_action("Disconnect while approval is pending");
    Ollama::action(
        request,
        "create_file",
        json!({"path":"must-not-exist-after-disconnect.txt","contents":"unapproved write"}),
    );
    let pending = notify(&mut asking, "approval/request");
    assert_eq!(pending["thread_id"], asked_thread);
    assert_eq!(pending["invocation_id"], revoked);
    assert!(pending["approval_id"].is_string());
    // Do not answer the real pending approval. Closing the owner transport
    // must revoke it and wait for the actual worker's cleanup.
    asking.close();
    assert!(!fixture
        .workspace
        .path()
        .join("must-not-exist-after-disconnect.txt")
        .exists());
    assert!(!fixture
        .workspace
        .path()
        .join("must-not-exist-after-denial.txt")
        .exists());
    // Full Access is supplied by this local test's startup command, never
    // by the model or JSON-RPC. It permits a harmless real process in the
    // disposable workspace without inventing a sandbox fallback.
    eprintln!("stdio fixture phase: host Full Access");
    let mut full = launch(&fixture, "full", &[EVENTS]);
    let (process_thread, process_epoch) = new_thread(&mut full);
    let process_turn = task_start(
        &mut full,
        &process_thread,
        3,
        "Execute a harmless stdout and stderr fixture",
    );
    let (request, _) = fixture.accept_action("Execute a harmless stdout and stderr fixture");
    Ollama::action(
        request,
        "exec_command",
        json!({
            "executable":"/bin/sh",
            "argv":["-c","printf 'stdio-real-stdout'; /bin/sleep 0.5; printf 'stdio-real-stderr' >&2; /bin/sleep 0.5"],
            "workdir":fixture.workspace.path()
        }),
    );
    let held = fixture
        .accept_action("Execute a harmless stdout and stderr fixture")
        .0;
    let output = |server: &mut Server, stream: &str| {
        server.wait(|frame| {
            frame["method"] == "event"
                && frame["params"]["event"]["type"] == "task_tool_output"
                && frame["params"]["event"]["stream"] == stream
        })["params"]
            .clone()
    };
    let stdout = output(&mut full, "stdout");
    let stderr = output(&mut full, "stderr");
    for envelope in [&stdout, &stderr] {
        assert_eq!(envelope["thread_id"], process_thread);
        assert_eq!(envelope["epoch"], process_epoch);
        assert_eq!(envelope["invocation_id"], process_turn);
        assert_eq!(envelope["event"]["truncated"], false);
    }
    assert_eq!(stdout["event"]["text"], "stdio-real-stdout");
    assert_eq!(stderr["event"]["text"], "stdio-real-stderr");
    assert_eq!(stdout["event"]["run_id"], stderr["event"]["run_id"]);
    let finished = full.wait(|frame| {
        frame["method"] == "event"
            && frame["params"]["event"]["type"] == "task_tool_progress"
            && frame["params"]["event"]["operation"] == "exec_command"
            && frame["params"]["event"]["phase"] == "completed"
    })["params"]
        .clone();
    assert_eq!(finished["event"]["run_id"], stdout["event"]["run_id"]);
    assert_eq!(
        finished["event"]["detail"]["stdout"]["text"],
        "stdio-real-stdout"
    );
    assert_eq!(
        finished["event"]["detail"]["stderr"]["text"],
        "stdio-real-stderr"
    );
    Ollama::action(
        held,
        "complete_task",
        json!({"result":"stdio real process completed"}),
    );
    // Foreground process settlement is the authoritative owner progress
    // detail. The separate TaskProcessSettled event is reserved for a
    // retained/background process whose eventual state must be reconciled.
    assert!(stdout["sequence"].as_u64() < finished["sequence"].as_u64());
    assert!(stderr["sequence"].as_u64() < finished["sequence"].as_u64());
    assert_eq!(finished["event"]["detail"]["outcome"], json!({"exited":0}));
    assert_eq!(finished["event"]["detail"]["cleanup_confirmed"], true);
    assert_eq!(finished["event"]["detail"]["recovery_hold"], false);
    assert_eq!(finished["event"]["detail"]["output_bytes"], 34);
    let settled = notify(&mut full, "turn/settled");
    assert_eq!(settled["invocation_id"], process_turn);
    assert_eq!(settled["checkpoint_saved"], true);
    task_outcome(&mut full, &process_turn, "succeeded");
    assert!(
        full.pending
            .iter()
            .all(|frame| frame["method"] != "approval/request"),
        "unexpected Full Access approval"
    );
    full.close();
}
