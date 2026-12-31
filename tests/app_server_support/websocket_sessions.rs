//! Actual loopback multi-client acceptance; use the installed executable,
//! production bearer authentication, and the shared credential-free model fixture.
use crate::session_stdio::{Ollama, FIXTURE_LOCK};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use tungstenite::{client, client::IntoClientRequest, Error, Message, WebSocket};

const WAIT: Duration = Duration::from_secs(15);
const FRAME_LIMIT: usize = 1024 * 1024;

struct LocalServer {
    child: Child,
    stdin: Option<ChildStdin>,
    address: SocketAddr,
    token: String,
}

impl LocalServer {
    fn launch(fixture: &Ollama, permission: &str, extra: &[&str]) -> Self {
        let workspace = fixture.workspace.path();
        let config = fixture.config.path();
        let mut child = Self::command(workspace, config, permission, extra)
            .spawn()
            .expect("launch installed WebSocket App Server");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, receive) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let mut input = BufReader::new(stdout);
            let mut bytes = Vec::new();
            let result = input
                .by_ref()
                .take(FRAME_LIMIT as u64 + 1)
                .read_until(b'\n', &mut bytes)
                .map_err(|_| "bootstrap read failed")
                .and_then(|_| {
                    if bytes.len() > FRAME_LIMIT || bytes.last() != Some(&b'\n') {
                        return Err("invalid bootstrap frame");
                    }
                    serde_json::from_slice::<Value>(&bytes).map_err(|_| "invalid bootstrap JSON")
                });
            let _ = send.send(result);
            // Do not leak bootstrap secrets or let a diagnostic jam the child pipe.
            // Other frame bytes are bounded, discarded and not exposed to a client.
            let mut discard = [0u8; 4096];
            while input.read(&mut discard).is_ok_and(|n| n > 0) {}
        });
        let mut server = Self {
            child,
            stdin: Some(stdin),
            address: "127.0.0.1:0".parse().unwrap(),
            token: String::new(),
        };
        let bootstrap = receive
            .recv_timeout(WAIT)
            .expect("bounded bootstrap")
            .expect("authenticated bootstrap JSON");
        let (address, token) = bootstrap_credentials(&bootstrap);
        server.address = address;
        server.token = token;
        server
    }

    fn command(workspace: &Path, config: &Path, permission: &str, extra: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rejentt-app-server"));
        command
            .args([
                "--websocket",
                "--workspace",
                workspace.to_str().unwrap(),
                "--provider",
                "ollama",
                "--model",
                "fixture-model",
                "--permission",
                permission,
            ])
            .args(extra)
            .current_dir(workspace)
            .env_clear()
            .env("HOME", config)
            .env("XDG_CONFIG_HOME", config)
            .env("USERPROFILE", config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        command
    }

    fn close(&mut self) {
        drop(self.stdin.take());
        let end = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "transport server exit: {status}");
                return;
            }
            assert!(
                Instant::now() < end,
                "server did not settle on local owner EOF"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for LocalServer {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn bootstrap_credentials(value: &Value) -> (SocketAddr, String) {
    let url = value["url"].as_str().expect("loopback bootstrap URL");
    let address: SocketAddr = url
        .strip_prefix("ws://")
        .unwrap()
        .strip_suffix("/")
        .unwrap()
        .parse()
        .unwrap();
    assert!(value["owner_id"]
        .as_str()
        .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok()));
    let token = value["owner_token"]
        .as_str()
        .expect("private owner bearer")
        .to_owned();
    assert!(address.ip().is_loopback() && address.port() != 0);
    assert!(token.len() >= 32 && token.len() <= 256);
    (address, token)
}

fn handshake(
    address: SocketAddr,
    token: Option<&str>,
    origin: Option<&str>,
    path: &str,
) -> Result<WebSocket<TcpStream>, Error> {
    let url = format!("ws://{address}{path}");
    let mut request = url.into_client_request().unwrap();
    if let Some(token) = token {
        // Never include actual authorization values in test failures.
        request
            .headers_mut()
            .insert("Authorization", format!("Bearer {token}").parse().unwrap());
    }
    if let Some(origin) = origin {
        request
            .headers_mut()
            .insert("Origin", origin.parse().unwrap());
    }
    let stream =
        TcpStream::connect_timeout(&address, WAIT).expect("connect actual loopback transport");
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    client(request, stream)
        .map(|(socket, _)| socket)
        .map_err(|error| match error {
            tungstenite::HandshakeError::Failure(error) => error,
            tungstenite::HandshakeError::Interrupted(_) => {
                Error::Io(std::io::Error::other("interrupted test handshake"))
            }
        })
}

struct Peer {
    websocket: WebSocket<TcpStream>,
    next: u64,
    pending: Vec<Value>,
}

impl Peer {
    fn connect(address: SocketAddr, token: &str) -> Self {
        let websocket = handshake(address, Some(token), None, "/")
            .unwrap_or_else(|_| panic!("authorized loopback handshake failed"));
        Self {
            websocket,
            next: 1,
            pending: vec![],
        }
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        let request = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        self.websocket
            .send(Message::Text(request.to_string().into()))
            .expect("send RPC");
        self.wait(|frame| frame["id"] == id)
    }

    fn wait(&mut self, mut accept: impl FnMut(&Value) -> bool) -> Value {
        if let Some(index) = self.pending.iter().position(&mut accept) {
            return self.pending.remove(index);
        }
        let deadline = Instant::now() + WAIT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "RPC timeout with {} unmatched frames",
                self.pending.len()
            );
            self.websocket
                .get_mut()
                .set_read_timeout(Some(remaining))
                .unwrap();
            match self.websocket.read() {
                Ok(Message::Text(text)) => {
                    assert!(text.len() <= FRAME_LIMIT);
                    let frame: Value = serde_json::from_str(text.as_ref()).expect("RPC JSON");
                    if accept(&frame) {
                        return frame;
                    }
                    assert!(self.pending.len() < 256, "too many unmatched notifications");
                    self.pending.push(frame);
                }
                Ok(Message::Ping(_)) => {
                    self.websocket.flush().unwrap();
                }
                Ok(Message::Pong(_)) => {}
                _ => panic!("unexpected closure/non-JSON WebSocket response"),
            }
        }
    }

    fn result(&mut self, method: &str, params: Value) -> Value {
        let reply = self.call(method, params);
        assert_eq!(reply["jsonrpc"], "2.0");
        assert!(reply.get("error").is_none(), "{method} failed");
        reply["result"].clone()
    }

    fn reject(&mut self, method: &str, params: Value) {
        let reply = self.call(method, params);
        assert_eq!(reply["jsonrpc"], "2.0");
        assert!(
            reply.get("error").is_some() && reply.get("result").is_none(),
            "{method} unexpectedly allowed"
        );
    }
}

const SESSION: &str = "rejentt.session-rpc.v1";
const LIVE: &str = "rejentt.live-events.v1";
const APPROVAL: &str = "rejentt.approval.v1";
const SUPERVISED: &str = "rejentt.supervised-local-session.v1";
const HISTORY: &str = "rejentt.task-history.v1";

fn initialized(address: SocketAddr, token: &str, optional: &[&str]) -> Peer {
    let mut peer = Peer::connect(address, token);
    let init = peer.result(
        "initialize",
        json!({"version":1,"required_capabilities":[SESSION,SUPERVISED],"optional_capabilities":optional}),
    );
    assert_eq!(init["version"], 1);
    assert!(init["capabilities"]
        .as_array()
        .unwrap()
        .contains(&json!(SESSION)));
    peer
}

fn grant(owner: &mut Peer, thread: &Value, role: &str) -> (Value, String) {
    let grant = owner.result("client/grant", json!({"thread_id":thread,"role":role}));
    let actor = grant["actor_id"].clone();
    let token = grant["token"].as_str().unwrap().to_owned();
    assert!(actor.is_string() && token.len() >= 32);
    (actor, token)
}

fn start(peer: &mut Peer, thread: &Value, text: &str) -> Value {
    peer.result("turn/start", json!({"thread_id":thread,"text":text}))["invocation_id"].clone()
}

fn assert_handshake_rejected(
    address: SocketAddr,
    token: Option<&str>,
    origin: Option<&str>,
    path: &str,
) {
    assert!(
        handshake(address, token, origin, path).is_err(),
        "unauthorized WebSocket upgrade accepted"
    );
}

fn valid_transport_boundary(server: &LocalServer) {
    assert_handshake_rejected(server.address, None, None, "/");
    assert_handshake_rejected(server.address, Some("invalid-bearer"), None, "/");
    assert_handshake_rejected(
        server.address,
        Some(&server.token),
        Some("https://example.invalid"),
        "/",
    );
    // Even a valid header must not attach through a query-bearing URI.
    assert_handshake_rejected(server.address, Some(&server.token), None, "/?token=wrong");
    let mut oversized = Peer::connect(server.address, &server.token);
    oversized
        .websocket
        .send(Message::Text("x".repeat(128 * 1024).into()))
        .ok();
    match oversized.websocket.read() {
        Ok(Message::Close(_))
        | Err(Error::ConnectionClosed | Error::AlreadyClosed | Error::Capacity(_)) => {}
        Err(Error::Io(error))
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            ) => {}
        Err(_) => panic!("oversized frame was neither explicitly rejected nor disconnected"),
        Ok(Message::Text(text)) => {
            let reply: Value = serde_json::from_str(text.as_ref()).unwrap();
            assert!(reply.get("error").is_some(), "oversized request accepted");
        }
        _ => panic!("invalid oversized-frame behavior"),
    }
}

#[test]
fn installed_websocket_roles_reconnect_scoped_replay_and_disconnect() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    let fixture = Ollama::new();
    let original = fixture.workspace.path().join("fixture.txt");
    std::fs::write(&original, "owner-file-contents-marker").unwrap();
    let mut server = LocalServer::launch(&fixture, "read", &["--port", "0"]);
    valid_transport_boundary(&server);
    let mut legacy = Peer::connect(server.address, &server.token);
    legacy.result(
        "initialize",
        json!({"version":1,"required_capabilities":[SESSION]}),
    );
    legacy.reject("server/shutdown", json!({}));
    let legacy_thread = legacy.result("thread/start", json!({}))["thread_id"].clone();
    legacy.reject(
        "client/grant",
        json!({"thread_id":legacy_thread,"role":"viewer"}),
    );
    legacy.reject("background/list", json!({"thread_id":legacy_thread}));
    legacy.result("thread/close", json!({"thread_id":legacy_thread}));
    drop(legacy);

    let mut owner = initialized(server.address, &server.token, &[LIVE, APPROVAL, HISTORY]);
    let thread_info = owner.result("thread/start", json!({}));
    let thread = thread_info["thread_id"].clone();
    let epoch = thread_info["epoch"].clone();
    let (viewer_actor, viewer_token) = grant(&mut owner, &thread, "viewer");
    let (controller_actor, controller_token) = grant(&mut owner, &thread, "controller");
    let mut viewer = initialized(server.address, &viewer_token, &[LIVE, APPROVAL, HISTORY]);
    let mut controller = initialized(
        server.address,
        &controller_token,
        &[LIVE, APPROVAL, HISTORY],
    );
    assert_eq!(
        viewer.result("thread/attach", json!({"thread_id":thread}))["epoch"],
        epoch
    );
    assert_eq!(
        controller.result("thread/attach", json!({"thread_id":thread}))["epoch"],
        epoch
    );
    let foreign = json!("00000000-0000-4000-8000-000000000001");
    for peer in [&mut viewer, &mut controller] {
        peer.reject("thread/start", json!({}));
        peer.reject("thread/attach", json!({"thread_id":foreign}));
        peer.reject("thread/read", json!({"thread_id":foreign}));
        peer.reject("thread/list", json!({"limit":8}));
        peer.reject(
            "client/grant",
            json!({"thread_id":thread,"role":"controller"}),
        );
        peer.reject("server/shutdown", json!({}));
        peer.reject("approval/response",json!({"thread_id":thread,"invocation_id":foreign,"approval_id":foreign,"approve":true}));
    }
    viewer.reject(
        "turn/start",
        json!({"thread_id":thread,"text":"must not start"}),
    );
    controller.reject(
        "turn/start",
        json!({"thread_id":foreign,"text":"must not start another thread"}),
    );

    let goal = "Inspect live owner fixture";
    let invocation = start(&mut owner, &thread, goal);
    let (request, _) = fixture.accept_action(goal);
    Ollama::action(request, "read_file", json!({"path":"fixture.txt"}));
    let held = fixture.accept_action(goal).0;
    let progress = owner.wait(|frame| {
        frame["method"] == "event"
            && frame["params"]["invocation_id"] == invocation
            && frame["params"]["event"]["type"] == "task_tool_progress"
            && frame["params"]["event"]["phase"] == "completed"
    })["params"]
        .clone();
    assert_eq!(progress["thread_id"], thread);
    assert_eq!(progress["epoch"], epoch);
    assert_eq!(progress["event"]["detail"]["bytes"], 26);
    let seq = progress["sequence"].as_u64().unwrap();
    let view = viewer.wait(|frame| {
        frame["method"] == "event"
            && frame["params"]["invocation_id"] == invocation
            && frame["params"]["event"]["type"] == "task_tool_progress"
            && frame["params"]["event"]["phase"] == "completed"
    })["params"]
        .clone();
    assert_eq!(
        view["event"]["invocation_id"],
        progress["event"]["invocation_id"]
    );
    assert!(
        view["event"]["detail"].is_null(),
        "delegated viewer received owner-only tool detail"
    );
    viewer.reject(
        "turn/interrupt",
        json!({"thread_id":thread,"invocation_id":invocation}),
    );
    controller.reject(
        "turn/start",
        json!({"thread_id":thread,"text":"concurrent turn must not start"}),
    );
    owner.reject(
        "turn/start",
        json!({"thread_id":thread,"text":"concurrent owner must not start"}),
    );

    owner.result("thread/detach", json!({"thread_id":thread}));
    drop(owner);
    let mut owner = initialized(server.address, &server.token, &[LIVE, APPROVAL, HISTORY]);
    let attached = owner.result("thread/attach", json!({"thread_id":thread}));
    assert_eq!(attached["thread_id"], thread);
    assert_eq!(attached["epoch"], epoch);
    assert_eq!(attached["active_invocation"], invocation);
    let earlier = owner.result(
        "event/read",
        json!({"thread_id":thread,"epoch":epoch,"after":0,"limit":16}),
    );
    assert!(earlier["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["sequence"] == seq && e["event"]["detail"]["bytes"] == 26));
    let viewer_page = viewer.result(
        "event/read",
        json!({"thread_id":thread,"epoch":epoch,"after":0,"limit":16}),
    );
    assert!(viewer_page["events"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["event"]["detail"].is_null()));
    owner.reject(
        "event/read",
        json!({"thread_id":thread,"epoch":foreign,"after":0,"limit":16}),
    );
    Ollama::action(
        held,
        "complete_task",
        json!({"result":"owner-final-answer-marker"}),
    );
    let settled = owner
        .wait(|f| f["method"] == "turn/settled" && f["params"]["invocation_id"] == invocation)
        ["params"]
        .clone();
    assert_eq!(settled["checkpoint_saved"], true);
    assert_eq!(settled["outcome"]["outcome"], "succeeded");
    assert_eq!(
        settled["final_message"]["text"],
        "owner-final-answer-marker"
    );
    let page = owner.result(
        "event/read",
        json!({"thread_id":thread,"epoch":epoch,"after":seq,"limit":32}),
    );
    assert!(page["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["event"]["type"] == "task_outcome"));
    let redacted = viewer.result("thread/read", json!({"thread_id":thread}));
    assert!(!redacted.to_string().contains(goal));
    assert!(!redacted.to_string().contains("owner-final-answer-marker"));
    assert_eq!(
        std::fs::read_to_string(&original).unwrap(),
        "owner-file-contents-marker"
    );

    // Genuine controller starts a fresh turn, then unexpectedly loses its
    // connection while the provider request is held. The owner must see
    // cancellation, not a false successful settlement or continued execution.
    let goal = "Controller origin socket lost";
    let cancelled = start(&mut controller, &thread, goal);
    let held = fixture.accept_action(goal).0;
    drop(controller);
    let settled = owner
        .wait(|f| f["method"] == "turn/settled" && f["params"]["invocation_id"] == cancelled)
        ["params"]
        .clone();
    assert_eq!(settled["outcome"]["outcome"], "cancelled");
    assert_eq!(settled["final_message"], Value::Null);
    drop(held);

    owner.result("client/revoke", json!({"actor_id":controller_actor}));
    assert_handshake_rejected(server.address, Some(&controller_token), None, "/");
    owner.result("client/revoke", json!({"actor_id":viewer_actor}));
    assert_handshake_rejected(server.address, Some(&viewer_token), None, "/");
    // New unrelated thread on the same service is denied by the old delegation.
    owner.result("thread/detach", json!({"thread_id":thread}));
    let other = owner.result("thread/start", json!({}))["thread_id"].clone();
    assert_ne!(thread, other);
    let (_, scoped_token) = grant(&mut owner, &other, "viewer");
    let mut scoped = initialized(server.address, &scoped_token, &[LIVE, HISTORY]);
    scoped.result("thread/attach", json!({"thread_id":other}));
    scoped.reject("thread/attach", json!({"thread_id":thread}));
    scoped.reject("thread/read", json!({"thread_id":thread}));
    owner.result("server/shutdown", json!({}));
    drop(scoped);
    drop(viewer);
    drop(owner);
    server.close();
}

#[test]
fn installed_websocket_approval_owner_lifetime_and_revocation() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    let fixture = Ollama::new();
    let mut server = LocalServer::launch(&fixture, "ask", &["--port", "0"]);
    let mut owner = initialized(server.address, &server.token, &[LIVE, APPROVAL]);
    let info = owner.result("thread/start", json!({}));
    let thread = info["thread_id"].clone();
    let epoch = info["epoch"].clone();
    let (actor, token) = grant(&mut owner, &thread, "controller");
    let mut controller = initialized(server.address, &token, &[LIVE]);
    controller.result("thread/attach", json!({"thread_id":thread}));
    let goal = "Pending approval owner connection lost";
    let invocation = start(&mut controller, &thread, goal);
    let (request, _) = fixture.accept_action(goal);
    Ollama::action(
        request,
        "create_file",
        json!({"path":"approval-owner-lost.txt","contents":"must-not-write"}),
    );
    let pending = owner
        .wait(|f| f["method"] == "approval/request" && f["params"]["invocation_id"] == invocation)
        ["params"]
        .clone();
    assert_eq!(pending["thread_id"], thread);
    assert!(pending["intent"]
        .as_str()
        .unwrap()
        .contains("approval-owner-lost.txt"));
    let approval = pending["approval_id"].clone();
    controller.reject("approval/response",json!({"thread_id":thread,"invocation_id":invocation,"approval_id":approval,"approve":true}));
    drop(owner);
    let mut owner = initialized(server.address, &server.token, &[LIVE, APPROVAL]);
    let attached = owner.result("thread/attach", json!({"thread_id":thread}));
    assert_eq!(attached["epoch"], epoch);
    owner.reject("approval/response",json!({"thread_id":thread,"invocation_id":invocation,"approval_id":approval,"approve":true}));
    // Controller remains attached; the displaced owner cannot authorize the
    // revoked prompt under its new connection either.
    let outcome = controller
        .wait(|f| f["method"] == "turn/settled" && f["params"]["invocation_id"] == invocation)
        ["params"]
        .clone();
    assert!(matches!(
        outcome["outcome"]["outcome"].as_str(),
        Some("failed" | "cancelled")
    ));
    assert!(!fixture
        .workspace
        .path()
        .join("approval-owner-lost.txt")
        .exists());

    let goal = "Revoked actor pending approval";
    let invocation = start(&mut controller, &thread, goal);
    let (request, _) = fixture.accept_action(goal);
    Ollama::action(
        request,
        "create_file",
        json!({"path":"approval-actor-revoked.txt","contents":"must-not-write"}),
    );
    let pending = owner
        .wait(|f| f["method"] == "approval/request" && f["params"]["invocation_id"] == invocation)
        ["params"]
        .clone();
    let approval = pending["approval_id"].clone();
    owner.result("client/revoke", json!({"actor_id":actor}));
    owner.reject("approval/response",json!({"thread_id":thread,"invocation_id":invocation,"approval_id":approval,"approve":true}));
    let settled = owner
        .wait(|f| f["method"] == "turn/settled" && f["params"]["invocation_id"] == invocation)
        ["params"]
        .clone();
    assert!(matches!(
        settled["outcome"]["outcome"].as_str(),
        Some("failed" | "cancelled")
    ));
    assert!(!fixture
        .workspace
        .path()
        .join("approval-actor-revoked.txt")
        .exists());
    assert_handshake_rejected(server.address, Some(&token), None, "/");
    drop(controller);
    drop(owner);
    server.close();
}

#[test]
fn websocket_startup_cannot_select_a_public_listener() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    let fixture = Ollama::new();
    for option in ["--bind", "--listen"] {
        let mut child = LocalServer::command(
            fixture.workspace.path(),
            fixture.config.path(),
            "read",
            &[option, "0.0.0.0"],
        )
        .spawn()
        .expect("launch invalid bind request");
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(!status.success(), "public bind option accepted");
                break;
            }
            if Instant::now() >= end {
                let _ = child.kill();
                let _ = child.wait();
                panic!("unexpected live server using requested public bind option");
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

fn alive(pid: &str) -> bool {
    assert!(
        pid.parse::<u32>().is_ok_and(|n| n > 1),
        "invalid controlled fixture PID"
    );
    Command::new("/bin/kill")
        .args(["-0", pid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

fn await_gone(pid: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while alive(pid) {
        assert!(
            Instant::now() < deadline,
            "controlled fixture process survived owner cleanup"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn launch_background(
    owner: &mut Peer,
    fixture: &Ollama,
    thread: &Value,
    goal: &str,
    pid_marker: &str,
    late_marker: &str,
) -> (Value, String) {
    let invocation = start(owner, thread, goal);
    let (request, _) = fixture.accept_action(goal);
    // The shell and its child are created solely by this test inside the
    // temporary workspace. No externally owned PID is ever signalled.
    assert!(pid_marker
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-'));
    assert!(late_marker
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-'));
    let command=format!("printf '%s' \"$$\" > {pid_marker}; printf 'private-background-marker'; /bin/sleep 30; printf late > {late_marker}");
    Ollama::action(
        request,
        "exec_command",
        json!({
            "executable":"/bin/sh","argv":["-c",command],"workdir":fixture.workspace.path(),"yield_time_ms":100
        }),
    );
    let held = fixture.accept_action(goal).0;
    let observed = owner.wait(|f| {
        f["method"] == "event"
            && f["params"]["invocation_id"] == invocation
            && f["params"]["event"]["type"] == "task_tool_progress"
            && f["params"]["event"]["operation"] == "exec_command"
            && f["params"]["event"]["phase"] == "yielded"
    })["params"]
        .clone();
    assert_eq!(observed["event"]["detail"]["outcome"], "running");
    let run_id = observed["event"]["run_id"].clone();
    let pid = std::fs::read_to_string(fixture.workspace.path().join(pid_marker)).unwrap();
    assert!(
        alive(&pid),
        "controlled process must really be active before cleanup"
    );
    Ollama::action(
        held,
        "complete_task",
        json!({"result":"retained process started"}),
    );
    let settled = owner
        .wait(|f| f["method"] == "turn/settled" && f["params"]["invocation_id"] == invocation)
        ["params"]
        .clone();
    assert_eq!(settled["outcome"]["outcome"], "succeeded");
    assert_eq!(settled["checkpoint_saved"], true);
    assert!(
        alive(&pid),
        "turn completion prematurely killed actual retained process"
    );
    (run_id, pid)
}

#[test]
fn installed_websocket_closes_real_retained_background_and_reaps_on_shutdown() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    let fixture = Ollama::new();
    let mut server = LocalServer::launch(&fixture, "full", &["--port", "0"]);
    let mut owner = initialized(server.address, &server.token, &[LIVE, HISTORY]);
    let thread = owner.result("thread/start", json!({}))["thread_id"].clone();
    let (run, pid) = launch_background(
        &mut owner,
        &fixture,
        &thread,
        "Leave controlled background fixture one",
        "pid-one",
        "late-one",
    );
    let list = owner.result("background/list", json!({"thread_id":thread}));
    let entries = list["processes"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let process = &entries[0];
    assert_eq!(process["run_id"], run);
    assert_eq!(process["exited"], false);
    let process_id = process["process_id"].clone();
    assert!(process_id.as_i64().is_some_and(|n| n > 0));
    assert!(!list.to_string().contains("private-background-marker"));
    let (_, viewer_token) = grant(&mut owner, &thread, "viewer");
    let mut viewer = initialized(server.address, &viewer_token, &[LIVE, HISTORY]);
    viewer.result("thread/attach", json!({"thread_id":thread}));
    viewer.reject("background/list", json!({"thread_id":thread}));
    viewer.reject(
        "background/close",
        json!({"thread_id":thread,"process_id":process_id}),
    );
    owner.reject(
        "background/close",
        json!({"thread_id":thread,"process_id":-1}),
    );
    let (_, controller_token) = grant(&mut owner, &thread, "controller");
    let mut controller = initialized(server.address, &controller_token, &[LIVE, HISTORY]);
    controller.result("thread/attach", json!({"thread_id":thread}));
    controller.reject(
        "turn/start",
        json!({"thread_id":thread,"text":"must not settle another actor's retained process"}),
    );
    assert_eq!(
        owner.result("background/list", json!({"thread_id":thread}))["processes"][0]["run_id"],
        run
    );
    assert!(alive(&pid), "rejected caller must not stop owner process");
    let closed = owner.result(
        "background/close",
        json!({"thread_id":thread,"process_id":process_id}),
    );
    let settlements = closed["settlements"].as_array().unwrap();
    assert_eq!(settlements.len(), 1);
    assert_eq!(settlements[0]["run_id"], run);
    assert_eq!(settlements[0]["outcome"], "cancelled");
    assert_eq!(settlements[0]["cleanup_confirmed"], true);
    assert_eq!(settlements[0]["recovery_hold"], false);
    assert!(!closed.to_string().contains("private-background-marker"));
    await_gone(&pid);
    assert!(!fixture.workspace.path().join("late-one").exists());
    let list = owner.result("background/list", json!({"thread_id":thread}));
    assert!(list["processes"].as_array().unwrap().is_empty());

    let (_, pid) = launch_background(
        &mut owner,
        &fixture,
        &thread,
        "Leave controlled background fixture two",
        "pid-two",
        "late-two",
    );
    drop(viewer);
    owner.result("server/shutdown", json!({}));
    drop(owner);
    server.close();
    await_gone(&pid);
    assert!(!fixture.workspace.path().join("late-two").exists());
}

#[path = "websocket_restart.rs"]
mod restart;
