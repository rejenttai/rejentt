//! Shared, bounded driver for installed loopback WebSocket acceptance.
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use tungstenite::{client, client::IntoClientRequest, Error, Message, WebSocket};

pub(super) const WAIT: Duration = Duration::from_secs(15);
const FRAME_LIMIT: usize = 1024 * 1024;

pub(super) struct LocalServer {
    pub(super) child: Child,
    pub(super) stdin: Option<ChildStdin>,
    pub(super) address: SocketAddr,
    pub(super) token: String,
}

impl LocalServer {
    pub(super) fn launch(
        workspace: &Path,
        config: &Path,
        permission: &str,
        extra: &[&str],
    ) -> Self {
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

    pub(super) fn command(
        workspace: &Path,
        config: &Path,
        permission: &str,
        extra: &[&str],
    ) -> Command {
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
            .env("APPDATA", config)
            .env("LOCALAPPDATA", config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        command
    }

    pub(super) fn close(&mut self) {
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

pub(super) struct Peer {
    websocket: WebSocket<TcpStream>,
    next: u64,
    pending: Vec<Value>,
}

impl Peer {
    pub(super) fn connect(address: SocketAddr, token: &str) -> Self {
        let websocket = handshake(address, Some(token), None, "/")
            .unwrap_or_else(|_| panic!("authorized loopback handshake failed"));
        Self {
            websocket,
            next: 1,
            pending: vec![],
        }
    }

    pub(super) fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        let request = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        self.websocket
            .send(Message::Text(request.to_string().into()))
            .expect("send RPC");
        self.wait(|frame| frame["id"] == id)
    }

    pub(super) fn wait(&mut self, mut accept: impl FnMut(&Value) -> bool) -> Value {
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

    pub(super) fn result(&mut self, method: &str, params: Value) -> Value {
        let reply = self.call(method, params);
        assert_eq!(reply["jsonrpc"], "2.0");
        assert!(reply.get("error").is_none(), "{method} failed");
        reply["result"].clone()
    }

    #[cfg(unix)]
    pub(super) fn reject(&mut self, method: &str, params: Value) {
        let reply = self.call(method, params);
        assert_eq!(reply["jsonrpc"], "2.0");
        assert!(
            reply.get("error").is_some() && reply.get("result").is_none(),
            "{method} unexpectedly allowed"
        );
    }
}

pub(super) const SESSION: &str = "rejentt.session-rpc.v1";
#[cfg(unix)]
pub(super) const LIVE: &str = "rejentt.live-events.v1";
#[cfg(unix)]
pub(super) const LIVE_V2: &str = "rejentt.live-events.v2";
#[cfg(unix)]
pub(super) const APPROVAL: &str = "rejentt.approval.v1";
pub(super) const SUPERVISED: &str = "rejentt.supervised-local-session.v1";
#[cfg(unix)]
pub(super) const HISTORY: &str = "rejentt.task-history.v1";
#[cfg(unix)]
pub(super) const HISTORY_V2: &str = "rejentt.task-history.v2";

#[cfg(unix)]
pub(super) fn initialized(address: SocketAddr, token: &str, optional: &[&str]) -> Peer {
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

pub(super) fn assert_handshake_rejected(
    address: SocketAddr,
    token: Option<&str>,
    origin: Option<&str>,
    path: &str,
) {
    assert!(
        matches!(handshake(address, token, origin, path), Err(Error::Http(response)) if response.status() == 403),
        "unauthorized WebSocket upgrade accepted"
    );
}

#[cfg(unix)]
pub(super) fn valid_transport_boundary(server: &LocalServer) {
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
fn installed_websocket_owner_authentication_and_host_pipe_eof() {
    // No provider fixture is needed: choosing a built-in startup model only
    // validates its route; this test never starts a thread or model turn.
    let workspace = tempfile::tempdir().expect("temporary workspace");
    let config = tempfile::tempdir().expect("temporary private configuration");
    let mut server = LocalServer::launch(workspace.path(), config.path(), "read", &["--port", "0"]);
    assert_handshake_rejected(server.address, None, None, "/");
    assert_handshake_rejected(server.address, Some("invalid-bearer"), None, "/");
    let mut owner = Peer::connect(server.address, &server.token);
    let init = owner.result(
        "initialize",
        json!({"version":1,"required_capabilities":[SESSION,SUPERVISED]}),
    );
    assert_eq!(init["version"], 1);
    let capabilities = init["capabilities"].as_array().expect("capabilities");
    assert!(capabilities.contains(&json!(SESSION)));
    assert!(capabilities.contains(&json!(SUPERVISED)));
    server.close(); // Owner socket remains connected across host EOF.
    match owner.websocket.read() {
        Ok(Message::Close(_))
        | Err(Error::ConnectionClosed | Error::AlreadyClosed)
        | Err(Error::Protocol(tungstenite::error::ProtocolError::ResetWithoutClosingHandshake)) => {
        }
        Err(Error::Io(error))
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionAborted
            ) => {}
        _ => panic!("socket should close, not time out, when the launching owner exits"),
    }
}
