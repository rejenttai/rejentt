//! Optional, local-only WebSocket transport. Authentication resolves an
//! opaque host credential to an actor; authorization belongs to the controller.

use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tungstenite::{
    handshake::server::{ErrorResponse, Request, Response},
    protocol::{Message, WebSocketConfig},
    WebSocket,
};

const MAX_PEERS: usize = 16;
const MAX_HANDSHAKE: usize = 8 * 1024;
const MAX_INCOMING: usize = 64 * 1024;
// Existing replay/history pages allow 128 KiB plus JSON-RPC envelope.
const MAX_OUTGOING: usize = 256 * 1024;
const HANDSHAKE_TIME: Duration = Duration::from_secs(5);
const IDLE_POLL: Duration = Duration::from_millis(100);
const IO_TIME: Duration = Duration::from_secs(2);

pub(super) struct Listener(TcpListener);

impl Listener {
    pub(super) fn bind(port: u16) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        listener.set_nonblocking(true)?;
        Ok(Self(listener))
    }

    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    /// One worker per accepted connection (including pending handshakes).
    /// The owner handler uses bounded controller queues and must stop on peer
    /// I/O error. Revocation shuts down all sockets before joining workers.
    pub(super) fn serve<A, Auth, Handle>(
        self,
        shutdown: &AtomicBool,
        authenticate: Auth,
        handle: Handle,
    ) -> io::Result<()>
    where
        A: Send + 'static,
        Auth: Fn(&str) -> Option<A> + Send + Sync + 'static,
        Handle: Fn(A, Peer) + Send + Sync + 'static,
    {
        let authority = Arc::new(authenticate);
        let handler = Arc::new(handle);
        let expected_host = Arc::new(self.local_addr()?.to_string());
        let mut peers: Vec<(TcpStream, JoinHandle<()>)> = Vec::with_capacity(MAX_PEERS);
        let result = loop {
            if shutdown.load(Ordering::Acquire) {
                break Ok(());
            }
            let mut index = 0;
            while index < peers.len() {
                if peers[index].1.is_finished() {
                    let (_, worker) = peers.swap_remove(index);
                    // Peer faults are isolated. Never emit handshake/token data.
                    let _ = worker.join();
                } else {
                    index += 1;
                }
            }
            match self.0.accept() {
                Ok((socket, remote)) => {
                    if !remote.ip().is_loopback() || peers.len() == MAX_PEERS {
                        let _ = socket.shutdown(Shutdown::Both);
                        continue;
                    }
                    let peer_control = match socket.try_clone() {
                        Ok(control) => control,
                        Err(_) => continue,
                    };
                    let authority = Arc::clone(&authority);
                    let handler = Arc::clone(&handler);
                    let host = Arc::clone(&expected_host);
                    let worker = match thread::Builder::new()
                        .name("rejentt-websocket-peer".to_owned())
                        .spawn(move || {
                            if let Ok((actor, peer)) = accept(socket, &host, &*authority) {
                                handler(actor, peer);
                            }
                        }) {
                        Ok(worker) => worker,
                        Err(error) => break Err(error),
                    };
                    peers.push((peer_control, worker));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => break Err(error),
            }
        };
        for (socket, _) in &peers {
            let _ = socket.shutdown(Shutdown::Both);
        }
        for (_, worker) in peers {
            let _ = worker.join();
        }
        result
    }
}

fn reject() -> ErrorResponse {
    // A constant, deliberately uninformative failure. Neither the token nor
    // untrusted request headers/URLs are echoed in errors, logs, or replies.
    Response::builder()
        .status(403)
        .body(None)
        .expect("valid fixed rejection response")
}

fn single_header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    let mut values = request.headers().get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn credential<'a>(request: &'a Request, expected_host: &str) -> Option<&'a str> {
    // Require origin-form "/" exactly. No local browser Origin is trusted:
    // an arbitrary page must not open an ambient authenticated channel.
    if request.uri().scheme().is_some()
        || request.uri().authority().is_some()
        || request.uri().path_and_query()?.as_str() != "/"
        || request.headers().contains_key("origin")
        || single_header(request, "host")? != expected_host
    {
        return None;
    }
    let token = single_header(request, "authorization")?.strip_prefix("Bearer ")?;
    (!token.is_empty() && token.len() <= 512 && token.bytes().all(|b| b.is_ascii_graphic()))
        .then_some(token)
}

/// Socket deadlines apply to whole handshake/write operations rather than
/// just each syscall; slowly dripping bytes cannot extend a handshake lease.
struct DeadlineSocket {
    socket: TcpStream,
    handshake_remaining: Option<usize>,
    read_deadline: Instant,
    write_deadline: Instant,
    read_progress: bool,
    write_failed: bool,
}

fn time_left(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "transport deadline",
        ))
    } else {
        Ok(remaining)
    }
}

impl DeadlineSocket {
    fn handshake(socket: TcpStream) -> io::Result<Self> {
        // Accepted sockets' blocking flags vary by platform. Be explicit.
        socket.set_nonblocking(false)?;
        socket.set_nodelay(true)?;
        let deadline = Instant::now() + HANDSHAKE_TIME;
        Ok(Self {
            socket,
            handshake_remaining: Some(MAX_HANDSHAKE),
            read_deadline: deadline,
            write_deadline: deadline,
            read_progress: false,
            write_failed: false,
        })
    }

    fn begin_read(&mut self) {
        self.handshake_remaining = None;
        self.read_progress = false;
        self.read_deadline = Instant::now() + IDLE_POLL;
        self.begin_write();
    }

    fn begin_write(&mut self) {
        self.write_failed = false;
        self.write_deadline = Instant::now() + IO_TIME;
    }
}

impl Read for DeadlineSocket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let available = self
            .handshake_remaining
            .unwrap_or(buffer.len())
            .min(buffer.len());
        if available == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "handshake too large",
            ));
        }
        self.socket
            .set_read_timeout(Some(time_left(self.read_deadline)?))?;
        let bytes = self.socket.read(&mut buffer[..available])?;
        if let Some(remaining) = self.handshake_remaining.as_mut() {
            *remaining -= bytes;
        } else if !self.read_progress && bytes > 0 {
            // Idle polling permits an owner loop to service outgoing events.
            // Once data starts arriving, a bounded interval permits a frame
            // split over several reads without unlimited slow-peer retries.
            self.read_progress = true;
            self.read_deadline = Instant::now() + IO_TIME;
        }
        Ok(bytes)
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let result = time_left(self.write_deadline)
            .and_then(|timeout| self.socket.set_write_timeout(Some(timeout)))
            .and_then(|()| self.socket.write(bytes));
        self.write_failed |= result.is_err();
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        let result = self.socket.flush();
        self.write_failed |= result.is_err();
        result
    }
}

fn accept<A>(
    socket: TcpStream,
    expected_host: &str,
    authenticate: &impl Fn(&str) -> Option<A>,
) -> io::Result<(A, Peer)> {
    let mut actor = None;
    #[expect(
        clippy::result_large_err,
        reason = "RFC6455 library requires the owned HTTP error response in its callback ABI"
    )]
    let check = |request: &Request, response: Response| {
        actor = credential(request, expected_host).and_then(authenticate);
        if actor.is_some() {
            Ok(response)
        } else {
            Err(reject())
        }
    };
    let config = WebSocketConfig::default()
        .read_buffer_size(8 * 1024)
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_OUTGOING + 4096)
        .max_message_size(Some(MAX_INCOMING))
        .max_frame_size(Some(MAX_INCOMING));
    let mut socket = tungstenite::accept_hdr_with_config(
        DeadlineSocket::handshake(socket)?,
        check,
        Some(config),
    )
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "websocket handshake refused",
        )
    })?;
    socket.get_mut().begin_read();
    Ok((
        actor.ok_or_else(|| io::Error::other("websocket authentication missing"))?,
        Peer(socket),
    ))
}

pub(super) enum ReadEvent {
    Text(Vec<u8>),
    Idle,
    Closed,
}

pub(super) struct Peer(WebSocket<DeadlineSocket>);
impl Peer {
    pub(super) fn read(&mut self) -> io::Result<ReadEvent> {
        self.0.get_mut().begin_read();
        use tungstenite::Error;
        match self.0.read() {
            Ok(Message::Text(value)) => Ok(ReadEvent::Text(value.as_bytes().to_vec())),
            Ok(Message::Ping(_) | Message::Pong(_)) => {
                // tungstenite owns RFC6455 control handling. Flush any
                // automatically queued pong with the same bounded write.
                self.0
                    .flush()
                    .map_err(|_| io::Error::other("websocket control refused"))?;
                Ok(ReadEvent::Idle)
            }
            Ok(Message::Close(_)) | Err(Error::ConnectionClosed | Error::AlreadyClosed) => {
                Ok(ReadEvent::Closed)
            }
            Err(Error::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && !self.0.get_ref().read_progress
                    && !self.0.get_ref().write_failed =>
            {
                Ok(ReadEvent::Idle)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "websocket input refused",
            )),
        }
    }

    pub(super) fn send(&mut self, message: &str) -> io::Result<()> {
        if message.len() > MAX_OUTGOING {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "websocket output too large",
            ));
        }
        self.0.get_mut().begin_write();
        // On partial write/timeout the caller must close; do not retry an
        // ambiguous buffered response or fill an unbounded queue.
        self.0
            .send(Message::Text(message.into()))
            .map_err(|_| io::Error::other("websocket output refused"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct TestServer {
        addr: SocketAddr,
        shutdown: Arc<AtomicBool>,
        worker: Option<JoinHandle<io::Result<()>>>,
        admitted: Arc<AtomicUsize>,
        messages: Arc<AtomicUsize>,
    }

    impl TestServer {
        fn start() -> Self {
            let listener = Listener::bind(0).unwrap();
            let addr = listener.local_addr().unwrap();
            assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
            let shutdown = Arc::new(AtomicBool::new(false));
            let admitted = Arc::new(AtomicUsize::new(0));
            let messages = Arc::new(AtomicUsize::new(0));
            let stop = Arc::clone(&shutdown);
            let arrivals = Arc::clone(&admitted);
            let texts = Arc::clone(&messages);
            let worker = thread::spawn(move || {
                listener.serve(
                    &stop,
                    |token| (token == "fixture-token").then_some(7u8),
                    move |actor, mut peer| {
                        assert_eq!(actor, 7);
                        arrivals.fetch_add(1, Ordering::Relaxed);
                        loop {
                            match peer.read() {
                                Ok(ReadEvent::Text(bytes)) => {
                                    texts.fetch_add(1, Ordering::Relaxed);
                                    if peer.send(std::str::from_utf8(&bytes).unwrap()).is_err() {
                                        break;
                                    }
                                }
                                Ok(ReadEvent::Idle) => continue,
                                Ok(ReadEvent::Closed) | Err(_) => break,
                            }
                        }
                    },
                )
            });
            Self {
                addr,
                shutdown,
                worker: Some(worker),
                admitted,
                messages,
            }
        }

        fn raw(&self) -> TcpStream {
            let socket = TcpStream::connect(self.addr).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
        }

        fn request(&self, target: &str, host: &str, headers: &str) -> String {
            format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{headers}\r\n")
        }

        fn reject(&self, target: &str, host: &str, headers: &str) {
            let mut socket = self.raw();
            socket
                .write_all(self.request(target, host, headers).as_bytes())
                .unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            assert!(
                response.starts_with("HTTP/1.1 403"),
                "unexpected handshake status"
            );
            assert!(!response.contains("fixture-token"));
        }

        fn client(&self) -> WebSocket<TcpStream> {
            use tungstenite::client::IntoClientRequest;
            let mut request = format!("ws://{}/", self.addr)
                .into_client_request()
                .unwrap();
            request
                .headers_mut()
                .insert("authorization", "Bearer fixture-token".parse().unwrap());
            tungstenite::client(request, self.raw()).unwrap().0
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            if let Some(worker) = self.worker.take() {
                worker.join().unwrap().unwrap();
            }
        }
    }

    #[test]
    fn rejects_untrusted_handshake_before_handler_and_accepts_authenticated_text() {
        let server = TestServer::start();
        let host = server.addr.to_string();
        let auth = "Authorization: Bearer fixture-token\r\n";
        server.reject("/", &host, "");
        server.reject("/", &host, "Authorization: Bearer wrong\r\n");
        server.reject(
            "/",
            &host,
            &format!("{auth}Authorization: Bearer other\r\n"),
        );
        server.reject("/", &host, &format!("{auth}Host: {host}\r\n"));
        server.reject("/", &host, &format!("{auth}Origin: null\r\n"));
        server.reject("/", &host, &format!("{auth}Origin: http://{host}\r\n"));
        server.reject("/?token=fixture-token", &host, auth);
        server.reject(&format!("http://{host}/"), &host, auth);
        server.reject("/", "localhost", auth);
        server.reject("/", "attacker.example", auth);
        assert_eq!(server.admitted.load(Ordering::Relaxed), 0);
        let mut client = server.client();
        client.send(Message::Text("request".into())).unwrap();
        assert_eq!(
            client.read().unwrap().into_text().unwrap().as_str(),
            "request"
        );
        assert_eq!(server.admitted.load(Ordering::Relaxed), 1);
        assert_eq!(server.messages.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn inbound_message_limit_and_binary_rejection_do_not_dispatch() {
        let server = TestServer::start();
        for message in [
            Message::Text("a".repeat(MAX_INCOMING + 1).into()),
            Message::Binary(vec![1, 2, 3].into()),
        ] {
            let mut client = server.client();
            client.send(message).unwrap();
            assert!(client.read().is_err());
        }
        assert_eq!(server.admitted.load(Ordering::Relaxed), 2);
        assert_eq!(server.messages.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn unauthenticated_handshakes_count_against_peer_ceiling_and_shutdown_interrupts() {
        let server = TestServer::start();
        let mut pending = Vec::new();
        for _ in 0..MAX_PEERS {
            let mut socket = server.raw();
            socket.write_all(b"GET / HTTP/1.1\r\n").unwrap();
            pending.push(socket);
        }
        thread::sleep(Duration::from_millis(150));
        let mut excess = server.raw();
        let mut byte = [0];
        match excess.read(&mut byte) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("connection ceiling not enforced: {other:?}"),
        }
        assert_eq!(server.admitted.load(Ordering::Relaxed), 0);
        let start = Instant::now();
        drop(server);
        assert!(start.elapsed() < HANDSHAKE_TIME);
        drop(pending);
    }

    #[test]
    fn incomplete_handshake_never_extends_absolute_deadline() {
        let server = TestServer::start();
        let mut socket = server.raw();
        socket
            .set_read_timeout(Some(HANDSHAKE_TIME + Duration::from_secs(2)))
            .unwrap();
        let started = Instant::now();
        socket.write_all(b"GET / HTTP/1.1\r\n").unwrap();
        thread::sleep(HANDSHAKE_TIME - Duration::from_secs(1));
        socket.write_all(b"X-Drip: partial").unwrap();
        let mut byte = [0];
        match socket.read(&mut byte) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("slow handshake not closed: {other:?}"),
        }
        assert!(started.elapsed() < HANDSHAKE_TIME + Duration::from_secs(2));
        assert_eq!(server.admitted.load(Ordering::Relaxed), 0);
    }
}
