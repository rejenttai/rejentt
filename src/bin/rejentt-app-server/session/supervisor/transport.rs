//! Local host bootstrap, bounded peer pumps and orderly shutdown.
use super::*;

#[cfg(target_os = "macos")]
#[path = "macos_pipe.rs"]
mod macos_pipe;

fn private_bootstrap_pipes() -> io::Result<()> {
    #[cfg(unix)]
    let ok = {
        use std::os::{
            fd::AsFd,
            unix::fs::{FileTypeExt, MetadataExt},
        };
        let is_pipe = |fd: std::os::fd::BorrowedFd<'_>| -> io::Result<bool> {
            let meta = std::fs::File::from(fd.try_clone_to_owned()?).metadata()?;
            // SAFETY: geteuid takes no pointers or mutable input.
            if !meta.file_type().is_fifo() || meta.uid() != unsafe { libc::geteuid() } {
                return Ok(false);
            }
            #[cfg(target_os = "macos")]
            let private = macos_pipe::is_anonymous_pipe(fd);
            #[cfg(not(target_os = "macos"))]
            let private = meta.mode() & 0o077 == 0;
            Ok(private)
        };
        is_pipe(io::stdin().as_fd())? && is_pipe(io::stdout().as_fd())?
    };
    #[cfg(windows)]
    let ok = {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
        // SAFETY: both standard handle owners are held during the query.
        unsafe {
            GetFileType(io::stdin().as_raw_handle()) == FILE_TYPE_PIPE
                && GetFileType(io::stdout().as_raw_handle()) == FILE_TYPE_PIPE
        }
    };
    #[cfg(not(any(unix, windows)))]
    let ok = false;
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(
            "local host bootstrap requires inherited pipes",
        ))
    }
}

fn peer_loop(
    actor: Uuid,
    mut socket: websocket::Peer,
    authority: &Authority,
    lifetime: &HostLifetime,
    input: &mpsc::SyncSender<Incoming>,
) {
    let peer = Uuid::new_v4();
    let connection = lifetime.connection();
    let (out, queue) = mpsc::sync_channel(PEER_QUEUE);
    if input
        .try_send(Incoming::Peer(PeerMessage::Connected {
            peer,
            actor,
            out,
            connection: connection.clone(),
        }))
        .is_err()
    {
        return;
    }
    'client: loop {
        if !connection.live() || authority.get(actor).is_none() {
            break;
        }
        // Bound bursts so a busy output stream cannot starve input or close.
        for _ in 0..PEER_QUEUE {
            match queue.try_recv() {
                Ok(value) => {
                    if !connection.live()
                        || authority.get(actor).is_none()
                        || socket.send(&value.to_string()).is_err()
                    {
                        break 'client;
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break 'client,
            }
        }
        let msg = match socket.read() {
            Ok(websocket::ReadEvent::Text(data)) => match rpc::parse(&data) {
                Ok(request) => PeerMessage::Request { peer, request },
                Err(fault) => PeerMessage::Invalid { peer, fault },
            },
            Ok(websocket::ReadEvent::Idle) => continue,
            _ => break,
        };
        if input.try_send(Incoming::Peer(msg)).is_err() {
            break;
        }
    }
    connection.revoke(); // cancellation precedes even a full controller queue.
    let _ = input.try_send(Incoming::Peer(PeerMessage::Closed { peer }));
}

pub(crate) fn serve(args: &[OsString]) -> io::Result<()> {
    use std::io::Read;
    private_bootstrap_pipes()?;
    let mut port = None;
    let mut host_args = vec![];
    for pair in args.chunks(2) {
        if pair.len() == 2 && pair[0] == "--port" {
            let number = pair[1]
                .to_str()
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| io::Error::other("invalid port"))?;
            if port.replace(number).is_some() {
                return Err(io::Error::other("duplicate port"));
            }
        } else {
            host_args.extend_from_slice(pair)
        }
    }
    let host = Host::from_args(&host_args)?;
    let listener = websocket::Listener::bind(port.unwrap_or(0))?;
    let addr = listener.local_addr()?;
    let (authority, owner, token) = Authority::new()?;
    let (input, rx) = mpsc::sync_channel(MAILBOX);
    let stop = Arc::new(AtomicBool::new(false));
    let life = HostLifetime::new(Arc::clone(&stop));
    let watch = life.clone();
    let input_shutdown = input.clone();
    // Closing the launching host's inherited pipe always revokes the service.
    thread::Builder::new()
        .name("rejentt-owner-lifetime".into())
        .spawn(move || {
            let mut byte = [0; 1];
            loop {
                match io::stdin().read(&mut byte) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    _ => break,
                }
            }
            watch.revoke();
            let _ = input_shutdown.try_send(Incoming::Closed);
        })?;
    crate::wire::write_reply(
        &mut io::stdout().lock(),
        &json!({"url":format!("ws://{addr}/"),"owner_id":owner,"owner_token":token}),
    )?;
    let listener_stop = Arc::clone(&stop);
    let auth = authority.clone();
    let auth_peer = authority.clone();
    let send = input.clone();
    let listen_life = life.clone();
    let peer_life = life.clone();
    let acceptor = thread::Builder::new()
        .name("rejentt-owner-listener".into())
        .spawn(move || {
            let result = listener.serve(
                &listener_stop,
                move |token| auth.authenticate(token),
                move |actor, socket| peer_loop(actor, socket, &auth_peer, &peer_life, &send),
            );
            listen_life.revoke();
            result
        })?;
    let mut service = Service::new(host, authority, life.clone());
    let mut closing = false;
    let mut failure = None;
    loop {
        service.prune();
        if stop.load(Ordering::Acquire) || service.stopping {
            if !closing {
                service.begin_shutdown();
                closing = true;
            }
            if !service.workers_running() {
                break;
            }
        }
        let msg = match rx.recv_timeout(Duration::from_millis(25)) {
            Ok(msg) => msg,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if service.sessions.values().any(|m| {
                    m.session
                        .active
                        .as_ref()
                        .is_some_and(worker::Active::finished)
                }) {
                    match rx.try_recv() {
                        Ok(msg) => msg,
                        Err(_) => {
                            failure =
                                Some(io::Error::other("session worker lost without settlement"));
                            break;
                        }
                    }
                } else {
                    continue;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        if stop.load(Ordering::Acquire) && !closing {
            service.begin_shutdown();
            closing = true;
        }
        match msg {
            Incoming::Peer(PeerMessage::Connected {
                peer,
                actor,
                out,
                connection,
            }) if !closing && service.authority.get(actor).is_some() => {
                service.peers.insert(
                    peer,
                    Peer {
                        actor,
                        out,
                        connection,
                        caps: Capabilities::default(),
                        attached: None,
                        cursors: Default::default(),
                    },
                );
            }
            Incoming::Peer(PeerMessage::Request { peer, request }) if !closing => {
                let result = request
                    .command
                    .and_then(|cmd| service.request(peer, cmd, &input));
                service.output(peer, rpc::reply(request.id, result));
            }
            Incoming::Peer(PeerMessage::Invalid { peer, fault }) if !closing => {
                service.output(peer, rpc::reply(Value::Null, Err(fault)))
            }
            Incoming::Peer(PeerMessage::Closed { peer }) => service.disconnect(peer),
            Incoming::Worker(id, msg) => {
                if let Err(e) = service.worker(id, msg) {
                    failure = Some(e);
                    service.begin_shutdown()
                }
            }
            Incoming::Closed => service.begin_shutdown(),
            _ => {}
        }
    }
    // Closing output senders lets peers flush previously accepted replies
    // before the listener forcibly shuts down their sockets. Bounded wait.
    let peers = std::mem::take(&mut service.peers);
    let guards: Vec<_> = peers.into_values().map(|p| p.connection).collect();
    let until = Instant::now() + Duration::from_millis(350);
    while !stop.load(Ordering::Acquire)
        && guards.iter().any(Connection::live)
        && Instant::now() < until
    {
        thread::sleep(Duration::from_millis(5))
    }
    life.revoke();
    for guard in guards {
        guard.revoke()
    }
    let cleanup = service.finish();
    let listener_result = acceptor
        .join()
        .map_err(|_| io::Error::other("local listener failed"))?;
    if let Some(problem) = failure {
        return Err(problem);
    }
    cleanup.and(listener_result)
}
