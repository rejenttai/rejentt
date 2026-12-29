//! Trusted generic TCP setup; the actual payload remains blocked until owner acknowledgement.
pub(super) fn run() -> i32 {
    use rejentt_sandbox::runner_protocol::{
        encode_status, RunnerStatus, ACK_FD, ACK_FRAME, NETWORK_HANDOFF_FD, STATUS_FD,
    };
    use std::{
        fs::File,
        io::{Read, Write},
        os::{fd::FromRawFd, unix::process::CommandExt},
        process::Command,
    };
    let arguments = std::env::args_os().collect::<Vec<_>>();
    if arguments.len() < 7
        || arguments[0] != rejentt_sandbox::runner_contract::RUNNER_MOUNT_PATH
        || arguments[5] != "--"
        || arguments[6].is_empty()
    {
        return 126;
    }
    let Some(parent) = arguments[2]
        .to_str()
        .and_then(super::loopback_verify::parse_namespace)
    else {
        return 126;
    };
    let (scoped, listeners) = match arguments[3].to_str() {
        Some("scoped") => (true, false),
        Some("scoped-loopback") => (true, true),
        Some("isolated-loopback") => (false, true),
        _ => return 126,
    };
    let Some(protocols) = arguments[4]
        .to_str()
        .and_then(|value| parse_protocols(value, scoped))
    else {
        return 126;
    };
    // SAFETY: check fixed integer descriptors, no pointer arguments.
    if [STATUS_FD, ACK_FD]
        .iter()
        .any(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } < 0)
        || (scoped && unsafe { libc::fcntl(NETWORK_HANDOFF_FD, libc::F_GETFD) } < 0)
    {
        return 126;
    }
    // SAFETY: the native launcher transfers unique status and ACK descriptor ownership.
    let mut status = unsafe { File::from_raw_fd(STATUS_FD) };
    // SAFETY: ACK is a distinct transferred descriptor.
    let mut ack = unsafe { File::from_raw_fd(ACK_FD) };
    let ready = (|| -> std::io::Result<RunnerStatus> {
        super::loopback_verify::verify(parent)?;
        let route = if scoped {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
            let broker =
                rejentt_sandbox::hand_managed_connect_listener(NETWORK_HANDOFF_FD, &listener)?;
            drop(listener);
            RunnerStatus::GeneralScopedTcpApplied {
                broker,
                isolated_loopback_listeners: listeners,
            }
        } else {
            RunnerStatus::GeneralLoopbackApplied
        };
        rejentt_sandbox::install_general_tcp_scope_filter(listeners)?;
        Ok(route)
    })();
    let ready = match ready {
        Ok(ready) => ready,
        Err(error) => {
            let _ = status.write_all(&encode_status(RunnerStatus::Failed {
                errno: error.raw_os_error().unwrap_or(libc::EIO),
            }));
            return 125;
        }
    };
    if status.write_all(&encode_status(ready)).is_err() {
        return 125;
    }
    let mut frame = [0; ACK_FRAME.len()];
    if ack.read_exact(&mut frame).is_err() || &frame != ACK_FRAME {
        return 125;
    }
    drop(status);
    drop(ack);
    let mut payload = Command::new(&arguments[6]);
    payload.args(&arguments[7..]);
    if let RunnerStatus::GeneralScopedTcpApplied { broker, .. } = ready {
        let http_proxy = format!("http://127.0.0.1:{}", broker.proxy_port);
        let socks_proxy = format!("socks5h://127.0.0.1:{}", broker.proxy_port);
        for (upper, lower, value) in [
            (
                "HTTP_PROXY",
                "http_proxy",
                protocols.http_forward.then_some(http_proxy.as_str()),
            ),
            (
                "HTTPS_PROXY",
                "https_proxy",
                protocols.http_connect.then_some(http_proxy.as_str()),
            ),
            (
                "ALL_PROXY",
                "all_proxy",
                if protocols.socks5 {
                    Some(socks_proxy.as_str())
                } else if protocols.http_connect {
                    Some(http_proxy.as_str())
                } else {
                    None
                },
            ),
        ] {
            if let Some(value) = value {
                payload.env(upper, value).env(lower, value);
            } else {
                payload.env_remove(upper).env_remove(lower);
            }
        }
        payload.env("NO_PROXY", "").env("no_proxy", "");
    }
    // SAFETY: marks all nonstandard integer descriptors CLOEXEC before untrusted exec.
    if unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    } != 0
    {
        return 125;
    }
    let error = payload.exec();
    eprintln!("general sandbox payload exec failed: {error}");
    126
}

fn parse_protocols(value: &str, scoped: bool) -> Option<Protocols> {
    if !scoped {
        return value.is_empty().then_some(Protocols::default());
    }
    let mut protocols = Protocols {
        http_connect: false,
        http_forward: false,
        socks5: false,
    };
    for name in value.split(',') {
        let flag = match name {
            "connect" => &mut protocols.http_connect,
            "http" => &mut protocols.http_forward,
            "socks5" => &mut protocols.socks5,
            _ => return None,
        };
        if std::mem::replace(flag, true) {
            return None;
        }
    }
    if !protocols.http_connect && !protocols.http_forward && !protocols.socks5 {
        return None;
    }
    let canonical = [
        protocols.http_connect.then_some("connect"),
        protocols.http_forward.then_some("http"),
        protocols.socks5.then_some("socks5"),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(",");
    (canonical == value).then_some(protocols)
}

#[derive(Clone, Copy, Default)]
struct Protocols {
    http_connect: bool,
    http_forward: bool,
    socks5: bool,
}
