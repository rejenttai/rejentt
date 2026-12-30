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
    if arguments.len() < 6
        || arguments[0] != rejentt_sandbox::runner_contract::RUNNER_MOUNT_PATH
        || arguments[4] != "--"
        || arguments[5].is_empty()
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
            RunnerStatus::GeneralScopedConnectApplied {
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
    let mut payload = Command::new(&arguments[5]);
    payload.args(&arguments[6..]);
    if let RunnerStatus::GeneralScopedConnectApplied { broker, .. } = ready {
        let proxy = format!("http://127.0.0.1:{}", broker.proxy_port);
        for key in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            payload.env(key, &proxy);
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
