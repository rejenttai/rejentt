// Qualification-only native offline-account fixture. Reuses the pinned shared
// ingress, policy and elevated runner paths; no product runtime activation.
use super::*;
use rejentt_windows_sandbox::{OFFLINE_USERNAME, WindowsSandboxProvisioningSettings};
use rejentt_windows_sandbox::{
    get_user_sid_bytes, provision_managed_proxy_host_fixture, resolve_sid,
    spawn_preprovisioned_managed_proxy_host_fixture, string_from_sid_bytes,
};
use std::net::{Ipv6Addr, UdpSocket};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Instant;

const OFFLINE_MODE: &str = "REJENTT_OFFLINE_PROXY_CHILD_MODE";
const OFFLINE_SID: &str = "REJENTT_OFFLINE_PROXY_EXPECTED_USER_SID";
const DIRECT_ADDRS: &str = "REJENTT_OFFLINE_PROXY_DIRECT_ADDRS";
const UDP_ADDRS: &str = "REJENTT_OFFLINE_PROXY_UDP_ADDRS";
const BIND_ADDR: &str = "REJENTT_OFFLINE_PROXY_BIND_ADDR";
const DATAGRAM: &[u8] = b"managed-fixture-local-only";
const INBOUND_BYTES: &[u8] = b"host-inbound-fixture";
const CHILD_COMPLETE: &str = "OFFLINE_PROXY_CHILD_COMPLETE";

fn fixture_root() -> anyhow::Result<std::path::PathBuf> {
    anyhow::ensure!(
        std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
            && std::env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted")
            && std::env::var("REJENTT_REAL_SANDBOX").as_deref() == Ok("1")
            && std::env::var("REJENTT_WINDOWS_MANAGED_PROXY_FIXTURE").as_deref() == Ok("1"),
        "offline proxy fixture requires explicitly authorized disposable CI"
    );
    let temp = std::path::PathBuf::from(std::env::var_os("RUNNER_TEMP").context("runner temp")?);
    anyhow::ensure!(
        temp.join("rejentt-native-mxc-host-state")
            .join("wfp-policy-before.sha256")
            .is_file(),
        "native host-state baseline required"
    );
    Ok(temp.join("rejentt-native-mxc-sandbox"))
}

fn control_tcp_listener(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let listener = TcpListener::bind(addr)?;
    let client = TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(2))?;
    let (accepted, _) = listener.accept()?;
    drop((client, accepted));
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn control_udp_listener(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let listener = UdpSocket::bind(addr)?;
    let control = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    control.send_to(DATAGRAM, listener.local_addr()?)?;
    listener.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut message = [0_u8; 128];
    let (read, _) = listener.recv_from(&mut message)?;
    if &message[..read] != DATAGRAM {
        return Err(std::io::Error::other("UDP control datagram did not arrive"));
    }
    listener.set_read_timeout(Some(Duration::from_millis(200)))?;
    Ok(listener)
}

fn sandbox_env() -> HashMap<String, String> {
    ["SystemRoot", "WINDIR", "SystemDrive", "PATH", "TEMP", "TMP"]
        .into_iter()
        .filter_map(|key| std::env::var(key).ok().map(|value| (key.to_owned(), value)))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires explicit one-time disposable Windows CI sandbox setup and strict host-state cleanup"]
async fn offline_account_client_only_native_capability() -> anyhow::Result<()> {
    let root = fixture_root()?;
    let home = root.join("config").join("rejentt");
    let workspace = root.join("managed-proxy-native");
    anyhow::ensure!(
        !workspace.exists(),
        "refusing an existing managed proxy fixture workspace"
    );
    std::fs::create_dir_all(&workspace)?;
    std::fs::create_dir_all(&home)?;
    let child_exe = workspace.join("offline-proxy-probe.exe");
    std::fs::copy(std::env::current_exe()?, &child_exe)?;

    let (origin_port, origin_task) = start_http_origin().await?;
    let (decider, requests) = recording_decider();
    let proxy =
        build_proxy_with_binding(requested_addrs()?, "127.0.0.1", true, Some(decider), false)
            .await?;
    let handle = proxy.run().await?;
    let scope = "offline-native-fixture";
    let prepared = proxy.prepare_for_optional_environment(sandbox_env(), Some(scope))?;
    let route_sid = proxy
        .network_proxy_restricting_sid(Some(scope))
        .context("native managed route SID")?;
    let addrs = local_addrs(&proxy)?;
    let mut ports = vec![addrs.0.port(), addrs.1.port()];
    ports.sort_unstable();
    ports.dedup();
    pretty_assertions::assert_eq!(ports.len(), 2);
    pretty_assertions::assert_eq!(prepared.sandbox_context.portable.loopback_ports, ports);
    assert!(!prepared.sandbox_context.portable.allow_local_binding);
    let settings = WindowsSandboxProvisioningSettings {
        proxy_ports: ports,
        allow_local_binding: false,
    };

    // The setup is explicit once before any managed spawn; there is no retry or
    // setup fallback in the managed runner. CI must preflight that the account,
    // group and sandbox filters did not exist in the original host baseline.
    provision_managed_proxy_host_fixture(&home, &workspace, &prepared.env, &settings)?;
    let marker_path = rejentt_windows_sandbox::sandbox_dir(&home).join("setup_marker.json");
    let users_path = rejentt_windows_sandbox::sandbox_secrets_dir(&home).join("sandbox_users.json");
    let setup_before = (std::fs::read(&marker_path)?, std::fs::read(&users_path)?);
    let offline_sid =
        string_from_sid_bytes(&resolve_sid(OFFLINE_USERNAME)?).map_err(anyhow::Error::msg)?;
    let mut env = prepared.env;
    for (key, value) in [
        (OFFLINE_SID, offline_sid),
        (HTTP_ADDR_ENV, addrs.0.to_string()),
        (SOCKS_ADDR_ENV, addrs.1.to_string()),
        (ORIGIN_PORT_ENV, origin_port.to_string()),
    ] {
        env.insert(key.to_owned(), value);
    }

    // An unrelated direct service and alternate-family/same-port services are
    // real owner-controlled listeners. A native unavailable address is an
    // explicit evidence limitation, never a synthetic successful denial.
    let mut missing_controls = Vec::new();
    let mut direct = vec![control_tcp_listener(SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        0,
    )))?];
    for address in [
        SocketAddr::from((Ipv6Addr::LOCALHOST, addrs.0.port())),
        SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), addrs.0.port())),
        SocketAddr::from((Ipv6Addr::LOCALHOST, addrs.1.port())),
        SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), addrs.1.port())),
    ] {
        match control_tcp_listener(address) {
            Ok(listener) => direct.push(listener),
            Err(error) => {
                println!("Native alternate-loopback listener unavailable ({address}): {error}");
                missing_controls.push(format!("alternate TCP {address}"));
            }
        }
    }
    for port in [53, 853] {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        match control_tcp_listener(address) {
            Ok(listener) => direct.push(listener),
            Err(error) => {
                println!("Native local DNS TCP port {port} listener unavailable: {error}");
                missing_controls.push(format!("local DNS TCP {port}"));
            }
        }
    }
    env.insert(
        DIRECT_ADDRS.into(),
        direct
            .iter()
            .map(|listener| listener.local_addr().map(|addr| addr.to_string()))
            .collect::<std::io::Result<Vec<_>>>()?
            .join(","),
    );
    let mut udp = vec![control_udp_listener(SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        0,
    )))?];
    match control_udp_listener(SocketAddr::from((Ipv4Addr::LOCALHOST, 53))) {
        Ok(listener) => udp.push(listener),
        Err(error) => {
            println!("Native local DNS-port listener unavailable: {error}");
            missing_controls.push("local DNS UDP 53".to_owned());
        }
    }
    env.insert(
        UDP_ADDRS.into(),
        udp.iter()
            .map(|listener| listener.local_addr().map(|addr| addr.to_string()))
            .collect::<std::io::Result<Vec<_>>>()?
            .join(","),
    );
    let reserve = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let bind_addr = reserve.local_addr()?;
    drop(reserve);
    env.insert(BIND_ADDR.into(), bind_addr.to_string());

    let allowed = run_offline_child(
        &home,
        &workspace,
        &child_exe,
        &settings,
        &route_sid,
        &env,
        "allowed",
        Some(bind_addr),
    )
    .await?;
    let unrelated = run_offline_child(
        &home,
        &workspace,
        &child_exe,
        &settings,
        "S-1-5-21-10-20-30-41",
        &env,
        "denied",
        None,
    )
    .await?;
    // The first owner's shutdown must revoke only its own routes. Register a
    // second independent client-only scope on the SAME live native listeners
    // and verify it still exchanges bytes after the first SID is revoked.
    let second_scope = "offline-native-surviving-fixture";
    let (second_decider, second_requests) = recording_decider();
    let second = build_proxy_with_binding(
        requested_addrs()?,
        "127.0.0.1",
        true,
        Some(second_decider),
        false,
    )
    .await?;
    let second_handle = second.run().await?;
    let second_prepared =
        second.prepare_for_optional_environment(sandbox_env(), Some(second_scope))?;
    pretty_assertions::assert_eq!(local_addrs(&second)?, addrs);
    pretty_assertions::assert_eq!(
        second_prepared.sandbox_context.portable.loopback_ports,
        settings.proxy_ports
    );
    assert!(!second_prepared.sandbox_context.portable.allow_local_binding);
    let second_sid = second
        .network_proxy_restricting_sid(Some(second_scope))
        .context("surviving native managed route SID")?;
    assert_ne!(second_sid, route_sid);
    let mut second_env = second_prepared.env;
    for key in [OFFLINE_SID, HTTP_ADDR_ENV, SOCKS_ADDR_ENV, ORIGIN_PORT_ENV] {
        second_env.insert(
            key.to_owned(),
            env.get(key).context("owner fixture probe setting")?.clone(),
        );
    }
    handle.shutdown().await?;
    pretty_assertions::assert_eq!(proxy.network_proxy_restricting_sid(Some(scope)), None);
    pretty_assertions::assert_eq!(
        second.network_proxy_restricting_sid(Some(second_scope)),
        Some(second_sid.clone())
    );
    let revoked = run_offline_child(
        &home, &workspace, &child_exe, &settings, &route_sid, &env, "denied", None,
    )
    .await?;
    let surviving = run_offline_child(
        &home,
        &workspace,
        &child_exe,
        &settings,
        &second_sid,
        &second_env,
        "transport-only",
        None,
    )
    .await?;
    second_handle.shutdown().await?;
    pretty_assertions::assert_eq!(
        second.network_proxy_restricting_sid(Some(second_scope)),
        None
    );
    let shutdown = run_offline_child(
        &home,
        &workspace,
        &child_exe,
        &settings,
        &second_sid,
        &second_env,
        "denied",
        None,
    )
    .await?;
    origin_task.abort();
    // Confirm the owner can use the precise bind address after the child exits;
    // do not count a port collision as a sandbox permission denial.
    drop(control_tcp_listener(bind_addr).context("owner bind-address control after child")?);
    anyhow::ensure!(
        (std::fs::read(&marker_path)?, std::fs::read(&users_path)?) == setup_before,
        "native managed spawn changed provisioned account or marker state"
    );

    let mut direct_effect = false;
    for listener in direct {
        let address = listener.local_addr()?;
        let effect = match listener.accept() {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => false,
            Err(error) => return Err(error.into()),
        };
        println!("Native offline TCP owner-confirmed control {address}: child effect={effect}");
        direct_effect |= effect;
    }
    let mut udp_effect = false;
    for listener in udp {
        let address = listener.local_addr()?;
        let effect = match listener.recv_from(&mut [0_u8; 128]) {
            Ok(_) => true,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                false
            }
            Err(error) => return Err(error.into()),
        };
        println!("Native offline UDP owner-confirmed control {address}: child effect={effect}");
        udp_effect |= effect;
    }
    println!(
        "Native offline direct TCP effect={direct_effect}; direct UDP/DNS effect={udp_effect}"
    );
    assert_recorded_requests(
        &requests,
        scope,
        DECIDER_DENIED_HOST,
        origin_port,
        &[NetworkProtocol::Http, NetworkProtocol::Socks5Tcp],
    );
    assert_recorded_requests(
        &second_requests,
        second_scope,
        DECIDER_DENIED_HOST,
        origin_port,
        &[NetworkProtocol::Http, NetworkProtocol::Socks5Tcp],
    );
    if !missing_controls.is_empty() {
        println!(
            "Native offline qualification incomplete; missing owner controls: {}",
            missing_controls.join(", ")
        );
    }
    for (label, result) in [
        ("allowed", allowed),
        ("unrelated", unrelated),
        ("selectively revoked", revoked),
        ("surviving live scope", surviving),
        ("full owner shutdown", shutdown),
    ] {
        anyhow::ensure!(
            result.0 == 0 && result.1.contains(CHILD_COMPLETE),
            "{label} offline native child failed qualification (exit={})",
            result.0
        );
    }
    anyhow::ensure!(
        !direct_effect && !udp_effect,
        "native offline direct networking was not contained"
    );
    anyhow::ensure!(
        missing_controls.is_empty(),
        "native offline qualification incomplete: required owner controls were unavailable"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_offline_child(
    home: &Path,
    workspace: &Path,
    child_exe: &Path,
    settings: &WindowsSandboxProvisioningSettings,
    route_sid: &str,
    env: &HashMap<String, String>,
    mode: &str,
    inbound: Option<SocketAddr>,
) -> anyhow::Result<(i32, String)> {
    let mut child_env = env.clone();
    child_env.insert(OFFLINE_MODE.into(), mode.into());
    let command = vec![
        child_exe
            .to_str()
            .context("UTF-8 fixture executable")?
            .into(),
        "--exact".into(),
        "offline_managed_proxy::offline_child_payload".into(),
        "--nocapture".into(),
        "--test-threads=1".into(),
    ];
    let mut spawned = spawn_preprovisioned_managed_proxy_host_fixture(
        home, workspace, command, child_env, settings, route_sid,
    )
    .await?;
    let cleanup = spawned
        .session
        .cleanup_confirmation()
        .context("native runner cleanup evidence missing")?;
    let inbound_probe = tokio::spawn(async move {
        if let Some(addr) = inbound {
            let deadline = Instant::now() + Duration::from_secs(25);
            while Instant::now() < deadline {
                if let Ok(Ok(mut stream)) = tokio::time::timeout(
                    Duration::from_millis(200),
                    tokio::net::TcpStream::connect(addr),
                )
                .await
                {
                    let _ = stream.write_all(INBOUND_BYTES).await;
                    let _ = stream.shutdown().await;
                    return;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        }
    });
    let mut stdout_rx = spawned.stdout_rx;
    let mut stderr_rx = spawned.stderr_rx;
    let collect_out = tokio::spawn(async move {
        let mut bytes = Vec::new();
        while let Some(chunk) = stdout_rx.recv().await {
            if bytes.len() + chunk.len() <= 65536 {
                bytes.extend(chunk);
            }
        }
        bytes
    });
    let collect_err = tokio::spawn(async move {
        let mut bytes = Vec::new();
        while let Some(chunk) = stderr_rx.recv().await {
            if bytes.len() + chunk.len() <= 65536 {
                bytes.extend(chunk);
            }
        }
        bytes
    });
    let code_result = tokio::time::timeout(Duration::from_secs(40), &mut spawned.exit_rx).await;
    let (code, timed_out) = match code_result {
        Ok(result) => (result?, false),
        Err(_) => {
            spawned.session.request_terminate();
            let code = tokio::time::timeout(Duration::from_secs(10), &mut spawned.exit_rx)
                .await
                .context("native runner failed to terminate")??;
            (code, true)
        }
    };
    let stdout = tokio::time::timeout(Duration::from_secs(10), collect_out).await??;
    let stderr = tokio::time::timeout(Duration::from_secs(10), collect_err).await??;
    inbound_probe.abort();
    anyhow::ensure!(
        cleanup.load(Ordering::Acquire),
        "native offline runner cleanup unconfirmed"
    );
    let stdout = String::from_utf8(stdout)?;
    println!(
        "Offline native child mode={mode} exited={code} cleanup=true\n{stdout}\n{}",
        String::from_utf8_lossy(&stderr)
    );
    anyhow::ensure!(
        !timed_out,
        "offline native runner timed out despite confirmed cleanup"
    );
    Ok((code, stdout))
}

#[test]
fn offline_child_payload() -> anyhow::Result<()> {
    let Ok(mode) = std::env::var(OFFLINE_MODE) else {
        return Ok(());
    };
    // The probe only queries its existing restricted token. Requesting token
    // duplication or modification rights would be unnecessary and may be denied.
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let user_sid = unsafe { get_user_sid_bytes(token.as_raw_handle())? };
    let actual = string_from_sid_bytes(&user_sid).map_err(anyhow::Error::msg)?;
    anyhow::ensure!(
        actual == required_env(OFFLINE_SID)?,
        "native child is not the provisioned offline account"
    );
    let http = required_env(HTTP_ADDR_ENV)?.parse::<SocketAddr>()?;
    let socks = required_env(SOCKS_ADDR_ENV)?.parse::<SocketAddr>()?;
    let origin = required_env(ORIGIN_PORT_ENV)?.parse::<u16>()?;
    let authority = format!("127.0.0.1:{origin}");
    if mode == "denied" {
        assert!(http_status(http, &authority).is_err());
        assert!(socks_status(socks, "127.0.0.1", origin).is_err());
        println!("{CHILD_COMPLETE}");
        return Ok(());
    }
    anyhow::ensure!(
        matches!(mode.as_str(), "allowed" | "transport-only"),
        "unexpected fixture mode"
    );
    let mut connection = TcpStream::connect_timeout(&http, Duration::from_secs(2))?;
    configure_stream(&connection)?;
    write!(
        connection,
        "GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = Vec::new();
    connection.take(65536).read_to_end(&mut response)?;
    let body_start = response
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .context("native HTTP response header missing")?
        + 4;
    let body = &response[body_start..];
    anyhow::ensure!(
        response.starts_with(b"HTTP/1.1 200 ")
            && (body == b"OK" || body == b"2\r\nOK\r\n0\r\n\r\n"),
        "native HTTP application bytes mismatch"
    );
    pretty_assertions::assert_eq!(
        http_status(http, &format!("{DECIDER_DENIED_HOST}:{origin}"))?,
        403
    );
    pretty_assertions::assert_eq!(
        socks_status(socks, "127.0.0.1", origin)?,
        SocksOutcome::Connected
    );
    assert!(matches!(
        socks_status(socks, DECIDER_DENIED_HOST, origin)?,
        SocksOutcome::Denied(_)
    ));

    if mode == "transport-only" {
        println!("{CHILD_COMPLETE}");
        return Ok(());
    }
    let mut denied = true;
    for addr in required_env(DIRECT_ADDRS)?.split(',') {
        let addr = addr.parse::<SocketAddr>()?;
        let reachable = TcpStream::connect_timeout(&addr, Duration::from_millis(800)).is_ok();
        println!("Native offline direct TCP {addr}: connected={reachable}");
        denied &= !reachable;
    }
    for addr in required_env(UDP_ADDRS)?.split(',') {
        let addr = addr.parse::<SocketAddr>()?;
        let result = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|socket| socket.send_to(DATAGRAM, addr));
        println!(
            "Native offline UDP/DNS {addr}: send_returned_success={}",
            result.is_ok()
        );
        // Parent checks delivery; Windows may return success for a blocked datagram.
    }
    let bind_addr = required_env(BIND_ADDR)?.parse::<SocketAddr>()?;
    match TcpListener::bind(bind_addr) {
        Ok(listener) => {
            println!("Native offline local bind: allowed");
            denied = false;
            listener.set_nonblocking(true)?;
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut accepted = false;
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        configure_stream(&stream)?;
                        let mut bytes = [0_u8; INBOUND_BYTES.len()];
                        accepted = stream.read_exact(&mut bytes).is_ok() && bytes == INBOUND_BYTES;
                        break;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(30))
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            println!("Native offline inbound host connection delivered={accepted}");
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            println!("Native offline local bind: denied ({error})")
        }
        Err(error) => {
            denied = false;
            println!("Native offline local bind failed without a permission denial ({error})");
        }
    }
    println!("{CHILD_COMPLETE}");
    anyhow::ensure!(
        denied,
        "client-only offline networking allowed direct TCP or local binding"
    );
    Ok(())
}
