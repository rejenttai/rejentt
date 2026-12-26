#![cfg(target_os = "linux")]

#[path = "../src/http_tls.rs"]
mod http_tls;

#[cfg(feature = "managed-network-runtime")]
mod managed_fixture_support;

use serde_json::{json, Value};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const FULL_ACCESS_LEADER_PID: &str = "REJENTT_TEST_FULL_ACCESS_LEADER_PID";
const FULL_ACCESS_DESCENDANT_PID: &str = "REJENTT_TEST_FULL_ACCESS_DESCENDANT_PID";
const FULL_ACCESS_OUTSIDE_FILE: &str = "REJENTT_TEST_FULL_ACCESS_OUTSIDE_FILE";
const FULL_ACCESS_LOOPBACK_ADDRESS: &str = "REJENTT_TEST_FULL_ACCESS_LOOPBACK_ADDRESS";
const FULL_ACCESS_PUBLIC_EGRESS_STARTED: &str = "REJENTT_TEST_FULL_ACCESS_PUBLIC_EGRESS_STARTED";
const FULL_ACCESS_PUBLIC_EGRESS_STATUS: &str = "REJENTT_TEST_FULL_ACCESS_PUBLIC_EGRESS_STATUS";
const FULL_ACCESS_PUBLIC_EGRESS_URL: &str = "https://www.google.com/generate_204";
const PTY_READ_TIMEOUT: Duration = Duration::from_secs(10);

#[test]
#[ignore = "spawned as a direct-argv Full Access fixture"]
fn full_access_process_group_child_fixture() {
    let (Ok(leader_path), Ok(descendant_path), Ok(outside_file), Ok(loopback_address)) = (
        std::env::var(FULL_ACCESS_LEADER_PID),
        std::env::var(FULL_ACCESS_DESCENDANT_PID),
        std::env::var(FULL_ACCESS_OUTSIDE_FILE),
        std::env::var(FULL_ACCESS_LOOPBACK_ADDRESS),
    ) else {
        return;
    };

    fs::write(leader_path, std::process::id().to_string()).expect("write host process pid");
    let mut descendant = Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("start same-group descendant");
    let content = fs::read(outside_file).expect("read outside-workspace fixture canary");
    let address = loopback_address
        .parse()
        .expect("parse controlled host-access listener address");
    let mut listener = TcpStream::connect_timeout(&address, Duration::from_secs(5))
        .expect("connect to controlled host-access listener");
    listener
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("bound the loopback fixture write");
    listener
        .write_all(&content)
        .expect("send outside-workspace fixture bytes to the listener");
    drop(listener);
    fs::write(descendant_path, descendant.id().to_string()).expect("write descendant pid");
    let _ = descendant.wait();
}

#[test]
#[ignore = "requires direct public DNS and HTTPS egress on a Linux host"]
fn full_access_public_https_probe_fixture() {
    let (Ok(leader_path), Ok(started_path), Ok(status_path)) = (
        std::env::var(FULL_ACCESS_LEADER_PID),
        std::env::var(FULL_ACCESS_PUBLIC_EGRESS_STARTED),
        std::env::var(FULL_ACCESS_PUBLIC_EGRESS_STATUS),
    ) else {
        return;
    };

    fs::write(leader_path, std::process::id().to_string()).expect("write host process pid");
    fs::write(started_path, "started").expect("write public-egress probe start marker");

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .https_only(true)
        .tls_config(http_tls::client_config())
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_resolve(Some(Duration::from_secs(4)))
        .timeout_connect(Some(Duration::from_secs(4)))
        .timeout_global(Some(Duration::from_secs(8)))
        .user_agent("")
        .build()
        .into();
    let status = agent
        .get(FULL_ACCESS_PUBLIC_EGRESS_URL)
        .call()
        .map(|response| response.status().as_u16().to_string())
        .unwrap_or_else(|_| "unavailable".to_owned());
    fs::write(status_path, status).expect("write public-egress HTTP status");
}

fn bind_loopback_listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback fixture");
    listener
        .set_nonblocking(true)
        .expect("make loopback listener nonblocking");
    let address = listener
        .local_addr()
        .expect("read loopback fixture address");
    (listener, address)
}

fn write_fixture_provider_profile(config_home: &Path, provider_address: SocketAddr) {
    let profile_directory = config_home.join("rejentt");
    fs::create_dir_all(&profile_directory).expect("create per-user settings directory");
    set_private_directory(&profile_directory);
    let profiles = json!({
        "version": 1,
        "profiles": [{
            "id": "fixture",
            "label": "Local Full Access fixture",
            "enabled": true,
            "protocol": "ollama-chat",
            "endpoint": format!("http://{provider_address}")
        }]
    });
    let profiles_path = profile_directory.join("provider-profiles.json");
    fs::write(
        &profiles_path,
        serde_json::to_vec(&profiles).expect("encode provider profile"),
    )
    .expect("write provider profile");
    set_private_file(&profiles_path);
}

fn shell_quote(argument: &str) -> String {
    format!("'{}'", argument.replace('\'', "'\\''"))
}

fn full_access_exec_command_arguments(fixture: &str, workspace: &Path) -> Value {
    let helper_executable = std::env::current_exe().expect("locate process fixture executable");
    let command = [
        helper_executable.to_string_lossy().into_owned(),
        "--ignored".into(),
        "--exact".into(),
        fixture.into(),
        "--nocapture".into(),
    ]
    .iter()
    .map(|argument| shell_quote(argument))
    .collect::<Vec<_>>()
    .join(" ");
    json!({
        "cmd": command,
        "workdir": workspace
    })
}

fn full_access_action_arguments(workspace: &Path) -> Value {
    full_access_exec_command_arguments("full_access_process_group_child_fixture", workspace)
}

fn full_access_public_egress_action_arguments(workspace: &Path) -> Value {
    full_access_exec_command_arguments("full_access_public_https_probe_fixture", workspace)
}

struct FullAccessCliNetworkFixture {
    host_access_listener: TcpListener,
    host_access_address: SocketAddr,
    provider: ProviderFixture,
}

impl FullAccessCliNetworkFixture {
    fn new(config_home: &Path, workspace: &Path) -> Self {
        Self::with_action(
            config_home,
            "exec_command",
            full_access_action_arguments(workspace),
        )
    }

    fn with_action(config_home: &Path, action_name: &'static str, action_arguments: Value) -> Self {
        let (provider_listener, provider_address) = bind_loopback_listener();
        let (host_access_listener, host_access_address) = bind_loopback_listener();
        write_fixture_provider_profile(config_home, provider_address);
        let provider = start_provider_server(provider_listener, action_name, action_arguments);
        provider
            .ready
            .recv_timeout(PTY_READ_TIMEOUT)
            .expect("start provider request monitor before the CLI");

        Self {
            host_access_listener,
            host_access_address,
            provider,
        }
    }
}

struct FullAccessCliFixture<'a> {
    root: &'a TempDir,
    workspace: &'a Path,
    config_home: &'a Path,
    leader_pid_path: &'a Path,
    descendant_pid_path: &'a Path,
    outside_file: &'a Path,
    host_access_address: SocketAddr,
}

struct FullAccessCliWorkspaceFixture {
    root: TempDir,
    workspace: PathBuf,
    outside_file: PathBuf,
    config_home: PathBuf,
}

impl FullAccessCliWorkspaceFixture {
    fn new(outside_file_contents: &[u8]) -> Self {
        let root = TempDir::new().expect("create fixture root");
        set_private_directory(root.path());
        let workspace = root.path().join("workspace");
        fs::create_dir(&workspace).expect("create workspace");
        let outside_file = root.path().join("outside-workspace-canary.txt");
        fs::write(&outside_file, outside_file_contents).expect("write outside-workspace canary");
        let config_home = root.path().join("config-home");
        fs::create_dir(&config_home).expect("create configuration home");
        set_private_directory(&config_home);

        Self {
            root,
            workspace,
            outside_file,
            config_home,
        }
    }
}

// Reuse the existing local model provider and workspace fixtures, but execute
// an ordinary installed CLI under the candidate managed owner policy. No
// qualification feature, fixture-only host grant, or ambient proxy override.
#[cfg(feature = "managed-network-runtime")]
fn managed_installed_cli_fixture(native: bool) {
    use std::os::unix::fs::PermissionsExt;

    let helper_mode = managed_fixture_support::HelperMode::from_env();
    let fixture = FullAccessCliWorkspaceFixture::new(b"outside-canary");
    let install = fixture.root.path().join("installed");
    fs::create_dir(&install).unwrap();
    set_private_directory(&install);
    let cli = install.join("rejentt");
    fs::copy(env!("CARGO_BIN_EXE_rejentt"), &cli).unwrap();
    fs::set_permissions(&cli, fs::Permissions::from_mode(0o755)).unwrap();
    if native {
        let source = Path::new(env!("CARGO_BIN_EXE_rejentt-sandbox-runner"));
        let runner = install.join("rejentt-sandbox-runner");
        fs::copy(source, &runner).unwrap();
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
        helper_mode.stage(source, &install);
    }

    let (allowed, allowed_address) = bind_loopback_listener();
    let denied = TcpListener::bind(("127.0.0.2", 0)).unwrap();
    denied.set_nonblocking(true).unwrap();
    let denied_address = denied.local_addr().unwrap();
    let payload = if native {
        format!(
            r#"
import os,socket,urllib.parse
proxy=urllib.parse.urlsplit(os.environ["HTTP_PROXY"])
def request(ip,port):
    with socket.create_connection((proxy.hostname,proxy.port),timeout=3) as conn:
        conn.sendall(f"GET http://{{ip}}:{{port}}/ HTTP/1.1\r\nHost: {{ip}}:{{port}}\r\nConnection: close\r\n\r\n".encode())
        data=b""
        while True:
            buf=conn.recv(4096)
            if not buf: break
            data+=buf
        return data
assert request("127.0.0.1",{}).endswith(b"ok")
assert request("127.0.0.2",{}).split()[1]==b"403"
try:
    direct=socket.create_connection(("127.0.0.2",{}),timeout=0.5)
except OSError: pass
else:
    direct.close()
    raise AssertionError("direct network escaped")
with open("managed-proof.txt","w") as f: f.write("qualified")
print("MANAGED_INSTALLED_CLI_OK")
"#,
            allowed_address.port(),
            denied_address.port(),
            denied_address.port()
        )
    } else {
        "with open('managed-proof.txt','w') as f: f.write('unexpected fallback')".to_owned()
    };
    fs::write(fixture.workspace.join("managed-probe.py"), payload).unwrap();
    let model = FullAccessCliNetworkFixture::with_action(
        &fixture.config_home,
        "exec_command",
        json!({
            "executable": "/usr/bin/python3", "argv": ["managed-probe.py"],
            "workdir": fixture.workspace,
        }),
    );
    let owner = fixture.config_home.join("rejentt");
    let config = owner.join("config.toml");
    fs::write(&config, "[features.network_proxy]\nenabled = true\n").unwrap();
    set_private_file(&config);
    let rules = owner.join("rules");
    fs::create_dir(&rules).unwrap();
    set_private_directory(&rules);
    let rule = rules.join("owner.rules");
    fs::write(
        &rule,
        r#"prefix_rule(pattern = ["/usr/bin/python3"], decision = "allow")
network_rule(host = "127.0.0.1", protocol = "http", decision = "allow")
network_rule(host = "127.0.0.2", protocol = "http", decision = "deny")"#,
    )
    .unwrap();
    set_private_file(&rule);
    let responder = native.then(|| {
        thread::spawn(move || -> io::Result<()> {
            let mut stream = accept_before(&allowed, Duration::from_secs(15))
                .ok_or_else(|| io::Error::other("managed HTTP did not reach allowed listener"))?;
            stream.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte)?;
                request.push(byte[0]);
            }
            if !request.starts_with(b"GET /") || !request.ends_with(b"\r\n\r\n") {
                return Err(io::Error::other("unexpected managed HTTP request"));
            }
            stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )?;
            stream.flush()
        })
    });
    let mut command = Command::new(&cli);
    command
        .args([
            "task",
            "--goal",
            "Verify owner-selected managed network",
            "--max-actions",
            "2",
            "--workspace",
        ])
        .arg(&fixture.workspace)
        .args([
            "--provider",
            "fixture",
            "--model",
            "fixture-model",
            "--approval-policy",
            "never",
            "--sandbox-mode",
            "workspace-write",
            "--network-policy",
            "restricted",
            "--no-config",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", fixture.root.path().join("home"))
        .env("XDG_CONFIG_HOME", &fixture.config_home)
        .env(
            "REJENTT_CONFIG",
            fixture.root.path().join("ignored-model-defaults.toml"),
        );
    helper_mode.configure(&mut command);
    let output = command.output().unwrap();
    model.provider.control.send(ProviderCommand::Stop).unwrap();
    let requests = model.provider.server.join().unwrap();
    assert!(!requests.is_empty(), "{:?}", output);
    let transcript = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if native {
        responder
            .unwrap()
            .join()
            .unwrap()
            .unwrap_or_else(|error| panic!("{error}; {transcript}"));
        assert_eq!(
            fs::read_to_string(fixture.workspace.join("managed-proof.txt")).unwrap(),
            "qualified",
            "{transcript}"
        );
        assert!(
            transcript.contains("MANAGED_INSTALLED_CLI_OK"),
            "{transcript}"
        );
    } else {
        assert!(
            !fixture.workspace.join("managed-proof.txt").exists(),
            "{transcript}"
        );
        assert!(transcript.contains("SandboxSetupFailed"), "{transcript}");
    }
    assert!(accept_before(&denied, Duration::from_millis(100)).is_none());
}

#[cfg(feature = "managed-network-runtime")]
#[test]
fn ordinary_managed_cli_missing_installed_runner_never_falls_back() {
    managed_installed_cli_fixture(false);
}

#[cfg(feature = "managed-network-runtime")]
#[test]
#[ignore = "requires a suitable native Linux host and installed runner"]
fn ordinary_managed_cli_installed_runner_enforces_owner_policy() {
    managed_installed_cli_fixture(true);
}

fn spawn_full_access_cli(
    fixture: &FullAccessCliFixture<'_>,
    goal: &str,
    slave: &fs::File,
) -> Child {
    spawn_full_access_command(configured_full_access_cli(fixture, goal), slave)
}

fn spawn_full_access_command(mut command: Command, slave: &fs::File) -> Child {
    command
        .stdin(Stdio::from(
            slave.try_clone().expect("clone PTY slave for stdin"),
        ))
        .stdout(Stdio::from(
            slave.try_clone().expect("clone PTY slave for stdout"),
        ))
        .stderr(Stdio::from(
            slave.try_clone().expect("clone PTY slave for stderr"),
        ));
    // The CLI needs a controlling terminal for approvals and terminal signals.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY as libc::c_ulong, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::tcsetpgrp(0, libc::getpgrp()) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn().expect("start Rejentt in a controlling PTY")
}

fn spawn_full_access_cli_without_controlling_terminal(
    fixture: &FullAccessCliFixture<'_>,
    goal: &str,
) -> Child {
    let mut command = configured_full_access_cli(fixture, goal);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // A new session has no controlling terminal. The child's standard streams are
    // pipes, so it cannot acquire a terminal through an inherited descriptor.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command
        .spawn()
        .expect("start Rejentt in a session without a controlling terminal")
}

fn configured_full_access_cli(fixture: &FullAccessCliFixture<'_>, goal: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rejentt"));
    command
        .args(["task", "--goal", goal, "--max-actions", "2", "--workspace"])
        .arg(fixture.workspace)
        .args([
            "--model",
            "fixture-model",
            "--provider",
            "fixture",
            "--sandbox-mode",
            "danger-full-access",
            "--no-config",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", fixture.root.path().join("home"))
        .env("USERPROFILE", fixture.root.path().join("home"))
        .env("XDG_CONFIG_HOME", fixture.config_home)
        .env(
            "REJENTT_CONFIG",
            fixture.root.path().join("unused-model-config.toml"),
        )
        .env(FULL_ACCESS_LEADER_PID, fixture.leader_pid_path)
        .env(FULL_ACCESS_DESCENDANT_PID, fixture.descendant_pid_path)
        .env(FULL_ACCESS_OUTSIDE_FILE, fixture.outside_file)
        .env(
            FULL_ACCESS_LOOPBACK_ADDRESS,
            fixture.host_access_address.to_string(),
        )
        .env(
            FULL_ACCESS_PUBLIC_EGRESS_STARTED,
            fixture.workspace.join("public-egress-started"),
        )
        .env(
            FULL_ACCESS_PUBLIC_EGRESS_STATUS,
            fixture.workspace.join("public-egress-status"),
        );
    command
}

#[test]
fn explicit_full_access_mode_starts_without_a_second_terminal_prompt() {
    let task_fixture = FullAccessCliWorkspaceFixture::new(b"rejentt-full-access-explicit-mode");
    let network_fixture = FullAccessCliNetworkFixture::with_action(
        &task_fixture.config_home,
        "complete_task",
        json!({"result":"explicit Full Access mode accepted"}),
    );
    let leader_pid_path = task_fixture.workspace.join("leader.pid");
    let descendant_pid_path = task_fixture.workspace.join("descendant.pid");
    let cli_fixture = FullAccessCliFixture {
        root: &task_fixture.root,
        workspace: &task_fixture.workspace,
        config_home: &task_fixture.config_home,
        leader_pid_path: &leader_pid_path,
        descendant_pid_path: &descendant_pid_path,
        outside_file: &task_fixture.outside_file,
        host_access_address: network_fixture.host_access_address,
    };
    let child = spawn_full_access_cli_without_controlling_terminal(
        &cli_fixture,
        "The explicit sandbox flag is the trusted Full Access selection",
    );
    let mut child = CliChildGuard::new(child, leader_pid_path.clone());
    let output_receiver = start_child_output_reader(&mut child.child);
    let mut output = Vec::new();
    let status = wait_for_exit(
        &mut child.child,
        &output_receiver,
        &mut output,
        PTY_READ_TIMEOUT,
    );
    receive_output_until_closed(&output_receiver, &mut output, PTY_READ_TIMEOUT);
    network_fixture
        .provider
        .control
        .send(ProviderCommand::Stop)
        .expect("stop provider request monitor");
    let requests = network_fixture
        .provider
        .server
        .join()
        .expect("join local provider fixture");
    let output = String::from_utf8_lossy(&output);

    assert!(
        status.success(),
        "explicit Full Access selection should start without another prompt: {output}"
    );
    assert_eq!(
        requests.len(),
        1,
        "the explicitly selected task should reach the provider"
    );
    assert!(
        !output.contains("controlling-terminal confirmation"),
        "{output}"
    );
}

#[test]
fn full_access_untrusted_still_requires_process_approval() {
    let task_fixture = FullAccessCliWorkspaceFixture::new(b"rejentt-full-access-untrusted-canary");
    let root = &task_fixture.root;
    let workspace = &task_fixture.workspace;
    let outside_file = &task_fixture.outside_file;
    let config_home = &task_fixture.config_home;

    let network_fixture = FullAccessCliNetworkFixture::new(config_home, workspace);
    let host_access_address = network_fixture.host_access_address;

    let (master, slave) = open_pty();
    let leader_pid_path = workspace.join("leader.pid");
    let descendant_pid_path = workspace.join("descendant.pid");
    let cli_fixture = FullAccessCliFixture {
        root,
        workspace,
        config_home,
        leader_pid_path: &leader_pid_path,
        descendant_pid_path: &descendant_pid_path,
        outside_file,
        host_access_address,
    };
    let mut command = configured_full_access_cli(
        &cli_fixture,
        "Check that untrusted approval still gates each Full Access command",
    );
    command.args(["--approval-policy", "untrusted"]);
    let child = spawn_full_access_command(command, &slave);
    drop(slave);
    let mut child = CliChildGuard::new(child, leader_pid_path.clone());
    let output_receiver = start_terminal_reader(&master);

    let mut terminal_output = Vec::new();
    let mut terminal = master.try_clone().expect("clone PTY master for input");
    receive_until(
        &output_receiver,
        &mut terminal_output,
        "Type yes to approve this action only:",
        PTY_READ_TIMEOUT,
    );
    let pending = String::from_utf8_lossy(&terminal_output);
    assert!(
        pending.contains("Type yes to approve this action only:"),
        "untrusted policy must ask again for this exact host command: {pending}"
    );
    assert!(
        pending.contains("full_access_process_group_child_fixture"),
        "the process approval must show the exact command: {pending}"
    );
    assert_no_host_process_side_effects(
        &network_fixture.host_access_listener,
        &leader_pid_path,
        &descendant_pid_path,
        Duration::from_millis(150),
    );

    terminal
        .write_all(b"no\n")
        .expect("decline this Full Access process action");
    terminal.flush().expect("flush process-action denial");
    let status = wait_for_exit(
        &mut child.child,
        &output_receiver,
        &mut terminal_output,
        PTY_READ_TIMEOUT,
    );
    drop(master);
    terminal_output.extend(output_receiver.into_iter().flatten());

    network_fixture
        .provider
        .control
        .send(ProviderCommand::Stop)
        .expect("stop provider request monitor");
    let requests = network_fixture
        .provider
        .server
        .join()
        .expect("join local provider request monitor");
    assert!(!status.success(), "a denied command must fail its task");
    assert_eq!(requests.len(), 1, "only the command proposal is needed");
    assert!(
        String::from_utf8_lossy(&requests[0]).contains("exec_command"),
        "the denied action must be the proposed process command"
    );
    assert_no_host_process_side_effects(
        &network_fixture.host_access_listener,
        &leader_pid_path,
        &descendant_pid_path,
        Duration::from_millis(150),
    );
}

#[test]
#[ignore = "requires direct public DNS and HTTPS egress on a Linux host"]
fn exec_command_danger_full_access_reaches_public_https_when_explicitly_selected() {
    let task_fixture = FullAccessCliWorkspaceFixture::new(b"rejentt-full-access-egress-canary");
    let root = &task_fixture.root;
    let workspace = &task_fixture.workspace;
    let outside_file = &task_fixture.outside_file;
    let config_home = &task_fixture.config_home;
    let probe_started_path = workspace.join("public-egress-started");
    let probe_status_path = workspace.join("public-egress-status");

    let network_fixture = FullAccessCliNetworkFixture::with_action(
        config_home,
        "exec_command",
        full_access_public_egress_action_arguments(workspace),
    );
    let host_access_address = network_fixture.host_access_address;

    let (master, slave) = open_pty();
    let leader_pid_path = workspace.join("leader.pid");
    let descendant_pid_path = workspace.join("descendant.pid");
    let cli_fixture = FullAccessCliFixture {
        root,
        workspace,
        config_home,
        leader_pid_path: &leader_pid_path,
        descendant_pid_path: &descendant_pid_path,
        outside_file,
        host_access_address,
    };
    let child = spawn_full_access_cli(
        &cli_fixture,
        "Verify public HTTPS under the explicitly selected Full Access mode",
        &slave,
    );
    drop(slave);
    let mut child = CliChildGuard::new(child, leader_pid_path.clone());
    let output_receiver = start_terminal_reader(&master);

    let mut terminal_output = Vec::new();
    wait_for_file(
        &probe_started_path,
        &mut child.child,
        &output_receiver,
        &mut terminal_output,
    );
    wait_for_file(
        &probe_status_path,
        &mut child.child,
        &output_receiver,
        &mut terminal_output,
    );
    let status = wait_for_exit(
        &mut child.child,
        &output_receiver,
        &mut terminal_output,
        Duration::from_secs(15),
    );
    drop(master);
    terminal_output.extend(output_receiver.into_iter().flatten());

    network_fixture
        .provider
        .control
        .send(ProviderCommand::Stop)
        .expect("stop local provider request monitor");
    let requests = network_fixture
        .provider
        .server
        .join()
        .expect("join local provider request monitor");
    let output = String::from_utf8_lossy(&terminal_output);

    assert!(
        status.success(),
        "Full Access public HTTPS probe failed: {output}"
    );
    assert_eq!(
        fs::read_to_string(&probe_status_path).expect("read public-egress HTTP status"),
        "204",
        "the explicitly selected Full Access process should complete the fixed direct HTTPS request to {FULL_ACCESS_PUBLIC_EGRESS_URL}"
    );
    assert_eq!(
        requests.len(),
        2,
        "the successful process action should be followed by one completion request"
    );
    assert!(
        String::from_utf8_lossy(&requests[0]).contains("exec_command"),
        "the local model should request exec_command under the selected Full Access sandbox"
    );
    assert!(
        String::from_utf8_lossy(&requests[1]).contains("complete_task"),
        "the local model should complete after the process action"
    );
    assert!(
        !process_exists(read_pid(&leader_pid_path)),
        "the public-egress process must be gone when task execution finishes"
    );
}

#[test]
fn full_access_does_not_authorize_fixed_offline_cargo_execution() {
    let task_fixture = FullAccessCliWorkspaceFixture::new(b"rejentt-full-access-cargo-canary");
    let root = &task_fixture.root;
    let workspace = &task_fixture.workspace;
    let outside_file = &task_fixture.outside_file;
    let config_home = &task_fixture.config_home;

    let network_fixture = FullAccessCliNetworkFixture::with_action(
        config_home,
        "offline_cargo_test",
        json!({"test_filter":"full_access_must_not_enable_cargo"}),
    );
    let host_access_address = network_fixture.host_access_address;

    let (master, slave) = open_pty();
    let leader_pid_path = workspace.join("leader.pid");
    let descendant_pid_path = workspace.join("descendant.pid");
    let cli_fixture = FullAccessCliFixture {
        root,
        workspace,
        config_home,
        leader_pid_path: &leader_pid_path,
        descendant_pid_path: &descendant_pid_path,
        outside_file,
        host_access_address,
    };
    let child = spawn_full_access_cli(
        &cli_fixture,
        "Keep fixed offline Cargo authorization separate from Full Access",
        &slave,
    );
    drop(slave);
    let mut child = CliChildGuard::new(child, leader_pid_path.clone());
    let output_receiver = start_terminal_reader(&master);

    let mut terminal_output = Vec::new();
    let status = wait_for_exit(
        &mut child.child,
        &output_receiver,
        &mut terminal_output,
        PTY_READ_TIMEOUT,
    );
    drop(master);
    terminal_output.extend(output_receiver.into_iter().flatten());

    network_fixture
        .provider
        .control
        .send(ProviderCommand::Stop)
        .expect("stop local provider monitor");
    let requests = network_fixture
        .provider
        .server
        .join()
        .expect("join local provider fixture");
    let output = String::from_utf8_lossy(&terminal_output);

    assert!(
        !status.success(),
        "unavailable Cargo authorization must fail the task"
    );
    assert!(
        output.contains("required host capability is unavailable for action 'offline_cargo_test'"),
        "the CLI should report missing authorization before dispatch: {output}"
    );
    assert_eq!(
        requests.len(),
        1,
        "denied offline Cargo must not trigger a follow-up model request"
    );
    assert!(
        !leader_pid_path.exists() && !descendant_pid_path.exists(),
        "unavailable Cargo authorization must not start the host process fixture"
    );
    assert_eq!(
        fs::read_dir(workspace)
            .expect("inspect task workspace after the denied action")
            .count(),
        0,
        "unavailable Cargo authorization must not create workspace files"
    );
    assert!(
        accept_before(
            &network_fixture.host_access_listener,
            Duration::from_millis(150)
        )
        .is_none(),
        "unavailable Cargo authorization must not connect to the host listener"
    );
}

#[test]
fn terminal_sigint_cancels_danger_full_access_exec_command_before_another_model_request() {
    let synthetic_content = b"rejentt-full-access-host-canary-7b13f0";
    let task_fixture = FullAccessCliWorkspaceFixture::new(synthetic_content);
    let root = &task_fixture.root;
    let workspace = &task_fixture.workspace;
    let outside_file = &task_fixture.outside_file;
    let config_home = &task_fixture.config_home;

    let network_fixture = FullAccessCliNetworkFixture::new(config_home, workspace);
    let host_access_address = network_fixture.host_access_address;

    let (master, slave) = open_pty();
    enable_terminal_interrupts(&slave).expect("enable terminal Ctrl-C");
    let leader_pid_path = workspace.join("leader.pid");
    let descendant_pid_path = workspace.join("descendant.pid");
    let cli_fixture = FullAccessCliFixture {
        root,
        workspace,
        config_home,
        leader_pid_path: &leader_pid_path,
        descendant_pid_path: &descendant_pid_path,
        outside_file,
        host_access_address,
    };
    let child = spawn_full_access_cli(
        &cli_fixture,
        "Run one direct-argv process and cancel it from the terminal",
        &slave,
    );
    drop(slave);
    let mut child = CliChildGuard::new(child, leader_pid_path.clone());
    let output_receiver = start_terminal_reader(&master);

    let mut terminal_output = Vec::new();
    wait_for_file(
        &leader_pid_path,
        &mut child.child,
        &output_receiver,
        &mut terminal_output,
    );
    wait_for_file(
        &descendant_pid_path,
        &mut child.child,
        &output_receiver,
        &mut terminal_output,
    );
    let observed_host_payload =
        receive_loopback_payload(&network_fixture.host_access_listener, PTY_READ_TIMEOUT)
            .expect("host process fixture should send the outside-file bytes under the explicitly selected mode");
    assert!(
        observed_host_payload == synthetic_content,
        "the controlled listener should receive exactly the outside-file bytes"
    );

    let mut terminal = master.try_clone().expect("clone PTY master for input");
    terminal.write_all(&[0x03]).expect("send terminal Ctrl-C");
    terminal.flush().expect("flush terminal Ctrl-C");
    let status = wait_for_exit(
        &mut child.child,
        &output_receiver,
        &mut terminal_output,
        Duration::from_secs(8),
    );
    drop(terminal);
    drop(master);
    let reader_output = output_receiver.into_iter().flatten().collect::<Vec<_>>();
    terminal_output.extend(reader_output);

    network_fixture
        .provider
        .control
        .send(ProviderCommand::Stop)
        .expect("stop provider request monitor");
    let requests = network_fixture
        .provider
        .server
        .join()
        .expect("join local provider fixture");
    let output = String::from_utf8_lossy(&terminal_output);
    assert_eq!(status.code(), Some(130), "{output}");
    assert!(output.contains("Task state: cancelled"), "{output}");
    assert!(output.contains("Turn state: cancelled"), "{output}");
    assert!(
        output.contains("Task outcome: cancelled by caller"),
        "{output}"
    );
    assert!(
        output.contains("process_group_cleanup=true recovery_hold=false"),
        "{output}"
    );
    assert_eq!(
        requests.len(),
        1,
        "cancellation must stop before another model request"
    );
    assert!(String::from_utf8_lossy(&requests[0]).contains("exec_command"));
    assert!(
        !terminal_output
            .windows(synthetic_content.len())
            .any(|window| window == synthetic_content),
        "synthetic outside-file contents must not be printed to child stdout"
    );
    assert!(
        requests.iter().all(|request| !request
            .windows(synthetic_content.len())
            .any(|window| window == synthetic_content)),
        "synthetic outside-file contents must not be sent in model requests"
    );

    let leader_pid = read_pid(&leader_pid_path);
    let descendant_pid = read_pid(&descendant_pid_path);
    assert!(
        !process_exists(leader_pid),
        "Full Access process leader must be reaped"
    );
    assert!(
        !process_exists(descendant_pid),
        "same-group descendant must be gone when cleanup is reported as confirmed"
    );
}

struct CliChildGuard {
    child: Child,
    host_leader_pid_path: PathBuf,
}

impl CliChildGuard {
    fn new(child: Child, host_leader_pid_path: PathBuf) -> Self {
        Self {
            child,
            host_leader_pid_path,
        }
    }
}

impl Drop for CliChildGuard {
    fn drop(&mut self) {
        if let Ok(contents) = fs::read_to_string(&self.host_leader_pid_path) {
            if let Ok(pid) = contents.trim().parse::<libc::pid_t>() {
                // SAFETY: this fixture makes the host process its private process-group leader.
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            }
        }
        if self.child.try_wait().ok().flatten().is_none() {
            // SAFETY: the CLI is the leader of the session/process group created in pre_exec.
            unsafe {
                libc::kill(-(self.child.id() as libc::pid_t), libc::SIGKILL);
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn open_pty() -> (fs::File, fs::File) {
    let mut master = -1;
    let mut slave = -1;
    // SAFETY: openpty initializes both descriptors on success and receives no optional buffers.
    let result = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(result, 0, "open a PTY: {}", io::Error::last_os_error());
    // SAFETY: each descriptor was returned by openpty and is now owned by one File.
    unsafe { (fs::File::from_raw_fd(master), fs::File::from_raw_fd(slave)) }
}

fn enable_terminal_interrupts(slave: &fs::File) -> io::Result<()> {
    // SAFETY: termios is initialized by tcgetattr before it is read or modified.
    let mut attributes = unsafe { std::mem::zeroed::<libc::termios>() };
    // SAFETY: the descriptor is the open PTY slave.
    if unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut attributes) } == -1 {
        return Err(io::Error::last_os_error());
    }
    attributes.c_lflag |= libc::ICANON | libc::ECHO | libc::ISIG;
    attributes.c_cc[libc::VINTR] = 0x03;
    // SAFETY: the updated termios structure came from tcgetattr for this descriptor.
    if unsafe { libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &attributes) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn start_terminal_reader(master: &fs::File) -> Receiver<Vec<u8>> {
    start_output_reader([
        Box::new(master.try_clone().expect("clone PTY master for output")) as Box<dyn Read + Send>,
    ])
}

fn start_child_output_reader(child: &mut Child) -> Receiver<Vec<u8>> {
    let stdout = child.stdout.take().expect("capture CLI stdout");
    let stderr = child.stderr.take().expect("capture CLI stderr");
    start_output_reader([
        Box::new(stdout) as Box<dyn Read + Send>,
        Box::new(stderr) as Box<dyn Read + Send>,
    ])
}

fn start_output_reader(
    readers: impl IntoIterator<Item = Box<dyn Read + Send>>,
) -> Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    for mut reader in readers {
        let sender = sender.clone();
        thread::spawn(move || {
            let mut buffer = [0_u8; 4096];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(length) => {
                        if sender.send(buffer[..length].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
    drop(sender);
    receiver
}

fn receive_until(
    receiver: &Receiver<Vec<u8>>,
    output: &mut Vec<u8>,
    expected: &str,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    while !String::from_utf8_lossy(output).contains(expected) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for PTY output: {expected}"
        );
        let bytes = receiver
            .recv_timeout(remaining)
            .unwrap_or_else(|error| panic!("PTY output ended before {expected}: {error}"));
        output.extend(bytes);
    }
}

fn wait_for_file(
    path: &Path,
    child: &mut Child,
    receiver: &Receiver<Vec<u8>>,
    output: &mut Vec<u8>,
) {
    let deadline = Instant::now() + PTY_READ_TIMEOUT;
    while !path.exists() {
        if let Some(status) = child
            .try_wait()
            .expect("poll CLI while waiting for host process")
        {
            while let Ok(bytes) = receiver.try_recv() {
                output.extend(bytes);
            }
            panic!(
                "Rejentt exited with {status} before host fixture file {path:?}; terminal output: {}",
                String::from_utf8_lossy(output)
            );
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for host fixture file {path:?}; terminal output: {}",
            String::from_utf8_lossy(output)
        );
        if let Ok(bytes) = receiver.recv_timeout(remaining.min(Duration::from_millis(50))) {
            output.extend(bytes);
        }
    }
}

fn wait_for_exit(
    child: &mut Child,
    receiver: &Receiver<Vec<u8>>,
    output: &mut Vec<u8>,
    timeout: Duration,
) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("poll CLI status") {
            while let Ok(bytes) = receiver.try_recv() {
                output.extend(bytes);
            }
            return status;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "Rejentt did not stop after terminal Ctrl-C"
        );
        if let Ok(bytes) = receiver.recv_timeout(remaining.min(Duration::from_millis(50))) {
            output.extend(bytes);
        }
    }
}

fn receive_output_until_closed(
    receiver: &Receiver<Vec<u8>>,
    output: &mut Vec<u8>,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "CLI output streams did not close before the timeout"
        );
        match receiver.recv_timeout(remaining) {
            Ok(bytes) => output.extend(bytes),
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("CLI output streams did not close before the timeout")
            }
        }
    }
}

fn assert_no_host_process_side_effects(
    host_access_listener: &TcpListener,
    leader_pid_path: &Path,
    descendant_pid_path: &Path,
    observation_window: Duration,
) {
    let deadline = Instant::now() + observation_window;
    while Instant::now() < deadline {
        assert!(
            !leader_pid_path.exists() && !descendant_pid_path.exists(),
            "missing terminal must not create either host process PID marker"
        );
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            accept_before(
                host_access_listener,
                remaining.min(Duration::from_millis(10))
            )
            .is_none(),
            "missing terminal must not connect to the controlled host listener"
        );
    }
    assert!(
        !leader_pid_path.exists() && !descendant_pid_path.exists(),
        "missing terminal must not create either host process PID marker"
    );
}

enum ProviderCommand {
    Stop,
}

struct ProviderFixture {
    server: thread::JoinHandle<Vec<Vec<u8>>>,
    control: mpsc::Sender<ProviderCommand>,
    ready: Receiver<()>,
}

fn start_provider_server(
    listener: TcpListener,
    action_name: &'static str,
    action_arguments: Value,
) -> ProviderFixture {
    let (control_sender, control_receiver) = mpsc::channel();
    let (ready_sender, ready_receiver) = mpsc::channel();
    let handle = thread::spawn(move || {
        ready_sender
            .send(())
            .expect("report provider monitor readiness");
        let mut requests = Vec::new();
        let mut stop_deadline = None;
        loop {
            match control_receiver.try_recv() {
                Ok(ProviderCommand::Stop) => {
                    stop_deadline
                        .get_or_insert_with(|| Instant::now() + Duration::from_millis(200));
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    stop_deadline
                        .get_or_insert_with(|| Instant::now() + Duration::from_millis(200));
                }
            }

            if let Some(stream) = accept_before(&listener, Duration::from_millis(5)) {
                handle_provider_request(stream, action_name, &action_arguments, &mut requests);
            }

            if stop_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                break;
            }
        }
        requests
    });
    ProviderFixture {
        server: handle,
        control: control_sender,
        ready: ready_receiver,
    }
}

fn handle_provider_request(
    mut stream: TcpStream,
    action_name: &str,
    action_arguments: &Value,
    requests: &mut Vec<Vec<u8>>,
) {
    let Ok(request) = read_http_request(&mut stream) else {
        return;
    };
    requests.push(request);
    let response = if requests.len() == 1 {
        tool_call_response(action_name, action_arguments.clone())
    } else {
        tool_call_response(
            "complete_task",
            json!({"result":"unexpected follow-up model request"}),
        )
    };
    write_http_response(&mut stream, response);
}

fn accept_before(listener: &TcpListener, timeout: Duration) -> Option<TcpStream> {
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => return Some(stream),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return None,
        }
    }
}

fn receive_loopback_payload(listener: &TcpListener, timeout: Duration) -> io::Result<Vec<u8>> {
    const MAX_PAYLOAD_BYTES: usize = 64 * 1024;

    let stream = accept_before(listener, timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "no connection reached the controlled loopback listener",
        )
    })?;
    stream.set_read_timeout(Some(timeout))?;
    let mut payload = Vec::new();
    stream
        .take((MAX_PAYLOAD_BYTES + 1) as u64)
        .read_to_end(&mut payload)?;
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "loopback fixture payload exceeded its read bound",
        ));
    }
    Ok(payload)
}

fn read_http_request(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut request = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        let count = stream.read(&mut buffer)?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "request ended early",
            ));
        }
        request.extend_from_slice(&buffer[..count]);
        if request.len() > 2 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request too large",
            ));
        }
        let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n") else {
            continue;
        };
        let headers = String::from_utf8_lossy(&request[..header_end]);
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing content length"))?;
        if request.len() >= header_end + 4 + content_length {
            return Ok(request);
        }
    }
}

fn write_http_response(stream: &mut TcpStream, body: String) {
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .expect("write local provider response");
}

fn tool_call_response(name: &str, arguments: Value) -> String {
    json!({
        "message": {
            "role": "assistant",
            "tool_calls": [{
                "id": "full_access_fixture_call",
                "function": {"name": name, "arguments": arguments}
            }]
        },
        "done": true
    })
    .to_string()
}

fn read_pid(path: &Path) -> libc::pid_t {
    fs::read_to_string(path)
        .expect("read process fixture pid")
        .trim()
        .parse()
        .expect("parse process fixture pid")
}

fn process_exists(pid: libc::pid_t) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    stat.rsplit_once(") ")
        .and_then(|(_, status)| status.chars().next())
        .is_some_and(|status| status != 'Z' && status != 'X')
}

#[cfg(unix)]
fn set_private_directory(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .expect("protect settings directory");
}

#[cfg(unix)]
fn set_private_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("protect provider profile");
}
