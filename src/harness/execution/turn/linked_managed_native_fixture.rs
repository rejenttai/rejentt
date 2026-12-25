//! Fixed, disposable native host qualification, shared by unit and linked-library tests.
//! No arbitrary payload or owner configuration can enter this boundary.
use super::*;

// Keep the strict native payload byte-for-byte unchanged from the original unit fixture.
const MANAGED_ROUTE_PAYLOAD: &str = r#"
import os,socket,sys,urllib.parse
assert sys.stdin.readline().strip()=="continue"
proxy=urllib.parse.urlsplit(os.environ["HTTP_PROXY"])
def request(ip, port):
    with socket.create_connection((proxy.hostname,proxy.port),timeout=3) as conn:
        conn.sendall(f"GET http://{ip}:{port}/ HTTP/1.1\r\nHost: {ip}:{port}\r\nConnection: close\r\n\r\n".encode())
        data=b""
        while True:
            b=conn.recv(4096)
            if not b: break
            data+=b
        return data
assert request("127.0.0.1",sys.argv[1]).endswith(b"ok")
assert request("127.0.0.2",sys.argv[2]).split()[1]==b"403"
try:
    direct=socket.create_connection(("127.0.0.2",int(sys.argv[2])),timeout=0.5)
except OSError: pass
else:
    direct.close()
    raise AssertionError("direct host network escaped")
assert not any("TOKEN" in k and "PROXY" in k for k in os.environ)
print("MANAGED_TASKSESSION_OK")
"#;

pub(super) fn managed_task_fixture(
    workspace: &std::path::Path,
    owner: &std::path::Path,
) -> (
    TaskSession,
    Uuid,
    Uuid,
    crate::tools::permission_policy::TaskExecutionPolicy,
    std::path::PathBuf,
) {
    use crate::core::task::{TaskState, TurnState};
    use crate::tools::permission_policy::{SandboxMode, TaskExecutionPolicy};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(owner, fs::Permissions::from_mode(0o700)).unwrap();
    let mut session = TaskSession::new_in_workspace(workspace).unwrap();
    let task_id = session.create_task("qualified managed network").id();
    let turn_id = {
        let task = session.get_task_mut(task_id).unwrap();
        task.transition(TaskState::Running).unwrap();
        let turn_id = task.create_turn().unwrap();
        task.transition_turn(turn_id, TurnState::Running).unwrap();
        turn_id
    };
    let config = owner.join("config.toml");
    fs::write(&config, "[features.network_proxy]\nenabled = true\n").unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let rules = owner.join("rules");
    fs::create_dir(&rules).unwrap();
    fs::set_permissions(&rules, fs::Permissions::from_mode(0o700)).unwrap();
    let rules_file = rules.join("owner.rules");
    fs::write(
        &rules_file,
        r#"prefix_rule(pattern = ["/usr/bin/python3"], decision = "allow")
network_rule(host = "127.0.0.1", protocol = "http", decision = "allow")
network_rule(host = "127.0.0.2", protocol = "http", decision = "deny")"#,
    )
    .unwrap();
    fs::set_permissions(&rules_file, fs::Permissions::from_mode(0o600)).unwrap();
    let policy = TaskExecutionPolicy {
        sandbox: SandboxMode::WorkspaceWrite,
        ..TaskExecutionPolicy::default()
    };
    (session, task_id, turn_id, policy, config)
}

pub(crate) fn run_native_managed_tasksession_route(cross_turn: bool) {
    use crate::core::task::{TaskState, TurnOutcome, TurnState};
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::time::{Duration, Instant};
    let workspace = tempfile::Builder::new()
        .prefix("managed-task-native-workspace-")
        .tempdir()
        .unwrap();
    let owner = tempfile::Builder::new()
        .prefix("managed-task-native-owner-")
        .tempdir()
        .unwrap();
    let (mut session, mut task_id, mut turn_id, policy, config) =
        managed_task_fixture(workspace.path(), owner.path());
    if cross_turn {
        session.close_processes_on_retained_turn_end();
        let controller = session
            .load_qualified_background_controller(policy, &config)
            .unwrap();
        assert!(session
            .prepare_qualified_retained_background_access(policy, true, controller)
            .unwrap()
            .is_empty());
    }
    let _rules = session
        .set_task_qualified_network_policy_from_owner_settings(task_id, policy, &config)
        .unwrap();
    let allowed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let allowed_port = allowed.local_addr().unwrap().port();
    let denied = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).unwrap();
    let denied_port = denied.local_addr().unwrap().port();
    let server = std::thread::spawn(move || -> std::io::Result<()> {
        allowed.set_nonblocking(true)?;
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut stream = loop {
            match allowed.accept() {
                Ok((stream, _)) => break stream,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => return Err(e),
            }
        };
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") && header.len() < 8192 {
            let mut b = [0u8];
            stream.read_exact(&mut b)?;
            header.push(b[0]);
        }
        if !header.starts_with(b"GET /") || !header.ends_with(b"\r\n\r\n") {
            return Err(std::io::Error::other("unexpected HTTP request"));
        }
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")?;
        stream.flush()?;
        stream.shutdown(std::net::Shutdown::Write)
    });

    let request = crate::tools::process::HostProcessRequest::new_direct_argv(
        "/usr/bin/python3".into(),
        vec![
            "-c".into(),
            format!("exec({MANAGED_ROUTE_PAYLOAD:?})"),
            allowed_port.to_string(),
            denied_port.to_string(),
        ],
        Some(workspace.path().display().to_string()),
    )
    .unwrap()
    .with_yield_time_ms(250);
    let mut gate = ActionPermissionGate::with_execution_policy(policy, false, None)
        .with_qualified_exec_policy(&session, task_id, turn_id)
        .unwrap();
    gate.authorize_for_dispatch(
        &session,
        task_id,
        turn_id,
        &WorkspaceAction::ExecCommand {
            request: request.clone(),
        },
        None,
    )
    .unwrap();
    let started = session
        .run_exec_command(task_id, turn_id, &request)
        .unwrap();
    if started.outcome != crate::ProcessOutcome::Running {
        let _ = server.join().unwrap();
        panic!("expected running native managed session: {started:?}");
    }
    let process_id = started.session_id.unwrap();
    if cross_turn {
        assert!(session
            .retain_completed_turn_processes(task_id, turn_id)
            .unwrap());
        session
            .complete_turn(
                task_id,
                turn_id,
                TurnOutcome::Success {
                    result: "retained".into(),
                },
            )
            .unwrap();
        session
            .get_task_mut(task_id)
            .unwrap()
            .transition(TaskState::Succeeded)
            .unwrap();
        let controller = session
            .load_qualified_background_controller(policy, &config)
            .unwrap();
        assert!(session
            .prepare_qualified_retained_background_access(policy, true, controller)
            .unwrap()
            .is_empty());
        task_id = session.create_task("next native managed build").id();
        let task = session.get_task_mut(task_id).unwrap();
        task.transition(TaskState::Running).unwrap();
        turn_id = task.create_turn().unwrap();
        task.transition_turn(turn_id, TurnState::Running).unwrap();
        session
            .set_task_qualified_network_policy_from_owner_settings(task_id, policy, &config)
            .unwrap();
        assert!(session.background_interaction_available(task_id, turn_id, process_id));
        assert_eq!(
            session
                .write_stdin(task_id, turn_id, process_id, "unapproved\n", 100, None)
                .unwrap()
                .outcome,
            crate::ProcessOutcome::Denied
        );
        gate = ActionPermissionGate::with_execution_policy(policy, false, None)
            .with_qualified_exec_policy(&session, task_id, turn_id)
            .unwrap();
    }
    let action = WorkspaceAction::WriteStdin {
        session_id: process_id,
        chars: "continue\n".into(),
        yield_time_ms: 5_000,
        max_output_tokens: None,
    };
    gate.authorize_for_dispatch(&session, task_id, turn_id, &action, None)
        .unwrap();
    let result = session
        .write_stdin(task_id, turn_id, process_id, "continue\n", 5_000, None)
        .unwrap();
    let origin = server.join().unwrap();
    assert_eq!(
        result.outcome,
        crate::ProcessOutcome::Exited(0),
        "{result:?}"
    );
    origin.unwrap();
    assert_eq!(
        result.profile,
        crate::ProcessExecutionProfile::SandboxedExecCommandV1
    );
    assert!(
        result.cleanup_confirmed && !result.recovery_hold,
        "{result:?}"
    );
    assert!(
        result.stdout.contains("MANAGED_TASKSESSION_OK"),
        "{result:?}"
    );
    denied.set_nonblocking(true).unwrap();
    assert_eq!(
        denied.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        session
            .run_exec_command(task_id, turn_id, &request)
            .unwrap()
            .outcome,
        crate::ProcessOutcome::Denied
    );
}

#[cfg(test)]
#[test]
fn managed_route_payload_compiles_without_execution() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    // Compile only: no native namespace, sockets, or payload statements run.
    let mut child = Command::new("/usr/bin/python3")
        .args([
            "-c",
            "import sys; compile(sys.stdin.read(), '<managed-route-fixture>', 'exec')",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(MANAGED_ROUTE_PAYLOAD.as_bytes())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
}
