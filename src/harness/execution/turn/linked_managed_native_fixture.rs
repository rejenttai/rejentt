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

// Additional fixed, inert .invalid CONNECT attempts exercise the actual
// managed proxy's per-attempt evaluator before any DNS/egress. No authority
// permits these destinations, including the explicitly wrong/stale replies.
const MANAGED_UNKNOWN_CONNECT_PAYLOAD: &str = r#"
for host in ("reject.invalid", "wrong.invalid", "stale.invalid", "no-channel.invalid"):
    with socket.create_connection((proxy.hostname,proxy.port),timeout=3) as conn:
        conn.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nConnection: close\r\n\r\n".encode())
        response=b""
        while not response.endswith(b"\r\n\r\n") and len(response)<8192:
            b=conn.recv(1)
            if not b: break
            response+=b
        assert response.split()[1]==b"403", (host,response)
print("MANAGED_OWNER_APPROVAL_DENIALS_OK")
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
    run_native_managed_tasksession_route_inner(cross_turn, false);
}

pub(crate) fn run_native_managed_tasksession_approval_denials() {
    run_native_managed_tasksession_route_inner(false, true);
}

fn run_native_managed_tasksession_route_inner(cross_turn: bool, review_unknown: bool) {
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

    let payload = if review_unknown {
        format!("{MANAGED_ROUTE_PAYLOAD}{MANAGED_UNKNOWN_CONNECT_PAYLOAD}")
    } else {
        MANAGED_ROUTE_PAYLOAD.to_owned()
    };
    let request = crate::tools::process::HostProcessRequest::new_direct_argv(
        "/usr/bin/python3".into(),
        vec![
            "-c".into(),
            format!("exec({payload:?})"),
            allowed_port.to_string(),
            denied_port.to_string(),
        ],
        Some(workspace.path().display().to_string()),
    )
    .unwrap()
    .with_yield_time_ms(250);
    use super::super::execute_with_extensions;
    use crate::contracts::goal_turn::WorkspaceObservation;
    use crate::harness::execution::types::ActionExecution;
    use std::cell::Cell;
    use std::ops::ControlFlow;

    use crate::contracts::network_approval::{
        NetworkApprovalProtocol, NetworkApprovalResponseError,
    };
    use std::cell::RefCell;
    use tokio::sync::mpsc::error::TryRecvError;

    let owner_thread = std::thread::current().id();
    let owner_polls = Cell::new(0);
    // Exact active turn only; this registration owns the existing bounded
    // queue and revokes it on drop. Hook must not re-enter the task, dispatch
    // process actions or mutate/revise the workspace while the process runs.
    let owner_context = (session.id(), task_id, turn_id);
    let mut registration = if review_unknown {
        let (authority, _) = session
            .task_qualified_network_rules(task_id, turn_id)
            .unwrap();
        Some(
            session
                .register_qualified_network_approval(&authority)
                .unwrap(),
        )
    } else {
        None
    };
    let expected_run = Cell::new(None);
    let reviewed = RefCell::new(Vec::new());
    let mut owner_wait = || {
        assert_eq!(std::thread::current().id(), owner_thread);
        owner_polls.set(owner_polls.get() + 1);
        let Some(active) = registration.as_mut() else {
            return ControlFlow::Continue(());
        };
        // One nonblocking receive per poll. The callback only consumes an
        // independent typed reply; no TaskSession or workspace operation.
        let pending = match active.try_recv() {
            Ok(pending) => pending,
            Err(TryRecvError::Empty) => return ControlFlow::Continue(()),
            Err(TryRecvError::Disconnected) => return ControlFlow::Break(()),
        };
        let view = pending.view();
        let identity = view.identity;
        assert_eq!(
            (
                identity.session_id,
                identity.current_task,
                identity.current_turn
            ),
            owner_context
        );
        assert_eq!(
            (identity.origin_task, identity.origin_turn),
            (owner_context.1, owner_context.2)
        );
        assert_eq!(Some(identity.run_id), expected_run.get());
        assert_eq!(view.protocol, NetworkApprovalProtocol::HttpsConnect);
        assert_eq!(view.port, 443);
        assert!(pending.is_live() && view.deadline > Instant::now());
        let host = view.host.clone();
        assert!(!reviewed
            .borrow()
            .iter()
            .any(|(_, request_id)| *request_id == identity.request_id));
        reviewed
            .borrow_mut()
            .push((host.clone(), identity.request_id));
        match host.as_str() {
            "reject.invalid" => pending.respond(identity, false).unwrap(),
            "wrong.invalid" => {
                let mut wrong = identity;
                wrong.request_id = Uuid::new_v4();
                assert_eq!(
                    pending.respond(wrong, true),
                    Err(NetworkApprovalResponseError::WrongRequest)
                );
            }
            "stale.invalid" => {
                // Drop the actual reviewer while it holds the exact request.
                // A stale affirmative answer must not resurrect authority.
                registration.take();
                assert_eq!(
                    pending.respond(identity, true),
                    Err(NetworkApprovalResponseError::ExpiredOrRevoked)
                );
            }
            _ => panic!("unexpected managed approval attempt for {host}"),
        }
        ControlFlow::Continue(())
    };
    let mut gate = ActionPermissionGate::with_execution_policy(policy, false, None)
        .with_qualified_exec_policy(&session, task_id, turn_id)
        .unwrap()
        .with_owner_wait(&mut owner_wait);
    let initial = execute_with_extensions(
        &session,
        task_id,
        turn_id,
        &WorkspaceAction::ExecCommand {
            request: request.clone(),
        },
        None,
        None,
        Some(&mut gate),
        None,
    )
    .unwrap();
    let started = match initial {
        ActionExecution::Observation(WorkspaceObservation::ProcessFinished { result })
        | ActionExecution::Failed {
            observation: WorkspaceObservation::ProcessFinished { result },
            ..
        } => result,
        _ => panic!("managed qualification must return a process result"),
    };
    drop(gate);
    if started.outcome != crate::ProcessOutcome::Running {
        let _ = server.join().unwrap();
        panic!("expected running native managed session: {started:?}");
    }
    assert!(
        owner_polls.get() > 0,
        "silent managed native process must service the exact calling host thread"
    );
    expected_run.set(Some(started.run_id));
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
    }
    let mut gate = ActionPermissionGate::with_execution_policy(policy, false, None)
        .with_qualified_exec_policy(&session, task_id, turn_id)
        .unwrap()
        .with_owner_wait(&mut owner_wait);
    let action = WorkspaceAction::WriteStdin {
        session_id: process_id,
        chars: "continue\n".into(),
        yield_time_ms: if review_unknown { 10_000 } else { 5_000 },
        max_output_tokens: None,
    };
    let resumed = execute_with_extensions(
        &session,
        task_id,
        turn_id,
        &action,
        None,
        None,
        Some(&mut gate),
        None,
    )
    .unwrap();
    let result = match resumed {
        ActionExecution::Observation(WorkspaceObservation::ProcessFinished { result })
        | ActionExecution::Failed {
            observation: WorkspaceObservation::ProcessFinished { result },
            ..
        } => result,
        _ => panic!("managed qualification must return a resumed process result"),
    };
    drop(gate);
    drop(owner_wait);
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
    if review_unknown {
        assert!(
            result.stdout.contains("MANAGED_OWNER_APPROVAL_DENIALS_OK"),
            "{result:?}"
        );
        assert!(registration.is_none(), "reviewer is explicitly revoked");
        let hosts: Vec<_> = reviewed
            .borrow()
            .iter()
            .map(|(host, _)| host.clone())
            .collect();
        assert_eq!(hosts, ["reject.invalid", "wrong.invalid", "stale.invalid"]);
        // No request for 127.0.0.2 (explicit deny), or the final no-channel
        // destination. Every native CONNECT returned a verified 403.
    }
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
        .write_all(format!("{MANAGED_ROUTE_PAYLOAD}{MANAGED_UNKNOWN_CONNECT_PAYLOAD}").as_bytes())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
}
