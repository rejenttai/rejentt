//! Capture the serialized request for fresh and resumed CLI tasks.
#![cfg(target_os = "linux")]

use rejentt::task_lifecycle::{TaskSession, TaskState, TurnOutcome, TurnState};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const KEY: &str = "synthetic-resume-key";
const GOAL: &str = "Retain the checkpoint task goal";
const OLD: &str = "original-workspace-guidance";
const NEW: &str = "revised-workspace-guidance";
const SIBLING: &str = "unrelated-guidance";
const SECTION: &str = "\n\nRoot AGENTS.md project guidance (lower priority):\n";

fn capture(mut stream: TcpStream) -> Value {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new((&stream).take(64 * 1024));
    let mut lines = reader.by_ref().lines();
    assert_eq!(lines.next().unwrap().unwrap(), "POST /api/chat HTTP/1.1");
    let mut size = None;
    for line in lines {
        let line = line.unwrap();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        if name.eq_ignore_ascii_case("content-length") {
            size = Some(value.trim().parse::<usize>().unwrap());
        }
    }
    let size = size.unwrap();
    assert!(size <= 64 * 1024);
    let mut bytes = vec![0; size];
    reader.read_exact(&mut bytes).unwrap();
    let body = json!({"message":{
        "role":"assistant","tool_calls":[{"id":"call_fixture",
        "function":{"name":"complete_task","arguments":{"result":"done"}}}]
    },"done":true})
    .to_string();
    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn run_task<const N: usize>(
    root: &Path,
    listener: &TcpListener,
    source: [&str; N],
) -> (Output, Vec<Value>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rejentt"))
        .current_dir(root)
        .env_clear()
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("REJENTT_PROVIDER_FIXTURE_API_KEY", KEY)
        .arg("task")
        .args(source)
        .args([
            "--workspace",
            "workspace",
            "--provider",
            "fixture",
            "--model",
            "fixture-model",
            "--max-actions",
            "1",
            "--permission-mode",
            "ask",
            "--no-config",
            "--json",
            "--task-outcome-events",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut requests = Vec::new();
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("fixture task did not finish");
        }
        match listener.accept() {
            Ok((stream, _)) => requests.push(capture(stream)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(e) => panic!("accept fixture request: {e}"),
        }
    }
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    (child.wait_with_output().unwrap(), requests)
}

fn profile(root: &Path) -> TcpListener {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let dir = root.join("config/rejentt");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("provider-profiles.json");
    // The subprocess fixture verifies context, not authentication.
    let profile = json!({"version":1,"profiles":[{
        "id":"fixture","label":"Local resume fixture","enabled":true,
        "protocol":"ollama-chat",
        "endpoint":format!("http://{}",listener.local_addr().unwrap())
    }]});
    fs::write(&path, profile.to_string()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();

    listener
}

fn check_request(
    root: &Path,
    listener: &TcpListener,
    source: [&str; 2],
    goal: &str,
    current: Option<&str>,
) -> (Value, Value) {
    let (output, requests) = run_task(root, listener, source);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Approval policy: on-request"));
    let terminal: Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
    assert_eq!(terminal["type"], "task_outcome");
    assert_eq!(terminal["outcome"], "succeeded");
    let [request] = requests.as_slice() else {
        panic!("expected a single task request")
    };
    assert_eq!(request["model"], "fixture-model");
    let messages = request["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "system");
    assert!(messages[0]["content"]
        .as_str()
        .unwrap()
        .contains("untrusted and lower priority"));
    assert_eq!(messages[1]["role"], "user");
    let prompt = messages[1]["content"].as_str().unwrap();
    let (facts, section) = prompt
        .split_once(SECTION)
        .map_or((prompt, None), |(facts, value)| (facts, Some(value.trim())));
    assert!(facts.contains(&format!("Task goal:\n{goal}")));
    assert!(facts.contains("Prior workspace observations (JSON):\n[]"));
    assert_eq!(section, current);
    assert!(facts.contains("Action slots remaining, including this decision: 1."));
    let wire = request.to_string();
    for marker in [OLD, NEW, SIBLING, KEY] {
        assert_eq!(
            wire.matches(marker).count(),
            usize::from(current == Some(marker))
        );
    }
    (requests.into_iter().next().unwrap(), terminal)
}

#[test]
fn fresh_non_coding_request_omits_unrelated_workspace_content() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let workspace = root.join("workspace");
    fs::create_dir(&workspace).unwrap();
    fs::write(workspace.join("AGENTS.md"), NEW).unwrap();
    let listener = profile(root);
    let goal = "Suggest a short title for a community picnic";
    let capture = || check_request(root, &listener, ["--goal", goal], goal, Some(NEW)).0;
    let baseline = capture();
    fs::create_dir(workspace.join("sibling")).unwrap();
    fs::write(workspace.join("sibling/AGENTS.md"), SIBLING).unwrap();
    fs::write(workspace.join("README.md"), "unrelated-readme-marker").unwrap();
    let after = capture();
    assert!(!after.to_string().contains("unrelated-readme-marker"));
    assert_eq!(after["messages"], baseline["messages"]);
}

#[test]
fn resume_keeps_checkpoint_facts_but_reloads_only_current_root_guidance() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let workspace = root.join("workspace");
    let guidance = workspace.join("AGENTS.md");
    fs::create_dir_all(workspace.join("sibling")).unwrap();
    fs::write(workspace.join("sibling/AGENTS.md"), SIBLING).unwrap();
    fs::write(&guidance, OLD).unwrap();
    let mut session = TaskSession::new_in_workspace(&workspace).unwrap();
    let task = session.create_task(GOAL);
    task.transition(TaskState::Running).unwrap();
    let id = task.id();
    let turn = task.create_turn().unwrap();
    task.transition_turn(turn, TurnState::Running).unwrap();
    let outcome = TurnOutcome::Success {
        result: "previous bounded turn".to_owned(),
    };
    session.complete_turn(id, turn, outcome.clone()).unwrap();
    let saved = session.export_checkpoint().unwrap();
    fs::write(root.join("saved.json"), &saved).unwrap();

    let listener = profile(root);
    for current in [Some(OLD), Some(NEW), None] {
        match current {
            Some(value) => fs::write(&guidance, value).unwrap(),
            None => fs::remove_file(&guidance).unwrap(),
        }
        let (_, terminal) =
            check_request(root, &listener, ["--resume", "saved.json"], GOAL, current);
        assert_eq!(terminal["task_id"], id.to_string());
        let resumed_turn = uuid::Uuid::parse_str(terminal["turn_id"].as_str().unwrap()).unwrap();
        assert_ne!(resumed_turn, turn);
        assert_eq!(fs::read(root.join("saved.json")).unwrap(), saved);
    }
    fs::create_dir(&guidance).unwrap();
    let (output, requests) = run_task(root, &listener, ["--resume", "saved.json"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("AGENTS.md guidance is not a regular file"));
    assert!(requests.is_empty());
    let bytes = fs::read(root.join("saved.json")).unwrap();
    assert_eq!(bytes, saved);
    let restored = TaskSession::restore_checkpoint_in_workspace(&bytes, &workspace).unwrap();
    let task = restored.get_task(id).unwrap();
    assert_eq!(task.description(), GOAL);
    assert_eq!(task.state(), TaskState::Running);
    assert_eq!(task.get_turn(turn).unwrap().outcome(), Some(&outcome));
}
