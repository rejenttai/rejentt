mod app_server_support;
#[path = "../examples/app_server_probe/client.rs"]
mod client;
#[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
mod managed_fixture_support;

use client::{HandshakeError, Initialize, Rejection};

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn exchange(input: &[u8], close_stdin: bool) -> Vec<u8> {
    app_server_support::exchange(
        env!("CARGO_BIN_EXE_rejentt-app-server"),
        &[],
        input,
        close_stdin,
    )
}

fn reply(input: &[u8]) -> Value {
    decode_reply(&exchange(input, true))
}

fn decode_reply(output: &[u8]) -> Value {
    assert_eq!(output.iter().filter(|&&byte| byte == b'\n').count(), 1);
    serde_json::from_slice(output).unwrap()
}

#[test]
fn a_valid_initialize_is_correlated_without_unrequested_task_access() {
    let request = br#"{"version":1,"request_id":42,"method":"initialize","optional_capabilities":["rejentt.task-history.v1","future.private-marker"]}"#;
    let mut framed = request.to_vec();
    framed.extend_from_slice(b"\n");
    assert_eq!(
        reply(&framed),
        json!({"request_id":42,"status":"ok","version":1,"capabilities":[]})
    );
}

#[test]
fn task_execution_is_advertised_only_when_requested() {
    let request = br#"{"version":1,"request_id":42,"method":"initialize","optional_capabilities":["rejentt.task-execution.v1"]}"#;
    let mut framed = request.to_vec();
    framed.extend_from_slice(b"\n");
    assert_eq!(
        reply(&framed),
        json!({"request_id":42,"status":"ok","version":1,"capabilities":["rejentt.task-execution.v1"]})
    );
}

#[test]
fn background_terminals_require_explicit_task_capability_negotiation() {
    let required_alone = br#"{"version":1,"request_id":1,"method":"initialize","required_capabilities":["rejentt.background-terminals.v1"]}
"#;
    assert_eq!(
        reply(required_alone)["code"],
        "unsupported_required_capability"
    );
    let optional_alone = br#"{"version":1,"request_id":1,"method":"initialize","optional_capabilities":["rejentt.background-terminals.v1"]}
"#;
    assert_eq!(reply(optional_alone)["capabilities"], json!([]));
    let both = br#"{"version":1,"request_id":1,"method":"initialize","required_capabilities":["rejentt.task-execution.v1","rejentt.background-terminals.v1"]}
"#;
    assert_eq!(
        reply(both)["capabilities"],
        json!([
            "rejentt.task-execution.v1",
            "rejentt.background-terminals.v1"
        ])
    );
    let request = br#"{"request_id":2,"method":"thread/backgroundTerminals/list","params":{"threadId":"00000000-0000-0000-0000-000000000001"}}
"#;
    let task_only = br#"{"version":1,"request_id":1,"method":"initialize","required_capabilities":["rejentt.task-execution.v1"]}
"#;
    for (init, code) in [
        (task_only.as_slice(), "background_terminals_not_negotiated"),
        (both.as_slice(), "thread_not_found"),
    ] {
        let input = [init, request.as_slice()].concat();
        let output = exchange(&input, true);
        let replies: Vec<Value> = output
            .split(|byte| *byte == b'\n')
            .filter(|frame| !frame.is_empty())
            .map(|frame| serde_json::from_slice(frame).unwrap())
            .collect();
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[1]["code"], code);
    }
}

#[test]
fn invalid_versions_methods_and_required_capabilities_fail_without_echo() {
    for (input, code) in [
        ("{\"version\":2,\"request_id\":7,\"method\":\"initialize\"}\n", "unsupported_version"),
        ("{\"version\":1,\"request_id\":7,\"method\":\"private-marker\"}\n", "method_not_supported"),
        ("{\"version\":1,\"request_id\":7,\"method\":\"initialize\",\"required_capabilities\":[\"rejentt.task-snapshot.v1\"]}\n", "unsupported_required_capability"),
    ] {
        assert_eq!(reply(input.as_bytes()), json!({"request_id":7,"status":"error","code":code}));
    }
    assert_eq!(
        reply(b"{\"request_id\":7,\"method\":\"private-marker\"}\n"),
        json!({"request_id":null,"status":"error","code":"invalid_request"})
    );
}

#[test]
fn framing_has_a_hard_bound_and_does_not_accept_partial_eof() {
    assert!(exchange(b"", true).is_empty());
    let request = br#"{"version":1,"request_id":3,"method":"initialize"}"#;
    assert_eq!(
        decode_reply(&exchange(request, true))["code"],
        "truncated_frame"
    );
    let mut boundary = request.to_vec();
    boundary.resize(4096, b' ');
    boundary.push(b'\n');
    assert_eq!(reply(&boundary)["status"], "ok");
    assert_eq!(reply(&vec![b'x'; 4097])["code"], "frame_too_large");
}

#[test]
fn persistent_server_rejects_reinitialization_without_dropping_the_session() {
    let input = b"{\"version\":1,\"request_id\":1,\"method\":\"initialize\"}\n{\"version\":1,\"request_id\":2,\"method\":\"initialize\"}\n";
    let output = exchange(input, true);
    let replies: Vec<Value> = output
        .split(|&byte| byte == b'\n')
        .filter(|frame| !frame.is_empty())
        .map(|frame| serde_json::from_slice(frame).unwrap())
        .collect();
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0]["request_id"], 1);
    assert_eq!(
        replies[1],
        json!({"request_id":2,"status":"error","code":"already_initialized"})
    );
}

#[test]
fn persistent_server_rejects_malformed_thread_ids_as_protocol_errors() {
    let input = concat!(
        "{\"version\":1,\"request_id\":1,\"method\":\"initialize\",\"required_capabilities\":[\"rejentt.task-execution.v1\"]}\n",
        "{\"request_id\":2,\"method\":\"turn/start\",\"params\":{\"threadId\":\"not-a-uuid\",\"message\":\"run\"}}\n",
    );
    let output = exchange(input.as_bytes(), true);
    let replies: Vec<Value> = output
        .split(|&byte| byte == b'\n')
        .filter(|frame| !frame.is_empty())
        .map(|frame| serde_json::from_slice(frame).unwrap())
        .collect();

    assert_eq!(replies.len(), 2);
    assert_eq!(
        replies[1],
        json!({
            "request_id":2,
            "status":"error",
            "code":"invalid_request"
        })
    );
}

#[test]
fn typed_client_checks_a_real_one_shot_initialize_exchange() {
    let mut request = Initialize {
        request_id: 42,
        version: 1,
        method: "initialize",
        optional_capabilities: &[],
    };
    assert_eq!(
        client::verify_initialize(exchange(&request.encode(), true).as_slice(), 42),
        Ok(())
    );

    request.version = 2;
    assert_eq!(
        client::verify_initialize(exchange(&request.encode(), true).as_slice(), 42),
        Err(HandshakeError::Rejected(Rejection::UnsupportedVersion))
    );
}

#[test]
fn typed_client_rejects_uncorrelated_or_incompatible_replies() {
    for (reply, error) in [
        (
            r#"{"request_id":99,"status":"ok","version":1,"capabilities":[]}"#,
            HandshakeError::WrongRequest,
        ),
        (
            r#"{"request_id":99,"status":"error","code":"unsupported_version"}"#,
            HandshakeError::WrongRequest,
        ),
        (
            r#"{"request_id":42,"status":"ok","version":2,"capabilities":[]}"#,
            HandshakeError::WrongVersion,
        ),
        (
            r#"{"request_id":42,"status":"ok","version":1,"capabilities":["rejentt.task-history.v1"]}"#,
            HandshakeError::InvalidReply,
        ),
        (
            r#"{"request_id":42,"status":"ok","version":1,"capabilities":[],"unexpected":true}"#,
            HandshakeError::InvalidReply,
        ),
        (
            r#"{"request_id":42,"status":"error","code":"future_unknown"}"#,
            HandshakeError::InvalidReply,
        ),
        (
            r#"{"request_id":null,"status":"error","code":"invalid_request"}"#,
            HandshakeError::InvalidReply,
        ),
    ] {
        let framed = format!("{reply}\n");
        assert_eq!(client::verify_initialize(framed.as_bytes(), 42), Err(error));
    }
}

#[test]
fn typed_client_requires_exactly_one_bounded_complete_response() {
    let valid = br#"{"request_id":42,"status":"ok","version":1,"capabilities":[]}"#;
    let extra = [valid.as_slice(), b"\n{}", b"\n"].concat();
    for bytes in [b"".as_slice(), valid.as_slice(), extra.as_slice()] {
        assert_eq!(
            client::verify_initialize(bytes, 42),
            Err(HandshakeError::InvalidFrame)
        );
    }

    let mut boundary = valid.to_vec();
    boundary.resize(4096, b' ');
    boundary.push(b'\n');
    assert_eq!(client::verify_initialize(boundary.as_slice(), 42), Ok(()));
    boundary.insert(4096, b' ');
    assert_eq!(
        client::verify_initialize(boundary.as_slice(), 42),
        Err(HandshakeError::InvalidFrame)
    );
}

#[cfg(unix)]
#[test]
fn standalone_lifetime_claim_is_stable_across_config_roots_and_rejects_overlap() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("workspace");
    let home = root.path().join("home");
    let first_config = root.path().join("config-one");
    let second_config = root.path().join("config-two");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let launch = |config: &std::path::Path, launch_home: &std::path::Path, sandbox: &str| {
        Command::new(env!("CARGO_BIN_EXE_rejentt"))
            .args([
                "task",
                "--no-config",
                "--goal",
                "stable workspace marker",
                "--max-actions",
                "2",
                "--sandbox-mode",
                sandbox,
            ])
            .current_dir(&workspace)
            .env_clear()
            .env("HOME", launch_home)
            .env("XDG_CONFIG_HOME", config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let mut first = KillOnDrop(Some(launch(&first_config, &home, "workspace-write")));
    let mut first_input = first.0.as_mut().unwrap().stdin.take().unwrap();
    let state = home.join(".config/rejentt/sessions");
    let deadline = Instant::now() + Duration::from_secs(5);
    let marker = loop {
        if let Ok(entries) = std::fs::read_dir(&state) {
            if let Some(marker) = entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .find(|path| {
                    path.extension()
                        .is_some_and(|ext| ext == "process-workspace")
                        && std::fs::read_to_string(path).is_ok_and(|text| {
                            text.starts_with("REJENTT_WORKSPACE_PROCESS_PENDING_V1")
                        })
                })
            {
                break marker;
            }
        }
        assert!(
            Instant::now() < deadline,
            "standalone host did not acquire stable marker"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    // The pending marker is published inside the admission-lock transaction.
    // Wait for the original owner to finish that transaction; observing the
    // marker alone does not prove that the lock is available to a contender.
    let lock_path = marker.with_extension("process-workspace-lock");
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    let lock_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            first.0.as_mut().unwrap().try_wait().unwrap().is_none(),
            "first standalone host exited before overlap"
        );
        match fs2::FileExt::try_lock_exclusive(&lock) {
            Ok(()) => break,
            Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
                assert!(
                    Instant::now() < lock_deadline,
                    "standalone admission transaction did not release its lock"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("could not inspect standalone admission lock: {error}"),
        }
    }
    let pending = std::fs::read_to_string(&marker).unwrap();
    assert!(pending.starts_with("REJENTT_WORKSPACE_PROCESS_PENDING_V1 "));
    let run_with_sandbox =
        |config: &std::path::Path, launch_home: &std::path::Path, sandbox: &str| {
            let mut child = KillOnDrop(Some(launch(config, launch_home, sandbox)));
            if let Some(mut input) = child.0.as_mut().unwrap().stdin.take() {
                let _ = input.write_all(b"create protected.txt fixture\ncomplete done\n");
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            while child.0.as_mut().unwrap().try_wait().unwrap().is_none() {
                assert!(
                    Instant::now() < deadline,
                    "standalone contender did not exit"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            child.wait_with_output()
        };
    let run = |config: &std::path::Path, launch_home: &std::path::Path| {
        run_with_sandbox(config, launch_home, "workspace-write")
    };
    // A contender while the transaction lock is held must fail closed
    // independently of the durable pending-owner check that follows.
    let denied = run(&second_config, &home);
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(
        !denied.status.success(),
        "busy admission unexpectedly succeeded"
    );
    assert!(
        stderr.contains("workspace process admission is busy"),
        "{stderr}"
    );
    assert!(!workspace.join("protected.txt").exists());
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), pending);
    fs2::FileExt::unlock(&lock).unwrap();
    drop(lock);
    assert!(first.0.as_mut().unwrap().try_wait().unwrap().is_none());

    let denied = run(&second_config, &home);
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(!denied.status.success());
    assert!(stderr.contains("unconfirmed process cleanup"), "{stderr}");
    assert!(!workspace.join("protected.txt").exists());
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), pending);
    let home_alias = root.path().join("alias-home");
    std::os::unix::fs::symlink(&home, &home_alias).unwrap();
    let denied = run(&second_config, &home_alias);
    assert!(
        !denied.status.success(),
        "same physical home alias bypassed durable claim"
    );
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(stderr.contains("unconfirmed process cleanup"), "{stderr}");
    assert!(!workspace.join("protected.txt").exists());
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), pending);
    assert!(first.0.as_mut().unwrap().try_wait().unwrap().is_none());
    first_input.write_all(b"complete first\n").unwrap();
    drop(first_input);
    assert!(first.wait_with_output().status.success());
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "REJENTT_PROCESS_LIFETIME_CLEAR_V1\n"
    );
    let clear = "REJENTT_PROCESS_LIFETIME_CLEAR_V1\n";
    let inside = workspace.join("unsafe-config");
    // Writable task admission now independently protects owner settings
    // before the standalone lifetime transaction. Read-only admission
    // skips that writable-authority guard, so it must still be refused by
    // the private lifetime boundary itself.
    for (sandbox, expected) in [
        (
            "workspace-write",
            "owner settings must be outside the writable task workspace",
        ),
        (
            "read-only",
            "private process lifetime state must be outside the task workspace",
        ),
    ] {
        let denied = run_with_sandbox(&inside, &home, sandbox);
        let stderr = String::from_utf8_lossy(&denied.stderr);
        assert!(!denied.status.success(), "{sandbox}: {stderr}");
        assert!(stderr.contains(expected), "{sandbox}: {stderr}");
        assert!(
            !inside.exists(),
            "{sandbox} created private state inside workspace"
        );
        assert!(!workspace.join("protected.txt").exists());
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), clear);
    }
    std::fs::create_dir(&inside).unwrap();
    let alias = root.path().join("alias-config");
    std::os::unix::fs::symlink(&inside, &alias).unwrap();
    for (sandbox, expected) in [
        (
            "workspace-write",
            "owner settings must be outside the writable task workspace",
        ),
        (
            "read-only",
            "private process lifetime state must be outside the task workspace",
        ),
    ] {
        let denied = run_with_sandbox(&alias, &home, sandbox);
        let stderr = String::from_utf8_lossy(&denied.stderr);
        assert!(!denied.status.success(), "{sandbox}: {stderr}");
        assert!(stderr.contains(expected), "{sandbox}: {stderr}");
        assert_eq!(std::fs::read_link(&alias).unwrap(), inside);
        assert!(std::fs::read_dir(&inside).unwrap().next().is_none());
        assert!(!workspace.join("protected.txt").exists());
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), clear);
    }
    let unsafe_home = workspace.join("unsafe-home");
    let denied = run(&second_config, &unsafe_home);
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(!denied.status.success(), "{stderr}");
    assert!(
        stderr.contains("private process lifetime state must be outside the task workspace"),
        "{stderr}"
    );
    assert!(!unsafe_home.exists());
    assert!(!workspace.join("protected.txt").exists());
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), clear);
    // The final target is outside, but the writable middle link would let
    // a model retarget the supposedly stable home/claim path.
    let chooser = workspace.join("chooser");
    std::os::unix::fs::symlink(&home, &chooser).unwrap();
    let chained_home = root.path().join("chained-home");
    std::os::unix::fs::symlink(&chooser, &chained_home).unwrap();
    let denied = run(&second_config, &chained_home);
    assert!(
        !denied.status.success(),
        "chained HOME path enters workspace"
    );
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(
        stderr.contains("private process lifetime state must be outside the task workspace"),
        "{stderr}"
    );
    assert_eq!(std::fs::read_link(&chooser).unwrap(), home);
    assert_eq!(std::fs::read_link(&chained_home).unwrap(), chooser);
    assert!(!workspace.join("protected.txt").exists());
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), clear);
    let success = run(&second_config, &home);
    assert!(
        success.status.success(),
        "different config root after verified cleanup: {success:?}"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("protected.txt")).unwrap(),
        "fixture"
    );
}

#[cfg(unix)]
#[test]
fn restarted_app_server_cannot_bypass_persisted_workspace_lifetime() {
    use std::os::unix::fs::OpenOptionsExt;
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("workspace");
    let config = root.path().join("config");
    let home = root.path().join("home");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(config.join("rejentt")).unwrap();
    std::fs::write(
        config.join("rejentt/config.toml"),
        "provider = \"ollama\"\nmodel = \"qwen3\"\n",
    )
    .unwrap();
    let open = || {
        let mut child = KillOnDrop(Some(
            Command::new(env!("CARGO_BIN_EXE_rejentt-app-server"))
                .args([
                    "--sandbox-mode",
                    "workspace-write",
                    "--approval-policy",
                    "untrusted",
                ])
                .current_dir(&workspace)
                .env_clear()
                .env("HOME", &home)
                .env("XDG_CONFIG_HOME", &config)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        ));
        let mut stdin = child.0.as_mut().unwrap().stdin.take().unwrap();
        let stdout = child.0.as_mut().unwrap().stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if line.ok().is_none_or(|line| tx.send(line).is_err()) {
                    break;
                }
            }
        });
        write_frame(
            &mut stdin,
            json!({"request_id":1,"method":"initialize","version":1,"required_capabilities":["rejentt.task-execution.v1","rejentt.background-terminals.v1"]}),
        );
        assert_eq!(next_message(&rx, &mut child)["status"], "ok");
        write_frame(
            &mut stdin,
            json!({"request_id":2,"method":"thread/start","params":{}}),
        );
        let thread = next_message(&rx, &mut child)["thread"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        (child, stdin, rx, reader, thread)
    };
    let (mut first, first_input, _, first_reader, old_thread) = open();
    drop(first_input);
    assert!(first.wait_with_output().status.success());
    first_reader.join().unwrap();
    // A previous process could have crashed after its legacy per-thread
    // write-ahead record. Do not fabricate a process handle or clear it.
    let marker = config
        .join("rejentt/sessions")
        .join(format!("{old_thread}.process-lifetime"));
    assert!(marker.with_extension("json").is_file());
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&marker)
        .unwrap()
        .write_all(b"REJENTT_PROCESS_LIFETIME_PENDING_V1\n")
        .unwrap();
    let (mut second, mut second_input, rx, second_reader, new_thread) = open();
    assert_ne!(new_thread, old_thread);
    write_frame(
        &mut second_input,
        json!({"request_id":3,"method":"turn/start","params":{"threadId":new_thread,"message":"must not admit with unknown cleanup"}}),
    );
    assert_eq!(next_message(&rx, &mut second)["accepted"], true);
    let completion = next_message(&rx, &mut second);
    assert_eq!(
        completion["method"], "turn/completed",
        "new turn must not begin: {completion}"
    );
    assert_eq!(completion["params"]["result"]["status"], "failed");
    assert_eq!(
        completion["params"]["result"]["code"],
        "workspace_process_cleanup_pending"
    );
    assert_eq!(
        completion["params"]["result"]["backgroundCleanupPending"],
        true
    );
    assert_eq!(
        std::fs::read(&marker).unwrap(),
        b"REJENTT_PROCESS_LIFETIME_PENDING_V1\n"
    );
    let run_cli = |directory: &std::path::Path| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rejentt"))
            .args([
                "task",
                "--no-config",
                "--goal",
                "workspace guard fixture",
                "--max-actions",
                "2",
            ])
            .current_dir(directory)
            .env_clear()
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(mut input) = child.stdin.take() {
            let _ = input.write_all(
                b"create guard-proof.txt native guard fixture\ncomplete fixture complete\n",
            );
        }
        child.wait_with_output().unwrap()
    };
    let denied = run_cli(&workspace);
    assert!(
        !denied.status.success(),
        "standalone CLI bypassed prior retained claim"
    );
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("unconfirmed process cleanup"),
        "actual CLI denial: {:?}",
        denied
    );
    assert!(!workspace.join("guard-proof.txt").exists());
    let other_workspace = root.path().join("other-workspace");
    std::fs::create_dir_all(&other_workspace).unwrap();
    let allowed = run_cli(&other_workspace);
    assert!(
        allowed.status.success(),
        "different workspace CLI denied: {:?}",
        allowed
    );
    assert_eq!(
        std::fs::read_to_string(other_workspace.join("guard-proof.txt")).unwrap(),
        "native guard fixture"
    );
    drop(second_input);
    assert!(second.wait_with_output().status.success());
    second_reader.join().unwrap();
}

#[test]
#[cfg_attr(
    windows,
    ignore = "requires native MXC; full Windows qualification runs this exact fixture"
)]
fn task_execution_uses_the_host_selected_native_sandbox() {
    verify_native_sandbox(false, false);
}

#[test]
#[cfg_attr(
    windows,
    ignore = "requires native MXC; full Windows qualification runs this exact fixture"
)]
fn background_terminals_use_the_same_native_sandbox_across_turns() {
    verify_native_sandbox(true, false);
}

#[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
#[test]
#[ignore = "requires a suitable native Linux host and installed runner"]
fn ordinary_managed_app_server_retains_native_owner_denial_across_turns() {
    verify_native_sandbox(true, true);
}

// Both ignored Windows native fixtures may provision host state. They
// must run only under the exact captured disposable Windows CI authority,
// never a developer's ordinary `cargo test -- --ignored` or temp fallback.
struct WindowsFixtureCapture {
    real: bool,
    actions: bool,
    hosted: bool,
    runner_temp: Option<std::path::PathBuf>,
    test_root: Option<std::path::PathBuf>,
    state_dir: Option<std::path::PathBuf>,
}

impl WindowsFixtureCapture {
    fn required_root(self) -> Result<std::path::PathBuf, &'static str> {
        if !self.real || !self.actions || !self.hosted {
            return Err("native Windows App Server requires REJENTT_REAL_SANDBOX=1 on the disposable GitHub-hosted runner");
        }
        let temp = self
            .runner_temp
            .filter(|path| path.is_absolute())
            .ok_or("missing absolute RUNNER_TEMP")?;
        let root = temp.join("rejentt-native-mxc-sandbox");
        let state = temp.join("rejentt-native-mxc-host-state");
        if self.test_root.as_deref() != Some(root.as_path())
            || self.state_dir.as_deref() != Some(state.as_path())
        {
            return Err("native Windows App Server fixture root does not match captured host-state authority");
        }
        verify_fixture_directory(&temp, true)?;
        verify_fixture_directory(&state, true)?;
        verify_fixture_directory(&root, false)?;
        let canonical_temp =
            std::fs::canonicalize(&temp).map_err(|_| "runner temp cannot be verified")?;
        if std::fs::canonicalize(&state)
            .map_err(|_| "captured host-state directory cannot be verified")?
            != canonical_temp.join("rejentt-native-mxc-host-state")
        {
            return Err("captured host-state directory aliases a different path");
        }
        if root.exists()
            && std::fs::canonicalize(&root)
                .map_err(|_| "captured fixture root cannot be verified")?
                != canonical_temp.join("rejentt-native-mxc-sandbox")
        {
            return Err("captured fixture root aliases a different path");
        }
        for name in [
            "accounts-before.json",
            "temp-acl-before.json",
            "firewall-profiles-before.json",
            "firewall-rules-before.json",
            "wfp-policy-before.sha256",
            "wfp-policy-before.count",
            "wfp-policy-before.categories.json",
            "wfp-policy-before.identities.json",
        ] {
            let path = state.join(name);
            let metadata = std::fs::symlink_metadata(&path)
                .map_err(|_| "native Windows host-state capture baseline is incomplete")?;
            if !metadata.is_file() || fixture_path_is_link(&metadata) || metadata.len() == 0 {
                return Err("native Windows host-state capture baseline is invalid");
            }
        }
        Ok(root)
    }
}

fn fixture_path_is_link(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        metadata.file_type().is_symlink()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

fn verify_fixture_directory(path: &std::path::Path, must_exist: bool) -> Result<(), &'static str> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !fixture_path_is_link(&metadata) => Ok(()),
        Err(cause) if !must_exist && cause.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err("native Windows fixture directory is missing or aliases a different path"),
    }
}

#[test]
fn windows_native_app_server_fixture_gate_refuses_uncaptured_host_state() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("rejentt-native-mxc-sandbox");
    let state = temp.path().join("rejentt-native-mxc-host-state");
    let capture = |real, actions, hosted, test_root| WindowsFixtureCapture {
        real,
        actions,
        hosted,
        runner_temp: Some(temp.path().to_path_buf()),
        test_root,
        state_dir: Some(state.clone()),
    };
    assert!(capture(false, true, true, Some(root.clone()))
        .required_root()
        .is_err());
    assert!(capture(true, false, true, Some(root.clone()))
        .required_root()
        .is_err());
    assert!(capture(true, true, false, Some(root.clone()))
        .required_root()
        .is_err());
    assert!(capture(true, true, true, None).required_root().is_err());
    assert!(capture(true, true, true, Some(temp.path().join("other")))
        .required_root()
        .is_err());
    assert!(capture(true, true, true, Some(root.clone()))
        .required_root()
        .is_err());
    std::fs::create_dir(&state).unwrap();
    assert!(capture(true, true, true, Some(root.clone()))
        .required_root()
        .is_err());
    assert!(
        !root.exists(),
        "pure refusal must not create or provision fixture state"
    );
    // This is only a pure filesystem gate regression, not a native capture
    // or an authorization to launch/provision. The real CI capture tool
    // independently verifies actual account/ACL/firewall/WFP snapshots.
    for name in [
        "accounts-before.json",
        "temp-acl-before.json",
        "firewall-profiles-before.json",
        "firewall-rules-before.json",
        "wfp-policy-before.sha256",
        "wfp-policy-before.count",
        "wfp-policy-before.categories.json",
        "wfp-policy-before.identities.json",
    ] {
        std::fs::write(state.join(name), "path-only gate fixture").unwrap();
    }
    assert_eq!(
        capture(true, true, true, Some(root.clone()))
            .required_root()
            .unwrap(),
        root
    );
    assert!(!root.exists());
}

fn verify_native_sandbox(background: bool, managed: bool) {
    static FIXTURE_PORT: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _port = FIXTURE_PORT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(windows)]
    let root = WindowsFixtureCapture {
        real: std::env::var("REJENTT_REAL_SANDBOX").as_deref() == Ok("1"),
        actions: std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true"),
        hosted: std::env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted"),
        runner_temp: std::env::var_os("RUNNER_TEMP").map(std::path::PathBuf::from),
        test_root: std::env::var_os("REJENTT_WINDOWS_SANDBOX_TEST_ROOT")
            .map(std::path::PathBuf::from),
        state_dir: std::env::var_os("REJENTT_WINDOWS_SANDBOX_STATE_DIR")
            .map(std::path::PathBuf::from),
    }
    .required_root()
    .expect("refusing native Windows App Server launch without exact captured cleanup authority");
    #[cfg(not(windows))]
    let temporary_root = tempfile::tempdir().unwrap();
    #[cfg(not(windows))]
    let root = temporary_root.path().to_path_buf();
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    if managed {
        use std::os::unix::fs::PermissionsExt;
        // The managed runner validates the install path's ancestry.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("protect managed fixture root");
    }
    let workspace = root.join(if background {
        "app-server-background-workspace"
    } else {
        "app-server-workspace"
    });
    // Existing verified cleanup removes the root/config/rejentt native state
    // used by all captured fixtures. Do not provision a second config root.
    let config_home = root.join("config");
    let home = root.join(if background {
        "app-server-background-home"
    } else {
        "home"
    });
    #[cfg(windows)]
    {
        assert!(
            !workspace.exists() && !home.exists(),
            "refusing to reuse native Windows App Server fixture workspace/home"
        );
        verify_fixture_directory(&config_home, false).unwrap();
        verify_fixture_directory(&config_home.join("rejentt"), false).unwrap();
    }
    std::fs::create_dir_all(&workspace).unwrap();
    // WorkspaceWrite must actually load the pinned root guidance through the
    // shared runtime. ReadOnly must preserve its no-implicit-read contract.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(workspace.join("AGENTS.md"))
        .unwrap()
        .write_all(NATIVE_GUIDANCE_MARKER.as_bytes())
        .unwrap();
    std::fs::create_dir_all(config_home.join("rejentt")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let config_path = config_home.join("rejentt/config.toml");
    let model_config: &[u8] = if managed {
        b"provider = \"ollama\"\nmodel = \"qwen3\"\n[features.network_proxy]\nenabled = true\n"
    } else {
        b"provider = \"ollama\"\nmodel = \"qwen3\"\n"
    };
    match std::fs::symlink_metadata(&config_path) {
        Ok(metadata) => {
            assert!(metadata.is_file() && !fixture_path_is_link(&metadata));
            assert_eq!(
                std::fs::read(&config_path).unwrap(),
                model_config,
                "refusing to overwrite non-fixture settings"
            );
        }
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&config_path)
                .unwrap()
                .write_all(model_config)
                .unwrap();
        }
        Err(cause) => panic!("cannot verify fixture config: {cause}"),
    }
    #[cfg(unix)]
    if managed {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            config_home.join("rejentt"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let rules = config_home.join("rejentt/rules");
        std::fs::create_dir(&rules).unwrap();
        std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o700)).unwrap();
        let rule = rules.join("owner.rules");
        std::fs::write(
            &rule,
            r#"network_rule(host = "127.0.0.1", protocol = "http", decision = "allow")"#,
        )
        .unwrap();
        std::fs::set_permissions(&rule, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let provider = bind_native_model_fixture();
    provider.set_nonblocking(true).unwrap();
    let (stop_provider, stop_receiver) = mpsc::channel::<()>();
    let provider_workspace = workspace.clone();
    let (launch_evidence, launched) = mpsc::channel::<(NativeGoal, i64)>();
    let provider_trace = std::sync::Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
    let trace = std::sync::Arc::clone(&provider_trace);
    let provider_thread = std::thread::spawn(move || {
        let mut requests = Vec::new();
        let mut paths = Vec::new();
        let mut task_requests = 0;
        let mut native_model = NativeModelFixture {
            managed,
            ..NativeModelFixture::default()
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match stop_receiver.try_recv() {
                Ok(()) | Err(mpsc::TryRecvError::Disconnected) => break,
                Err(mpsc::TryRecvError::Empty) if Instant::now() >= deadline => break,
                Err(mpsc::TryRecvError::Empty) => {}
            }
            match provider.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_nonblocking(false)
                        .expect("accepted provider streams should use blocking reads");
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .expect("bound provider fixture reads");
                    trace
                        .lock()
                        .unwrap()
                        .push("accepted local model connection");
                    let (path, request) = read_provider_request(&mut stream).unwrap();
                    paths.push(path.clone());
                    trace.lock().unwrap().push(match path.as_str() {
                        "/api/tags" => "model catalog request",
                        "/api/show" => "model capability request",
                        "/api/chat" => "model chat request",
                        _ => "unexpected local model path",
                    });
                    if path == "/api/tags" {
                        let response = json!({"models":[{"name":"qwen3"}]}).to_string();
                        write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
                        continue;
                    }
                    if path == "/api/show" {
                        let response = json!({"thinking":{"values":[false]}}).to_string();
                        write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
                        continue;
                    }
                    assert_eq!(path, "/api/chat");
                    requests.push(request);
                    let response = if requests.last().is_some_and(|request| {
                        request
                            .get("tools")
                            .and_then(Value::as_array)
                            .is_some_and(|tools| !tools.is_empty())
                    }) {
                        task_requests += 1;
                        let has_guidance =
                            contains_text(requests.last().unwrap(), NATIVE_GUIDANCE_MARKER);
                        trace.lock().unwrap().push(if has_guidance {
                            "task request with fixture root guidance"
                        } else {
                            "task request without fixture root guidance"
                        });
                        assert_eq!(
                            has_guidance, background,
                            "native fixture root guidance must be present only for WorkspaceWrite"
                        );
                        let (name, arguments) = native_model.action(
                            background,
                            &provider_workspace,
                            requests.last().unwrap(),
                            &launch_evidence,
                        );
                        json!({
                            "message": {
                                "role": "assistant",
                                "tool_calls": [{
                                    "id": format!("app_server_call_{task_requests}"),
                                    "function": {"name": name, "arguments": arguments}
                                }]
                            },
                            "done": true
                        })
                    } else {
                        trace.lock().unwrap().push("tool-free metadata request");
                        json!({
                            "message": {
                                "role": "assistant",
                                "content": "{\"title\":\"Process check\"}"
                            },
                            "done": true
                        })
                    };
                    let response = response.to_string();
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("provider fixture accept failed: {error}"),
            }
        }
        (requests, paths)
    });
    // Keep the listener owned until its worker has actually exited, even if
    // a native assertion panics. The lock above is held through this drop.
    let mut provider_worker = NativeProviderWorker {
        stop: stop_provider,
        worker: Some(provider_thread),
    };

    let app_server = std::path::PathBuf::from(env!("CARGO_BIN_EXE_rejentt-app-server"));
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    let helper_mode = managed.then(managed_fixture_support::HelperMode::from_env);
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    let app_server = if managed {
        use std::os::unix::fs::PermissionsExt;
        let install = root.join("installed");
        std::fs::create_dir(&install).unwrap();
        std::fs::set_permissions(&install, std::fs::Permissions::from_mode(0o700)).unwrap();
        let installed_server = install.join("rejentt-app-server");
        std::fs::copy(&app_server, &installed_server).unwrap();
        std::fs::set_permissions(&installed_server, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let source = std::path::Path::new(env!("CARGO_BIN_EXE_rejentt-sandbox-runner"));
        let runner = install.join("rejentt-sandbox-runner");
        std::fs::copy(source, &runner).unwrap();
        std::fs::set_permissions(&runner, std::fs::Permissions::from_mode(0o755)).unwrap();
        helper_mode
            .expect("managed helper selected")
            .stage(source, &install);
        installed_server
    } else {
        app_server
    };
    let mut command = Command::new(app_server);
    command
        .args([
            "--sandbox-mode",
            if background {
                "workspace-write"
            } else {
                "read-only"
            },
            "--network-policy",
            "restricted",
            "--approval-policy",
            "untrusted",
        ])
        .current_dir(&workspace)
        .env_clear()
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home);
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    if let Some(mode) = helper_mode {
        mode.configure(&mut command);
    }
    // Keep an isolated config while supplying the minimum native Windows
    // process environment. SystemRoot and the standard per-user/temp paths
    // are part of the platform execution contract, not model credentials.
    #[cfg(windows)]
    for name in [
        "SystemRoot",
        "WINDIR",
        "PATH",
        "TEMP",
        "TMP",
        "COMSPEC",
        "PATHEXT",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    #[cfg(windows)]
    {
        // Windows resolves the Rejentt config from APPDATA rather than XDG. Keep
        // the fixture isolated from the runner user's real profile and config.
        let local_app_data = home.join("AppData/Local");
        std::fs::create_dir_all(&local_app_data).unwrap();
        // MXC's launcher requires the host system drive as well as
        // LOCALAPPDATA. env_clear() otherwise drops SystemDrive before the
        // App Server reaches the native backend, failing before payload spawn.
        let system_drive = std::env::var_os("SystemDrive")
            .filter(|value| !value.is_empty())
            .expect("the native Windows host must provide SystemDrive");
        command
            .env("SystemDrive", system_drive)
            .env("USERPROFILE", &home)
            .env("APPDATA", &config_home)
            .env("LOCALAPPDATA", &local_app_data);
    }
    let mut child = KillOnDrop(Some(
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let mut stdin = child.0.as_mut().unwrap().stdin.take().unwrap();
    let stdout = child.0.as_mut().unwrap().stdout.take().unwrap();
    let (lines, line_receiver) = mpsc::channel::<String>();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            match line {
                Ok(line) => {
                    if lines.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    write_frame(
        &mut stdin,
        json!({
            "request_id": 1,
            "method": "initialize",
            "version": 1,
            "required_capabilities": if background { vec!["rejentt.task-execution.v1","rejentt.background-terminals.v1"] } else { vec!["rejentt.task-execution.v1"] }
        }),
    );
    assert_eq!(next_message(&line_receiver, &mut child)["status"], "ok");
    write_frame(
        &mut stdin,
        json!({"request_id":2,"method":"thread/start","params":{}}),
    );
    let thread_reply = next_message(&line_receiver, &mut child);
    let thread_id = thread_reply["thread"]["id"]
        .as_str()
        .unwrap_or_else(|| {
            panic!("App Server did not resolve the host model route: {thread_reply}")
        })
        .to_owned();
    write_frame(
        &mut stdin,
        json!({
            "request_id": 3,
            "method": "turn/start",
            "params": {"threadId": thread_id, "message": FIRST_NATIVE_GOAL}
        }),
    );

    let mut approval_requested = false;
    let mut network_denied = false;
    let mut exec_command_selected = false;
    let mut observed_phases = Vec::new();
    let mut observed_events = Vec::new();
    let completed = loop {
        let message = next_message(&line_receiver, &mut child);
        if message["method"] == "turn/event" {
            let phase = message["params"]["event"]["phase"].clone();
            if phase["type"] == "action_selected" && phase["operation"] == "exec_command" {
                exec_command_selected = true;
            }
            observed_phases.push(phase);
            observed_events.push(message["params"]["event"].clone());
        }
        match message["method"].as_str() {
            Some("approval/requested") => {
                assert!(!approval_requested, "one command gets one approval request");
                approval_requested = true;
                write_frame(
                    &mut stdin,
                    json!({
                        "request_id": 4,
                        "method": "approval/respond",
                        "params": {
                            "approvalId": message["params"]["approvalId"],
                            "approved": true
                        }
                    }),
                );
                assert_eq!(next_message(&line_receiver, &mut child)["accepted"], true);
            }
            Some("network_approval/requested") if managed => {
                assert!(!network_denied, "one live unknown destination request");
                network_denied = true;
                let params = &message["params"];
                assert_eq!(params["host"], "owner-review.invalid");
                assert_eq!(params["port"], 443);
                assert_eq!(params["turnRequestId"], 3);
                assert_eq!(params["sessionId"], thread_id);
                assert_eq!(params["currentTaskId"], params["originTaskId"]);
                assert_eq!(params["currentTurnId"], params["originTurnId"]);
                write_frame(
                    &mut stdin,
                    json!({
                        "request_id": 400, "method":"network_approval/respond",
                        "params": {
                            "approvalId":params["approvalId"],
                            "turnRequestId":params["turnRequestId"],
                            "sessionId":params["sessionId"],
                            "currentTaskId":params["currentTaskId"],
                            "currentTurnId":params["currentTurnId"],
                            "originTaskId":params["originTaskId"],
                            "originTurnId":params["originTurnId"],
                            "runId":params["runId"],
                            "approved":false
                        }
                    }),
                );
                assert_eq!(next_message(&line_receiver, &mut child)["accepted"], true);
            }
            Some("turn/completed") => break message,
            _ => {}
        }
    };
    if managed {
        assert!(
            network_denied,
            "native managed request never reached actual App Server owner: completed={completed}; observed phases={observed_phases:?}; observed events={observed_events:?}"
        );
    }
    let completed = if background {
        assert_eq!(
            completed["params"]["result"]["status"], "completed",
            "first background turn: {completed}; observed phases={observed_phases:?}; observed events={observed_events:?}; provider trace={:?}",
            provider_trace.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
        );
        write_frame(
            &mut stdin,
            json!({"request_id":5,"method":"thread/backgroundTerminals/list","params":{"threadId":thread_id,"limit":1}}),
        );
        let list = next_message(&line_receiver, &mut child);
        assert_eq!(
            list["data"].as_array().unwrap().len(),
            1,
            "actual retained process list: {list}"
        );
        assert_eq!(list["data"][0]["exited"], false);
        for field in ["originTaskId", "originTurnId"] {
            let value = list["data"][0][field]
                .as_str()
                .expect("origin identity string");
            assert!(
                uuid::Uuid::parse_str(value).is_ok(),
                "invalid {field}: {value}"
            );
        }
        let process_id = list["data"][0]["processId"].as_str().unwrap().to_owned();
        assert_eq!(
            launched.recv_timeout(Duration::from_secs(1)).unwrap(),
            (NativeGoal::Start, process_id.parse::<i64>().unwrap()),
            "list must expose the exact process that yielded in the first turn"
        );
        write_frame(
            &mut stdin,
            json!({"request_id":6,"method":"thread/backgroundTerminals/list","params":{"threadId":thread_id,"cursor":process_id}}),
        );
        assert_eq!(next_message(&line_receiver, &mut child)["data"], json!([]));
        write_frame(
            &mut stdin,
            json!({"request_id":7,"method":"turn/start","params":{"threadId":thread_id,"message":COLLECT_NATIVE_GOAL}}),
        );
        let mut fresh_approval = false;
        let second = loop {
            let message = next_message(&line_receiver, &mut child);
            match message["method"].as_str() {
                Some("approval/requested") => {
                    assert!(!fresh_approval);
                    assert!(message["params"]["action"]
                        .as_str()
                        .unwrap()
                        .contains("app-server-input"));
                    fresh_approval = true;
                    write_frame(
                        &mut stdin,
                        json!({"request_id":8,"method":"approval/respond","params":{"approvalId":message["params"]["approvalId"],"approved":true}}),
                    );
                    assert_eq!(next_message(&line_receiver, &mut child)["accepted"], true);
                }
                Some("turn/completed") => break message,
                _ => {}
            }
        };
        assert_eq!(
            second["params"]["result"]["status"], "completed",
            "actual retained collection: {second}"
        );
        assert!(
            fresh_approval,
            "retained process input was freshly authorized"
        );
        write_frame(
            &mut stdin,
            json!({"request_id":9,"method":"thread/backgroundTerminals/list","params":{"threadId":thread_id}}),
        );
        assert_eq!(next_message(&line_receiver, &mut child)["data"], json!([]));
        write_frame(
            &mut stdin,
            json!({"request_id":10,"method":"thread/backgroundTerminals/terminate","params":{"threadId":thread_id,"processId":process_id}}),
        );
        assert_eq!(
            next_message(&line_receiver, &mut child)["terminated"],
            false
        );
        write_frame(
            &mut stdin,
            json!({"request_id":11,"method":"turn/start","params":{"threadId":thread_id,"message":TERMINATE_NATIVE_GOAL}}),
        );
        let mut third_approval = false;
        let mut third_events = Vec::new();
        loop {
            let message = next_message(&line_receiver, &mut child);
            if message["method"] == "turn/event" {
                third_events.push(message["params"]["event"].clone());
            }
            match message["method"].as_str() {
                Some("approval/requested") => {
                    assert!(
                        !third_approval,
                        "one new native launch must receive one fresh approval"
                    );
                    third_approval = true;
                    write_frame(
                        &mut stdin,
                        json!({"request_id":12,"method":"approval/respond","params":{"approvalId":message["params"]["approvalId"],"approved":true}}),
                    );
                    assert_eq!(next_message(&line_receiver, &mut child)["accepted"], true);
                }
                Some("turn/completed") => {
                    assert_eq!(
                        message["params"]["result"]["status"], "completed",
                        "second background process: {message}; events={third_events:?}"
                    );
                    break;
                }
                _ => {}
            }
        }
        write_frame(
            &mut stdin,
            json!({"request_id":13,"method":"thread/backgroundTerminals/list","params":{"threadId":thread_id}}),
        );
        let list = next_message(&line_receiver, &mut child);
        assert!(
            third_approval,
            "third turn did not request a native launch approval; events={third_events:?}"
        );
        let (goal, expected_id) = launched.recv_timeout(Duration::from_secs(1))
            .unwrap_or_else(|cause| panic!("third turn never returned real Running evidence: {cause}; list={list}; events={third_events:?}"));
        assert_eq!(goal, NativeGoal::Terminate);
        assert_ne!(
            expected_id.to_string(),
            process_id,
            "the new native process has its own ID"
        );
        assert_eq!(list["data"].as_array().unwrap().len(), 1, "actual second retained native process missing: {list}; id={expected_id}; events={third_events:?}");
        assert_eq!(list["data"][0]["processId"], expected_id.to_string());
        assert_eq!(list["data"][0]["exited"], false);
        write_frame(
            &mut stdin,
            json!({"request_id":14,"method":"thread/backgroundTerminals/terminate","params":{"threadId":thread_id,"processId":list["data"][0]["processId"]}}),
        );
        let terminated = next_message(&line_receiver, &mut child);
        assert_eq!(
            terminated["terminated"], true,
            "actual native cleanup: {terminated}"
        );
        assert_eq!(terminated["settlements"][0]["cleanupConfirmed"], true);
        assert_eq!(terminated["cleanupPending"], false);
        write_frame(
            &mut stdin,
            json!({"request_id":15,"method":"thread/backgroundTerminals/clean","params":{"threadId":thread_id}}),
        );
        assert_eq!(
            next_message(&line_receiver, &mut child)["cleanupPending"],
            false
        );
        second
    } else {
        completed
    };
    drop(stdin);
    let output = child.wait_with_output();
    reader.join().unwrap();
    let (requests, provider_paths) = provider_worker.finish();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let advertised_tools_by_request: Vec<Vec<String>> = requests
        .iter()
        .map(|request| {
            request
                .get("tools")
                .and_then(Value::as_array)
                .map(|tools| {
                    tools
                        .iter()
                        .filter_map(|tool| tool.pointer("/function/name")?.as_str())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect();
    assert!(
        exec_command_selected,
        "the process command reached Runtime; observed phases={observed_phases:?}; observed events={observed_events:?}; completed={completed}; provider paths={provider_paths:?}; advertised tools per request={advertised_tools_by_request:?}; app-server exit={:?}; stderr={stderr}",
        output.status
    );
    assert!(
        approval_requested,
        "untrusted approval must reach the host; completed={completed}; provider paths={provider_paths:?}; advertised tools per request={advertised_tools_by_request:?}; app-server exit={:?}; stderr={stderr}",
        output.status
    );
    if completed["params"]["result"]["status"] != "completed" {
        eprintln!(
            "Native App Server failure evidence: completed={completed}; observed phases={observed_phases:?}; observed events={observed_events:?}; provider paths={provider_paths:?}; provider request count={}; advertised tools per request={advertised_tools_by_request:?}; app-server exit={:?}; stderr={stderr}",
            requests.len(),
            output.status
        );
    }
    assert_eq!(
        completed["params"]["result"]["status"], "completed",
        "the process result must return through the retained chat session: {completed}; observed phases={observed_phases:?}; observed events={observed_events:?}; provider paths={provider_paths:?}; advertised tools per request={advertised_tools_by_request:?}; app-server exit={:?}; stderr={stderr}",
        output.status
    );
    assert!(output.status.success());
    assert!(
        output.stderr.is_empty(),
        "unexpected App Server stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        requests.len() >= 4,
        "the process result returned to Runtime; requests={}, completed={completed}",
        requests.len()
    );
    if managed {
        assert!(
            requests
                .iter()
                .any(|request| contains_text(request, "MANAGED_OWNER_DENIED")),
            "actual managed owner denial missing from process output"
        );
    }
    if background {
        assert!(
            requests
                .iter()
                .any(|request| contains_text(request, "app-server-native-app-server-input")),
            "actual retained native output missing"
        );
    }
    assert!(
        requests
            .iter()
            .any(|request| { contains_text(request, "\"cleanup_confirmed\":true") }),
        "the resumed process returned verified cleanup evidence to the shared task Runtime"
    );
}

struct KillOnDrop(Option<std::process::Child>);

impl KillOnDrop {
    fn wait_with_output(&mut self) -> std::process::Output {
        self.0.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            if !matches!(child.try_wait(), Ok(Some(_))) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

const NATIVE_GUIDANCE_MARKER: &str = "Native fixture root guidance marker.";
const FIRST_NATIVE_GOAL: &str = "Run the requested process check.";
const COLLECT_NATIVE_GOAL: &str = "Collect the retained process.";
const TERMINATE_NATIVE_GOAL: &str = "Start another process to terminate.";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NativeGoal {
    Start,
    Collect,
    Terminate,
}

// The built-in App Server provider uses the exact built-in loopback endpoint.
// Wait only for actual AddrInUse, including prior connection TIME_WAIT; never
// contact an existing listener or switch to an unverified provider.
fn bind_native_model_fixture() -> TcpListener {
    let deadline = Instant::now() + Duration::from_secs(70);
    loop {
        match TcpListener::bind(("127.0.0.1", 11434)) {
            Ok(listener) => return listener,
            Err(error)
                if error.kind() == std::io::ErrorKind::AddrInUse && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => panic!("cannot exclusively bind built-in local model fixture: {error}"),
        }
    }
}

type NativeProviderRecording = (Vec<Value>, Vec<String>);
struct NativeProviderWorker {
    stop: mpsc::Sender<()>,
    worker: Option<std::thread::JoinHandle<NativeProviderRecording>>,
}

impl NativeProviderWorker {
    fn finish(&mut self) -> NativeProviderRecording {
        let _ = self.stop.send(());
        self.worker
            .take()
            .unwrap()
            .join()
            .expect("native model fixture worker must complete")
    }
}

impl Drop for NativeProviderWorker {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            // Unwinding must still close the listener before releasing the
            // shared fixture mutex. Do not mask the original panic.
            let _ = worker.join();
        }
    }
}

#[derive(Default)]
struct NativeModelFixture {
    managed: bool,
    retained_id: Option<i64>,
    termination_id: Option<i64>,
}

fn current_native_goal_and_observations(request: &Value) -> (NativeGoal, Vec<Value>, String) {
    let prompt = request
        .pointer("/messages/1/content")
        .and_then(Value::as_str)
        .expect("native task request must contain its current prompt");
    let (goal, rest) = prompt
        .strip_prefix("Task goal:\n")
        .unwrap()
        .split_once("\n\nAction slots remaining,")
        .expect("native task goal and action budget");
    let current = if let Some((_, current)) = goal.rsplit_once("Current user message (JSON):\n") {
        serde_json::from_str::<String>(current).expect("current retained user message JSON")
    } else {
        goal.to_owned()
    };
    let goal = if current.ends_with(FIRST_NATIVE_GOAL) {
        NativeGoal::Start
    } else if current.ends_with(COLLECT_NATIVE_GOAL) {
        NativeGoal::Collect
    } else if current.ends_with(TERMINATE_NATIVE_GOAL) {
        NativeGoal::Terminate
    } else {
        panic!("unexpected current native fixture goal: {current}");
    };
    let (_, observations) = rest
        .split_once("Prior workspace observations (JSON):\n")
        .expect("actual current-turn observations missing");
    let observations = serde_json::from_str::<Vec<Value>>(observations.lines().next().unwrap())
        .expect("current native observations JSON");
    (goal, observations, current)
}

fn native_process_result(observations: &[Value]) -> &Value {
    let observation = observations
        .last()
        .expect("actual native process observation");
    assert_eq!(
        observation["type"], "process_finished",
        "unexpected current observation: {observation}"
    );
    let result = &observation["result"];
    assert_eq!(
        result["profile"], "sandboxed_exec_command_v1",
        "actual native process profile: {result}"
    );
    result
}

fn native_running_id(observations: &[Value]) -> i64 {
    let result = native_process_result(observations);
    assert_eq!(
        result["outcome"], "running",
        "native process did not yield: {result}"
    );
    result["session_id"]
        .as_i64()
        .filter(|id| *id > 0)
        .expect("actual native yielded session ID")
}

fn require_native_collection(observations: &[Value]) {
    let result = native_process_result(observations);
    assert_eq!(
        result["outcome"],
        json!({"exited":0}),
        "native input process did not exit successfully: {result}"
    );
    assert_eq!(
        result["cleanup_confirmed"], true,
        "native process cleanup not confirmed: {result}"
    );
    assert!(
        contains_text(result, "app-server-native-app-server-input"),
        "native input result missing: {result}"
    );
}

impl NativeModelFixture {
    fn action(
        &mut self,
        background: bool,
        workspace: &std::path::Path,
        request: &Value,
        launched: &mpsc::Sender<(NativeGoal, i64)>,
    ) -> (&'static str, Value) {
        let (goal, observations, current) = current_native_goal_and_observations(request);
        let complete = || {
            (
                "complete_task",
                json!({"result":"sandboxed process checked"}),
            )
        };
        match (background, goal, observations.len()) {
            (_, NativeGoal::Start, 0) => ("exec_command", if self.managed {
                json!({
                    "executable":"/usr/bin/python3",
                    "argv":["-c", r#"
import os,socket,sys,urllib.parse
proxy=urllib.parse.urlsplit(os.environ["HTTP_PROXY"])
with socket.create_connection((proxy.hostname,proxy.port),timeout=3) as conn:
    conn.sendall(b"CONNECT owner-review.invalid:443 HTTP/1.1\r\nHost: owner-review.invalid:443\r\nConnection: close\r\n\r\n")
    data=b""
    while not data.endswith(b"\r\n\r\n"):
        byte=conn.recv(1)
        if not byte: break
        data+=byte
    assert data.split()[1]==b"403", data
print("MANAGED_OWNER_DENIED", flush=True)
value=sys.stdin.readline().strip()
print("app-server-native-"+value, flush=True)
"#],
                    "workdir":workspace.display().to_string(),
                    "yield_time_ms":2000
                })
            } else { process_action(workspace, false) }),
            (true, NativeGoal::Start, 1) => {
                let id = native_running_id(&observations);
                assert!(self.retained_id.replace(id).is_none());
                launched.send((goal, id)).unwrap();
                complete()
            }
            (false, NativeGoal::Start, 1) => {
                let id = native_running_id(&observations);
                ("write_stdin", write_stdin_action(id))
            }
            (false, NativeGoal::Start, 2) => {
                require_native_collection(&observations);
                complete()
            }
            (true, NativeGoal::Collect, 0) => {
                let id = self.retained_id.expect("actual first-turn process ID");
                assert!(current.contains(&format!("{id}: Running")), "actual retained process projection missing: {current}");
                ("write_stdin", write_stdin_action(id))
            }
            (true, NativeGoal::Collect, 1) => {
                require_native_collection(&observations);
                complete()
            }
            (true, NativeGoal::Terminate, 0) => ("exec_command", process_action(workspace, true)),
            (true, NativeGoal::Terminate, 1) => {
                let id = native_running_id(&observations);
                assert_ne!(Some(id), self.retained_id, "new launch must not reuse first process ID");
                assert!(self.termination_id.replace(id).is_none());
                launched.send((goal, id)).unwrap();
                complete()
            }
            _ => panic!("unexpected native fixture model request: goal={goal:?}, observations={observations:?}"),
        }
    }
}

// Controlled request-shape regression only; this is not native sandbox proof.
#[test]
fn native_fixture_uses_current_goal_and_actual_process_observation_not_request_count() {
    let root = tempfile::tempdir().unwrap();
    let (sender, receiver) = mpsc::channel();
    let mut model = NativeModelFixture::default();
    let request = |goal: &str, observations: Value, retained: bool| {
        let goal = if retained {
            format!("Earlier exchanges (JSON):\n[{{\"user\":\"{}\",\"assistant\":\"old session_id 99\"}}]\n\nCurrent user message (JSON):\n{}", FIRST_NATIVE_GOAL, json!(goal))
        } else {
            goal.to_owned()
        };
        json!({"messages":[{"role":"system","content":"fixture"},{"role":"user","content":format!("Task goal:\n{goal}\n\nAction slots remaining, including this decision: 2.\n\nPrior workspace observations (JSON):\n{observations}")}],"tools":[{}]})
    };
    let running = |id| json!([{"type":"process_finished","result":{"profile":"sandboxed_exec_command_v1","outcome":"running","session_id":id}}]);
    let collected = json!([{"type":"process_finished","result":{"profile":"sandboxed_exec_command_v1","outcome":{"exited":0},"cleanup_confirmed":true,"output":"app-server-native-app-server-input"}}]);
    assert_eq!(
        model
            .action(
                true,
                root.path(),
                &request(FIRST_NATIVE_GOAL, json!([]), false),
                &sender
            )
            .0,
        "exec_command"
    );
    assert_eq!(
        model
            .action(
                true,
                root.path(),
                &request(FIRST_NATIVE_GOAL, running(42), false),
                &sender
            )
            .0,
        "complete_task"
    );
    assert_eq!(receiver.recv().unwrap(), (NativeGoal::Start, 42));
    let collect_goal =
        format!("Live session process state:\n42: Running\nUser request:\n{COLLECT_NATIVE_GOAL}");
    let collect = model.action(
        true,
        root.path(),
        &request(&collect_goal, json!([]), true),
        &sender,
    );
    assert_eq!(collect.0, "write_stdin");
    assert_eq!(collect.1["session_id"], 42);
    assert_eq!(
        model
            .action(
                true,
                root.path(),
                &request(&collect_goal, collected, true),
                &sender
            )
            .0,
        "complete_task"
    );
    let next = request(TERMINATE_NATIVE_GOAL, json!([]), true);
    assert_eq!(
        model.action(true, root.path(), &next, &sender).0,
        "exec_command"
    );
    // Simulates a retried model request before the current action advances.
    assert_eq!(
        model.action(true, root.path(), &next, &sender).0,
        "exec_command"
    );
    assert_eq!(
        model
            .action(
                true,
                root.path(),
                &request(TERMINATE_NATIVE_GOAL, running(73), true),
                &sender
            )
            .0,
        "complete_task"
    );
    assert_eq!(receiver.recv().unwrap(), (NativeGoal::Terminate, 73));
}

#[test]
fn native_fixture_worker_drops_listener_and_exits_before_unwind_returns() {
    struct WorkerExitWitness(mpsc::Sender<()>);
    impl Drop for WorkerExitWitness {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }
    // The exit witness runs during spawned thread shutdown, not just
    // immediately after releasing the socket.
    std::thread_local! {
        static EXIT: std::cell::RefCell<Option<WorkerExitWitness>> =
            const { std::cell::RefCell::new(None) };
    }

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, receiver) = mpsc::channel();
    let (ready, ready_rx) = mpsc::channel();
    let (dropped, dropped_rx) = mpsc::channel();
    let (exited, exited_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        EXIT.with(|witness| *witness.borrow_mut() = Some(WorkerExitWitness(exited)));
        ready.send(()).unwrap();
        receiver.recv().unwrap();
        drop(listener);
        dropped.send(()).unwrap();
        (Vec::new(), Vec::new())
    });
    let guard = NativeProviderWorker {
        stop,
        worker: Some(worker),
    };
    ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    // The worker really owns an exclusively bound listener before unwind.
    assert_eq!(
        TcpListener::bind(address).unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse
    );
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = guard;
        panic!("controlled native fixture failure before normal join");
    }));
    assert!(failed.is_err());
    // These nonblocking acknowledgements come from the worker's actual
    // listener release and thread exit. A later bind of an already released
    // ephemeral port races other tests/processes and proves no ownership.
    assert_eq!(dropped_rx.try_recv(), Ok(()), "worker still owns listener");
    assert_eq!(
        exited_rx.try_recv(),
        Ok(()),
        "worker did not exit before unwind"
    );
}

fn process_action(workspace: &std::path::Path, terminate: bool) -> Value {
    #[cfg(windows)]
    let (executable, argv) = (
        "cmd.exe",
        vec![
            "/V:ON".to_owned(),
            "/C".to_owned(),
            if terminate {
                "echo app-server-termination-ready & set /p value= & echo app-server-native-!value!"
            } else {
                "set /p value= & echo app-server-native-!value!"
            }
            .to_owned(),
        ],
    );
    #[cfg(not(windows))]
    let (executable, argv) = (
        "/bin/sh",
        vec![
            "-c".to_owned(),
            if terminate { "printf 'app-server-termination-ready'; IFS= read -r value; printf 'app-server-native-%s' \"$value\"" } else { "IFS= read -r value; printf 'app-server-native-%s' \"$value\"" }.to_owned(),
        ],
    );
    json!({
        "executable":executable,
        "argv":argv,
        "workdir":workspace.display().to_string(),
        "yield_time_ms":100
    })
}

fn write_stdin_action(session_id: i64) -> Value {
    json!({
        "session_id": session_id,
        "chars": "app-server-input\n",
        "yield_time_ms": 1_000,
        "max_output_tokens": 1_000
    })
}

fn contains_text(value: &Value, needle: &str) -> bool {
    match value {
        Value::Object(object) => object.values().any(|value| contains_text(value, needle)),
        Value::Array(values) => values.iter().any(|value| contains_text(value, needle)),
        Value::String(contents) => {
            contents.contains(needle)
                || serde_json::from_str::<Value>(contents)
                    .ok()
                    .is_some_and(|value| contains_text(&value, needle))
        }
        _ => false,
    }
}

fn write_frame(stdin: &mut impl Write, value: Value) {
    serde_json::to_writer(&mut *stdin, &value).unwrap();
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();
}

fn next_message(receiver: &mpsc::Receiver<String>, child: &mut KillOnDrop) -> Value {
    let line = receiver.recv_timeout(Duration::from_secs(20)).unwrap_or_else(|error| {
        let status = child
            .0
            .as_mut()
            .and_then(|child| child.try_wait().ok().flatten());
        let mut stderr = String::new();
        if status.is_some() {
            if let Some(mut stream) = child.0.as_mut().and_then(|child| child.stderr.take()) {
                let _ = stream.read_to_string(&mut stderr);
            }
        }
        panic!("App Server did not send its next protocol event: {error}; status={status:?}; stderr={stderr:?}");
    });
    serde_json::from_str(&line).unwrap()
}

fn read_provider_request(stream: &mut TcpStream) -> std::io::Result<(String, Value)> {
    const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 4096];
    let (header_end, method, path, content_length, chunked) = loop {
        let count = stream.read(&mut buffer)?;
        if count == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "model request ended early",
            ));
        }
        bytes.extend_from_slice(&buffer[..count]);
        if let Some(header_end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&bytes[..header_end]);
            let mut request_line = headers
                .lines()
                .next()
                .unwrap_or_default()
                .split_whitespace();
            let method = request_line.next().unwrap_or_default().to_owned();
            let path = request_line
                .next()
                .ok_or_else(|| std::io::Error::other("model request has no HTTP path"))?
                .to_owned();
            let length = headers.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            });
            let chunked = headers.lines().any(|line| {
                line.split_once(':').is_some_and(|(name, value)| {
                    name.eq_ignore_ascii_case("transfer-encoding")
                        && value.to_ascii_lowercase().contains("chunked")
                })
            });
            break (header_end, method, path, length, chunked);
        }
    };
    let mut body_bytes = bytes.split_off(header_end + 4);
    let body_bytes = if let Some(content_length) = content_length {
        if content_length > MAX_REQUEST_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "model request exceeded its fixture limit",
            ));
        }
        while body_bytes.len() < content_length {
            let count = stream.read(&mut buffer)?;
            if count == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "model request body ended early",
                ));
            }
            body_bytes.extend_from_slice(&buffer[..count]);
        }
        body_bytes.truncate(content_length);
        body_bytes
    } else if chunked {
        loop {
            if let Some(decoded) = decode_chunked(&body_bytes)? {
                break decoded;
            }
            if body_bytes.len() > MAX_REQUEST_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunked model request exceeded its fixture limit",
                ));
            }
            let count = stream.read(&mut buffer)?;
            if count == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "chunked model request ended early",
                ));
            }
            body_bytes.extend_from_slice(&buffer[..count]);
        }
    } else if method == "GET" && body_bytes.is_empty() {
        return Ok((path, Value::Null));
    } else {
        return Err(std::io::Error::other(format!(
            "model request has neither content length nor chunked encoding: {}",
            String::from_utf8_lossy(&bytes)
        )));
    };
    let body = serde_json::from_slice(&body_bytes).map_err(std::io::Error::other)?;
    Ok((path, body))
}

fn decode_chunked(bytes: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
    const MAX_DECODED_BYTES: usize = 2 * 1024 * 1024;
    let mut output = Vec::new();
    let mut offset = 0;
    loop {
        let Some(line_end) = bytes[offset..].windows(2).position(|pair| pair == b"\r\n") else {
            return Ok(None);
        };
        let line = std::str::from_utf8(&bytes[offset..offset + line_end])
            .map_err(std::io::Error::other)?;
        let length = usize::from_str_radix(line.split(';').next().unwrap_or_default(), 16)
            .map_err(std::io::Error::other)?;
        offset += line_end + 2;
        if length == 0 {
            return if bytes.len() >= offset + 2 {
                Ok(Some(output))
            } else {
                Ok(None)
            };
        }
        if length > MAX_DECODED_BYTES || output.len().saturating_add(length) > MAX_DECODED_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decoded model request exceeded its fixture limit",
            ));
        }
        if bytes.len() < offset + length + 2 {
            return Ok(None);
        }
        output.extend_from_slice(&bytes[offset..offset + length]);
        offset += length;
        if bytes[offset..offset + 2] != *b"\r\n" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid chunked model request",
            ));
        }
        offset += 2;
    }
}
