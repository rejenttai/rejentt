//! Exercise real server loss, not ordinary client reconnection or owner EOF.
use super::*;

#[test]
fn abrupt_owner_loss_preserves_checkpoint_not_credentials_or_live_authority() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    let fixture = Ollama::new();
    let mut first =
        LocalServer::launch(fixture.workspace.path(), fixture.config.path(), "read", &[]);
    let mut old = initialized(first.address, &first.token, &[LIVE, HISTORY]);
    let created = old.result("thread/start", json!({}));
    let thread = &created["thread_id"];
    let epoch = &created["epoch"];
    let (_, old_viewer_token) = grant(&mut old, thread, "viewer");

    // Materialize an actual settled checkpoint so that an empty thread/history
    // after restart is never counted as successful recovery.
    let finished = start(&mut old, thread, "Create one stable checkpoint");
    let (first_decision, _) = fixture.accept_action("Create one stable checkpoint");
    Ollama::action(
        first_decision,
        "complete_task",
        json!({"result":"durable restart fixture"}),
    );
    let saved = old.wait(|frame| {
        frame["method"] == "turn/settled" && frame["params"]["invocation_id"] == finished
    });
    assert_eq!(saved["params"]["checkpoint_saved"], true);
    assert_eq!(saved["params"]["outcome"]["outcome"], "succeeded");
    let snapshot = old.result("thread/read", json!({"thread_id":thread}));
    let checkpoint_task = snapshot["tasks"].as_array().unwrap().last().unwrap();
    assert_eq!(checkpoint_task["answer"]["text"], "durable restart fixture");

    // Hold the provider's very next decision. It has not supplied a tool call;
    // no OS child or real background process is left unowned by this test.
    let _in_flight = start(&mut old, thread, "Hold the provider before any tool");
    let (held, _) = fixture.accept_action("Hold the provider before any tool");
    first
        .child
        .kill()
        .expect("terminate only the fixture server");
    let exited = first.child.wait().expect("reap terminated fixture");
    assert!(
        !exited.success(),
        "must not qualify the graceful shutdown path"
    );
    drop(held);
    drop(old);

    let mut second =
        LocalServer::launch(fixture.workspace.path(), fixture.config.path(), "read", &[]);
    assert_handshake_rejected(second.address, Some(&first.token), None, "/");
    assert_handshake_rejected(second.address, Some(&old_viewer_token), None, "/");
    let mut fresh = initialized(second.address, &second.token, &[LIVE, HISTORY]);
    let recovered = fresh.result("thread/resume", json!({"thread_id":thread}));
    assert_eq!(recovered["thread_id"], *thread);
    assert_ne!(recovered["epoch"], *epoch);
    assert!(recovered["active_invocation"].is_null());
    assert_eq!(
        recovered["cleanup_pending"], true,
        "the new process cannot attest to the killed host's lifetime"
    );

    let read = fresh.result("thread/read", json!({"thread_id":thread}));
    assert!(read["tasks"].as_array().unwrap().contains(checkpoint_task));
    let expired = fresh.call(
        "event/read",
        json!({"thread_id":thread,"epoch":epoch,"after":0,"limit":4}),
    );
    assert_eq!(expired["error"]["message"], "cursor_expired");
    let denied = fresh.call(
        "turn/start",
        json!({"thread_id":thread,"text":"do not retry lost effects"}),
    );
    assert_eq!(denied["error"]["message"], "cleanup_pending");
    assert!(denied.get("result").is_none());
    fixture.assert_no_pending_provider_request();

    // Owner EOF cannot clear the durable hold or be reported as confirmed
    // cleanup. Use the bounded child wait rather than LocalServer::close(),
    // which intentionally demands a successful graceful shutdown.
    drop(fresh);
    drop(second.stdin.take());
    let deadline = Instant::now() + WAIT;
    let status = loop {
        if let Some(status) = second.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "recovery shutdown stalled");
        thread::sleep(Duration::from_millis(5));
    };
    assert!(
        !status.success(),
        "unconfirmed prior cleanup must not return success"
    );
    fixture.assert_no_pending_provider_request();
}
