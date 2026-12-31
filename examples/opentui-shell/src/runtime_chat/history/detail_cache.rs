//! Bounded, in-memory owner-epoch projection. No widget, file, token, grant,
//! process handle, or reasoning text is stored here. Cold resume starts empty.
use super::*;
use crate::tool_call::{ArchivedDetail, Outcome, ToolCall};
use std::{collections::VecDeque, rc::Rc};

const BYTES: usize = 2 * rejentt::streaming::MAX_FRONTEND_RESULT_BYTES;
const ITEMS: usize = 256;

struct Entry {
    task: String,
    turn: String,
    invocation: String,
    operation: String,
    tone: Outcome,
    detail: Rc<ArchivedDetail>,
    bytes: usize,
}
#[derive(Default)]
pub(super) struct DetailCache {
    owner: Option<String>,
    entries: VecDeque<Entry>,
    bytes: usize,
}
impl DetailCache {
    pub(super) fn remember(
        &mut self,
        owner: &str,
        [task, turn, invocation]: [&str; 3],
        operation: &str,
        tone: Outcome,
        call: &ToolCall,
    ) {
        if self.owner.as_deref().is_some_and(|s| s != owner)
            || [owner, task, turn, invocation]
                .iter()
                .any(|s| s.is_empty() || s.len() > 256)
            || operation.len() > 256
            || !call.has_details()
        {
            return;
        }
        if self
            .entries
            .iter()
            .any(|e| e.task == task && e.turn == turn && e.invocation == invocation)
        {
            return;
        }
        let charge = call.body_len() + operation.len() + task.len() + turn.len() + invocation.len();
        if charge > BYTES || call.body_len() == 0 {
            return;
        }
        while self.entries.len() >= ITEMS || self.bytes.saturating_add(charge) > BYTES {
            if let Some(evicted) = self.entries.pop_front() {
                self.bytes -= evicted.bytes;
            } else {
                break;
            }
        }
        let Some(detail) = call.archive_detail() else {
            return;
        };
        if self.owner.is_none() {
            self.owner = Some(owner.into());
        }
        self.entries.push_back(Entry {
            task: task.into(),
            turn: turn.into(),
            invocation: invocation.into(),
            operation: operation.into(),
            tone,
            detail,
            bytes: charge,
        });
        self.bytes += charge;
    }

    pub(super) fn mount(
        &self,
        owner: &str,
        task: &TaskHistoryRecord,
        turn: &Turn,
        index: usize,
        app: &App,
        parent: &ScrollBox,
    ) -> Option<ToolCall> {
        if self.owner.as_deref() != Some(owner) || self.entries.is_empty() {
            return None;
        }
        let task_id = task.id().to_string();
        let turn_id = turn.id().to_string();
        if !self
            .entries
            .iter()
            .any(|e| e.task == task_id && e.turn == turn_id)
        {
            return None;
        }
        let records = task.activity_history();
        let record = if records.len() == turn.activity_history().len() {
            records.get(index)?
        } else {
            // Multiple turns can interleave. Use actual Core records, never a
            // guessed contiguous offset, a provider call id, or tool name.
            let from_end = turn.activity_history().len().checked_sub(index + 1)?;
            if index <= from_end {
                records
                    .iter()
                    .filter(|e| e.turn_id() == turn.id())
                    .nth(index)?
            } else {
                records
                    .iter()
                    .rev()
                    .filter(|e| e.turn_id() == turn.id())
                    .nth(from_end)?
            }
        };
        if record.task_id() != task.id() || record.turn_id() != turn.id() {
            return None;
        }
        // Core can append multiple summaries for the same invocation. The
        // generic Completed paired with ExtensionCompleted has no standalone
        // row; the specialized Cargo test evidence must retain its own typed
        // outcome rather than redisplaying the generic process detail.
        if matches!(
            record.summary(),
            TurnActivitySummary::Completed | TurnActivitySummary::OfflineCargoTestFinished { .. }
        ) {
            return None;
        }
        let invocation = record.invocation_id()?.to_string();
        let task = task_id;
        let turn = turn_id;
        let entry = self
            .entries
            .iter()
            .find(|e| e.task == task && e.turn == turn && e.invocation == invocation)?;
        let call = ToolCall::mount(app, parent, &entry.operation, entry.tone, String::new());
        call.link_detail(&entry.detail);
        Some(call)
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use opentui::testing::TestApp;
    use rejentt::streaming::{ToolDetailField, ToolPresentationDetail, ToolProgressPhase as Phase};

    // Give the fixture an ordinary Core-validated activity with an observed
    // dispatch UUID. Its checkpoint must carry metadata only, never output.
    fn saved(dir: &std::path::Path, invocation: &str) -> TaskSession {
        saved_activities(
            dir,
            &[(TurnActivitySummary::ExtensionCompleted, invocation)],
        )
    }

    fn saved_activities(
        dir: &std::path::Path,
        activities: &[(TurnActivitySummary, &str)],
    ) -> TaskSession {
        let mut session = TaskSession::new_in_workspace(dir).unwrap();
        let task = session.create_task("run authorized extension");
        let id = task.id();
        task.transition(TaskState::Running).unwrap();
        let turn = task.create_turn().unwrap();
        task.transition_turn(turn, TurnState::Running).unwrap();
        session
            .cancel_turn_with_activity(
                id,
                turn,
                &activities
                    .iter()
                    .map(|(summary, _)| *summary)
                    .collect::<Vec<_>>(),
            )
            .unwrap();
        let mut checkpoint: serde_json::Value =
            serde_json::from_slice(&session.export_checkpoint().unwrap()).unwrap();
        for (index, (_, invocation)) in activities.iter().enumerate() {
            checkpoint["tasks"][0]["activity_history"][index]["invocation_id"] =
                (*invocation).into();
        }
        TaskSession::restore_checkpoint_in_workspace(&serde_json::to_vec(&checkpoint).unwrap(), dir)
            .unwrap()
    }

    #[test]
    fn native_archived_detail_reopens_at_full_unicode_tail_and_expires_on_epoch_change() {
        let dir = tempfile::tempdir().unwrap();
        let id = "00000000-0000-4000-8000-000000000001";
        let session = saved(dir.path(), id);
        let view = session.committed_history_view();
        let task = &view.list_tasks()[0];
        let turn = &task.turns()[0];
        let (owner, t, u) = (
            session.id().to_string(),
            task.id().to_string(),
            turn.id().to_string(),
        );
        let app = TestApp::with_options(
            80,
            22,
            crate::appearance::ColorPolicy::RejenttDark.options(),
        );
        let shell = crate::Shell::mount(&app, dir.path(), None);
        let mut projection = Projection {
            session: Some(owner.clone()),
            task: Some(t.clone()),
            turn: Some(u.clone()),
            ..Default::default()
        };
        let slot = super::super::super::mount_activity_slot(&app, &shell.transcript, 0);
        let progress = |phase, detail| StreamEvent::TaskToolProgress {
            session_id: owner.clone(),
            task_id: t.clone(),
            turn_id: u.clone(),
            invocation_id: id.into(),
            tool_call_id: None,
            operation: "test.owner_extension".into(),
            elapsed_ms: 4,
            phase,
            run_id: None,
            detail,
        };
        for phase in [Phase::Admitted, Phase::Dispatched] {
            projection.live.apply(&app, &slot, &progress(phase, None));
        }
        let body = "data-文\n".repeat(270) + "\nOWNER-ARCHIVE-TAIL";
        let part = StreamEvent::TaskToolDetailPart {
            session_id: owner.clone(),
            task_id: t.clone(),
            turn_id: u.clone(),
            invocation_id: id.into(),
            run_id: None,
            field: ToolDetailField::ExtensionResult,
            part: 0,
            last: true,
            text: body,
        };
        projection.live.apply(&app, &slot, &part);
        let detail: ToolPresentationDetail = serde_json::from_value(
            serde_json::json!({"kind":"extension","result":{"text":"old excerpt","clipped":true}}),
        )
        .unwrap();
        projection
            .live
            .apply(&app, &slot, &progress(Phase::Completed, Some(detail)));
        let mut history = HistoryWindow::default();
        history.remember(&projection);
        assert_eq!(history.details.entries.len(), 1);
        assert!(!String::from_utf8(session.export_checkpoint().unwrap())
            .unwrap()
            .contains("OWNER-ARCHIVE-TAIL"));

        let mut live = projection.live.take_calls(&app).pop().unwrap();
        live.prune_details();
        assert!(live.toggle_details());
        while live.page_details(true) {}
        shell.transcript.scroll_to_bottom();
        let frame = app.render().text();
        assert!(frame.contains("OWNER-ARCHIVE-TAIL"), "{frame}");
        shell.transcript.clear();
        drop(live);
        let mut restored = history
            .details
            .mount(&owner, task, turn, 0, &app, &shell.transcript)
            .unwrap();
        assert!(restored.toggle_details());
        shell.transcript.scroll_to_bottom();
        let frame = app.render().text();
        assert!(frame.contains("OWNER-ARCHIVE-TAIL"), "{frame}");
        assert!(!frame.contains("old excerpt"));
        assert!(history
            .details
            .mount("another-owner", task, turn, 0, &app, &shell.transcript)
            .is_none());
        let other = saved(dir.path(), id);
        let other_view = other.committed_history_view();
        let foreign = &other_view.list_tasks()[0];
        assert!(history
            .details
            .mount(
                &owner,
                foreign,
                &foreign.turns()[0],
                0,
                &app,
                &shell.transcript
            )
            .is_none());
        history.revoke_details();
        let frame = app.render().text();
        assert!(!frame.contains("OWNER-ARCHIVE-TAIL"), "{frame}");
        assert!(frame.contains("Live detail no longer retained"), "{frame}");
        assert!(history
            .details
            .mount(&owner, task, turn, 0, &app, &shell.transcript)
            .is_none());
        shell.transcript.clear();
        let mut restored_controls = std::collections::VecDeque::new();
        let _cold =
            HistoryWindow::restore(&app, &shell.transcript, &mut restored_controls, &session);
        let mut extension = restored_controls.pop_front().unwrap();
        assert!(extension.toggle_details());
        let frame = app.render().text();
        assert!(
            frame.contains("Live detail not retained for this view"),
            "{frame}"
        );
        assert!(!frame.contains("OWNER-ARCHIVE-TAIL"), "{frame}");
    }

    #[test]
    fn native_history_pairs_restore_one_detail_and_keep_cargo_test_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let extension = "00000000-0000-4000-8000-000000000001";
        let cargo = "00000000-0000-4000-8000-000000000002";
        // Same correlated activity pairs emitted by Core for ExtensionCompleted
        // and a successful process that produced no passing Cargo test evidence.
        let session = saved_activities(
            dir.path(),
            &[
                (TurnActivitySummary::Completed, extension),
                (TurnActivitySummary::ExtensionCompleted, extension),
                (
                    TurnActivitySummary::ProcessFinished {
                        succeeded: true,
                        output_bytes: 10,
                    },
                    cargo,
                ),
                (
                    TurnActivitySummary::OfflineCargoTestFinished {
                        filter_hash: None,
                        passed: false,
                        retry_any_filter: false,
                    },
                    cargo,
                ),
            ],
        );
        let view = session.committed_history_view();
        let task = &view.list_tasks()[0];
        let turn = &task.turns()[0];
        let (owner, t, u) = (
            session.id().to_string(),
            task.id().to_string(),
            turn.id().to_string(),
        );
        let app = TestApp::new(90, 60);
        let shell = crate::Shell::mount(&app, dir.path(), None);
        let mut cache = DetailCache::default();
        for (id, label, body) in [
            (extension, "Extension live", "EXTENSION-OWNER-OUTPUT"),
            (cargo, "Process live", "PROCESS-OWNER-OUTPUT"),
        ] {
            let call = ToolCall::mount(
                &app,
                &shell.transcript,
                label,
                Outcome::Complete,
                body.into(),
            );
            cache.remember(&owner, [&t, &u, id], label, Outcome::Complete, &call);
        }
        shell.transcript.clear();
        let mut calls = VecDeque::new();
        Page {
            start: Cursor::default(),
            end: Cursor::at_task(1),
        }
        .render(&app, &shell.transcript, &mut calls, &session, &cache);
        assert_eq!(
            calls.len(),
            3,
            "one extension, one process, one Cargo outcome"
        );
        for call in &mut calls {
            assert!(call.toggle_details());
        }
        shell.transcript.scroll_to_bottom();
        let frame = app.render().text();
        assert_eq!(
            frame.matches("EXTENSION-OWNER-OUTPUT").count(),
            1,
            "{frame}"
        );
        assert_eq!(frame.matches("PROCESS-OWNER-OUTPUT").count(), 1, "{frame}");
        assert!(frame.contains("Cargo test · did not pass"), "{frame}");
        assert!(frame.contains("Filter: full suite"), "{frame}");
        assert!(frame.contains("Retry any filter: no"), "{frame}");
    }

    #[test]
    fn cache_eviction_limits_stored_bytes_and_identities_in_separate_budgets() {
        let app = TestApp::new(80, 24);
        let transcript = ScrollBox::new(&app);
        let mut cache = DetailCache::default();
        for n in 0..ITEMS + 7 {
            let call = ToolCall::mount(
                &app,
                &transcript,
                "tool",
                Outcome::Complete,
                format!("private-{n}"),
            );
            cache.remember(
                "owner",
                ["task", "turn", &n.to_string()],
                "tool",
                Outcome::Complete,
                &call,
            );
            transcript.clear();
        }
        assert_eq!(cache.entries.len(), ITEMS);
        assert!(cache.entries.iter().all(|e| e.invocation != "0"));
        let reserve = BYTES / 2;
        for n in ["big-one", "big-two", "big-three"] {
            let call = ToolCall::mount(
                &app,
                &transcript,
                "tool",
                Outcome::Complete,
                "x".repeat(reserve),
            );
            cache.remember(
                "owner",
                ["task", "turn", n],
                "tool",
                Outcome::Complete,
                &call,
            );
            transcript.clear();
        }
        assert!(cache.bytes <= BYTES);
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.entries[0].invocation, "big-three");
    }
}
