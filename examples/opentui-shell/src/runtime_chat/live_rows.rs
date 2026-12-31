//! Bounded, ephemeral presentation scoped to a single admitted turn. The
//! caller validates session/task/turn before handing us owner-only payloads.
//! These widgets do not enter TaskSession history or recreate tool authority.
use crate::tool_call::{Outcome, ToolCall};
use opentui::prelude::*;
use rejentt::streaming::{ProcessOutputStream, StreamEvent, ToolProgressPhase as Phase};

const MAX_ROWS: usize = super::MAX_RETAINED_TOOL_DETAILS;
const MAX_BODY: usize = 8192;

#[derive(Default)]
pub(super) struct LiveRows {
    rows: Vec<Row>,
    overflow: bool,
}

struct Row {
    key: Key,
    call: ToolCall,
    body: String,
    clipped: bool,
}

enum Key {
    Tool {
        id: String,
        operation: String,
        provider_id: Option<String>,
        run: Option<String>,
        phase: Phase,
        elapsed_ms: u64,
        output_seq: u64,
        last_stream: Option<ProcessOutputStream>,
    },
    Summary(u64, u64, u64),
}

fn label(phase: Phase) -> (&'static str, Outcome) {
    match phase {
        Phase::Admitted => ("admitted", Outcome::Notice),
        Phase::AwaitingApproval => ("awaiting approval", Outcome::Notice),
        Phase::Dispatched => ("dispatched", Outcome::Notice),
        Phase::Yielded => ("yielded", Outcome::Notice),
        Phase::Completed => ("completed", Outcome::Complete),
        Phase::Failed => ("failed", Outcome::Failed),
        Phase::Cancelled => ("cancelled", Outcome::Notice),
        Phase::Unconfirmed => ("outcome unconfirmed", Outcome::Unknown),
    }
}

fn rank(phase: Phase) -> u8 {
    match phase {
        Phase::Admitted => 0,
        Phase::AwaitingApproval => 1,
        Phase::Dispatched => 2,
        Phase::Yielded => 3,
        _ => 4,
    }
}

fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.chars().all(|c| !c.is_control())
        && super::safe_text(name) == name
}

// The caller has already verified turn ownership and summary eligibility. An
// orphaned output or phase update must not allocate a blank transcript row.
pub(super) fn can_mount_first(event: &StreamEvent) -> bool {
    match event {
        StreamEvent::PublicReasoningSummaryDelta { .. } => true,
        StreamEvent::TaskToolProgress {
            invocation_id,
            tool_call_id,
            operation,
            run_id,
            phase: Phase::Admitted,
            ..
        } => valid_identity(
            invocation_id,
            tool_call_id.as_deref(),
            operation,
            run_id.as_deref(),
        ),
        _ => false,
    }
}

fn valid_identity(id: &str, provider: Option<&str>, operation: &str, run: Option<&str>) -> bool {
    identifier(id)
        && identifier(operation)
        && provider.is_none_or(identifier)
        && run.is_none_or(identifier)
}

impl Row {
    fn append(&mut self, app: &App, text: &str, truncated: bool) {
        if self.clipped {
            return;
        }
        let mut end = text.len().min(MAX_BODY.saturating_sub(self.body.len()));
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        self.body.push_str(&text[..end]);
        self.clipped = truncated || end < text.len();
        if self.clipped {
            self.body.push_str("\n[display truncated]");
        }
        self.call.set_body(app, &self.body);
    }
}

impl LiveRows {
    pub(super) fn contains_tool(&self, id: &str) -> bool {
        self.rows
            .iter()
            .any(|r| matches!(&r.key, Key::Tool {id:k,..} if k == id))
    }

    pub(super) fn contains_run(&self, run_id: &str) -> bool {
        self.rows
            .iter()
            .any(|r| matches!(&r.key, Key::Tool {run: Some(k),..} if k == run_id))
    }

    pub(super) fn settle(
        &mut self,
        app: &App,
        run_id: &str,
        summary: crate::tool_call::ProcessSummary,
    ) {
        // A continuation may have its own invocation but the same process.
        // Apply settlement to the newest owning row, never by tool name.
        let Some(row) = self
            .rows
            .iter_mut()
            .rev()
            .find(|r| matches!(&r.key, Key::Tool {run:Some(id),..} if id == run_id))
        else {
            return;
        };
        let Key::Tool {
            operation, phase, ..
        } = &mut row.key
        else {
            return;
        };
        let (status, tone) = crate::tool_call::process_outcome(summary);
        *phase = match tone {
            Outcome::Complete => Phase::Completed,
            Outcome::Failed => Phase::Failed,
            _ => Phase::Unconfirmed,
        };
        row.call
            .set_header(app, &format!("{operation} · {status}"), tone);
        // Keep the latest authorized retained text but put authoritative cleanup
        // facts first; even a clipped stream cannot hide a recovery hold.
        let prior = std::mem::take(&mut row.body);
        row.clipped = false;
        row.append(app,&format!("Settlement: {status}\nCleanup: {} · recovery hold: {}\nRetained output: {} bytes{}\n{prior}",
            if summary.cleanup_confirmed {"confirmed"} else {"unconfirmed"},
            if summary.recovery_hold {"active"} else {"none"},
            summary.retained_output_bytes,if summary.truncated {" · truncated"} else {""}),false);
    }

    pub(super) fn take_calls(&mut self, app: &App) -> Vec<ToolCall> {
        // No further callbacks can settle an active invocation on this view.
        // Keep a yielded process truthful; never turn disconnection into success.
        for row in &self.rows {
            if let Key::Tool {
                operation, phase, ..
            } = &row.key
            {
                if rank(*phase) < rank(Phase::Yielded) {
                    row.call.set_header(
                        app,
                        &format!("{operation} · final status unavailable"),
                        Outcome::Unknown,
                    );
                }
            }
        }
        self.overflow = false;
        std::mem::take(&mut self.rows)
            .into_iter()
            .map(|r| r.call)
            .collect()
    }

    pub(super) fn has_details(&self) -> bool {
        self.rows.iter().any(|r| r.call.has_details())
    }

    pub(super) fn toggle(&mut self) {
        for r in &mut self.rows {
            r.call.toggle_details();
        }
    }

    fn room(&mut self, app: &App, slot: &View) -> bool {
        if self.rows.len() < MAX_ROWS {
            return true;
        }
        if !self.overflow {
            slot.add(
                &Text::new(app, "Additional activity omitted · display limit")
                    .fg(app.theme().muted),
            );
            self.overflow = true;
        }
        false
    }

    pub(super) fn apply(&mut self, app: &App, slot: &View, event: &StreamEvent) {
        match event {
            StreamEvent::TaskToolProgress {
                invocation_id,
                tool_call_id,
                operation,
                phase,
                elapsed_ms,
                run_id,
                detail,
                ..
            } if valid_identity(
                invocation_id,
                tool_call_id.as_deref(),
                operation,
                run_id.as_deref(),
            ) =>
            {
                let position = self
                    .rows
                    .iter()
                    .position(|r| matches!(&r.key, Key::Tool {id,..} if id == invocation_id));
                let (status, tone) = label(*phase);
                // Delivery/backpressure can lag behind the host. Report the
                // observation's real elapsed time, not a speculative live clock.
                let title = if rank(*phase) < 4 {
                    format!("{operation} · {status} · {elapsed_ms} ms at update")
                } else {
                    format!("{operation} · {status} · {elapsed_ms} ms")
                };
                if let Some(i) = position {
                    let row = &mut self.rows[i];
                    let Key::Tool {
                        operation: op,
                        provider_id,
                        phase: previous,
                        elapsed_ms: ms,
                        run,
                        ..
                    } = &mut row.key
                    else {
                        return;
                    };
                    if op != operation
                        || provider_id != tool_call_id
                        || rank(*previous) >= rank(*phase)
                        || *elapsed_ms < *ms
                        || run
                            .as_ref()
                            .zip(run_id.as_ref())
                            .is_some_and(|(a, b)| a != b)
                    {
                        return;
                    }
                    *previous = *phase;
                    *ms = *elapsed_ms;
                    if run.is_none() {
                        run.clone_from(run_id);
                    }
                    row.call.set_header(app, &title, tone);
                    if let Some(detail) = detail {
                        // The authoritative retained result replaces the streaming
                        // preview, including truncation and settlement metadata.
                        row.body.clear();
                        row.clipped = false;
                        row.append(app, &detail.display_text(), false);
                    }
                } else if *phase == Phase::Admitted && self.room(app, slot) {
                    self.rows.push(Row {
                        key: Key::Tool {
                            id: invocation_id.clone(),
                            operation: operation.clone(),
                            provider_id: tool_call_id.clone(),
                            run: run_id.clone(),
                            phase: *phase,
                            elapsed_ms: *elapsed_ms,
                            output_seq: 0,
                            last_stream: None,
                        },
                        call: ToolCall::mount(app, slot, &title, tone, String::new()),
                        body: String::new(),
                        clipped: false,
                    });
                }
            }
            StreamEvent::TaskToolOutput {
                invocation_id,
                run_id,
                output_sequence,
                stream,
                text,
                truncated,
                ..
            } if identifier(run_id) && text.len() <= 16384 && super::safe_text(text) == *text => {
                let Some(row) = self
                    .rows
                    .iter_mut()
                    .find(|r| matches!(&r.key, Key::Tool {id,..} if id == invocation_id))
                else {
                    return;
                };
                let Key::Tool {
                    phase,
                    output_seq,
                    last_stream,
                    run,
                    ..
                } = &mut row.key
                else {
                    return;
                };
                if *phase != Phase::Dispatched
                    || run.as_ref().is_some_and(|known| known != run_id)
                    || *output_sequence <= *output_seq
                {
                    return;
                }
                if run.is_none() {
                    *run = Some(run_id.clone());
                }
                *output_seq = *output_sequence;
                if *last_stream == Some(*stream) {
                    row.append(app, text, *truncated);
                    return;
                }
                *last_stream = Some(*stream);
                let stream = match stream {
                    ProcessOutputStream::Stdout => "stdout",
                    ProcessOutputStream::Stderr => "stderr",
                };
                let sep = if row.body.is_empty() { "" } else { "\n" };
                row.append(app, &format!("{sep}{stream}: {text}"), *truncated);
            }
            StreamEvent::PublicReasoningSummaryDelta {
                decision,
                item_index,
                part_index,
                text,
                ..
            } => {
                let i = if let Some(i) = self.rows.iter().position(|r| matches!(r.key,Key::Summary(d,i,p) if (d,i,p)==(*decision,*item_index,*part_index))) {
                    i
                } else if self.room(app,slot) {
                    let i = self.rows.len();
                    self.rows.push(Row {key:Key::Summary(*decision,*item_index,*part_index),
                        call:ToolCall::mount(app,slot,"Thinking summary",Outcome::Notice,String::new()),
                        body:String::new(),clipped:false});
                    i
                } else {return;};
                self.rows[i].append(app, text, false);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Shell;
    use opentui::testing::TestApp;
    use rejentt::streaming::{TaskActivityKind, TaskPhase, ToolPresentationDetail};
    use std::path::Path;

    fn progress(id: &str, phase: Phase, elapsed_ms: u64) -> StreamEvent {
        StreamEvent::TaskToolProgress {
            session_id: "session".into(),
            task_id: "task".into(),
            turn_id: "turn".into(),
            invocation_id: id.into(),
            tool_call_id: Some("reused-provider-call".into()),
            operation: "custom.extension".into(),
            phase,
            elapsed_ms,
            run_id: None,
            detail: None,
        }
    }

    fn chunk(id: &str, seq: u64, text: &str) -> StreamEvent {
        StreamEvent::TaskToolOutput {
            session_id: "session".into(),
            task_id: "task".into(),
            turn_id: "turn".into(),
            invocation_id: id.into(),
            run_id: "00000000-0000-4000-8000-000000000001".into(),
            output_sequence: seq,
            text: text.into(),
            stream: ProcessOutputStream::Stdout,
            truncated: false,
        }
    }

    #[test]
    fn concurrent_invocations_are_stable_and_reconcile_while_expanded() {
        let app = TestApp::with_options(
            86,
            28,
            crate::appearance::ColorPolicy::RejenttDark.options(),
        );
        let shell = Shell::mount(&app, Path::new("workspace"), None);
        let slot = super::super::mount_activity_slot(&app, &shell.transcript, 0);
        let mut p = super::super::Projection {
            session: Some("session".into()),
            ..Default::default()
        };
        assert!(p.accept(&StreamEvent::TurnStarted {
            task_id: "task".into(),
            turn_id: "turn".into()
        }));
        let mut foreign = progress("x", Phase::Admitted, 0);
        if let StreamEvent::TaskToolProgress { session_id, .. } = &mut foreign {
            *session_id = "other".into();
        }
        assert!(!p.accept(&foreign));
        for event in [
            progress("a", Phase::Admitted, 0),
            progress("b", Phase::Admitted, 0),
            progress("a", Phase::AwaitingApproval, 2),
            progress("a", Phase::Dispatched, 4),
            chunk("a", 1, "build"),
            chunk("a", 2, "ing"),
            chunk("a", 2, "DUPLICATE"),
        ] {
            assert!(p.accept(&event));
            p.live.apply(&app, &slot, &event);
        }
        assert_eq!(slot.children().len(), 2);
        let collapsed = app.render().text();
        assert!(
            collapsed.contains("dispatched · 4 ms at update")
                && collapsed.contains("admitted · 0 ms at update")
        );
        assert!(!collapsed.contains("stdout"));
        p.live.toggle();
        let expanded = app.render().text();
        assert!(
            expanded.contains("stdout: building") && !expanded.contains("DUPLICATE"),
            "{expanded}"
        );
        crate::golden_frames::check(
            "live-tools",
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/golden/live-tools.frame"
            )),
            app.render(),
        );
        let mut finish = progress("a", Phase::Completed, 9);
        if let StreamEvent::TaskToolProgress { detail, .. } = &mut finish {
            *detail = Some(ToolPresentationDetail::Written { bytes: 14 });
        }
        p.live.apply(&app, &slot, &finish);
        p.live
            .apply(&app, &slot, &progress("a", Phase::AwaitingApproval, 2));
        p.live
            .apply(&app, &slot, &progress("b", Phase::Cancelled, 13));
        assert!(p.accept(&StreamEvent::TaskActivityRecorded {
            task_id: "task".into(),
            turn_id: "turn".into(),
            activity_position: 1,
            kind: TaskActivityKind::FileRead,
            invocation_id: Some("a".into()),
            tool_call_id: Some("reused-provider-call".into())
        }));
        assert!(p.activity_events.is_empty());
        crate::golden_frames::check(
            "settled-tools",
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/golden/settled-tools.frame"
            )),
            app.render(),
        );
        let final_frame = app.render().text();
        assert!(
            final_frame.contains("completed · 9 ms")
                && final_frame.contains("cancelled · 13 ms")
                && final_frame.contains("14 bytes written")
                && !final_frame.contains("stdout"),
            "{final_frame}"
        );
    }

    #[test]
    fn summaries_require_active_decision_and_explicit_public_fragments() {
        let app = TestApp::with_options(
            72,
            22,
            crate::appearance::ColorPolicy::RejenttDark.options(),
        );
        let shell = Shell::mount(&app, Path::new("workspace"), None);
        let slot = super::super::mount_activity_slot(&app, &shell.transcript, 0);
        let mut p = super::super::Projection::default();
        let summary = |decision, text: &str| StreamEvent::PublicReasoningSummaryDelta {
            task_id: "task".into(),
            turn_id: "turn".into(),
            decision,
            item_index: 0,
            part_index: 1,
            text: text.into(),
        };
        assert!(p.accept(&StreamEvent::TurnStarted {
            task_id: "task".into(),
            turn_id: "turn".into()
        }));
        assert!(!p.accept(&summary(1, "stale")));
        assert!(p.accept(&StreamEvent::TaskPhaseChanged {
            task_id: "task".into(),
            turn_id: "turn".into(),
            decision: 1,
            phase: TaskPhase::SelectingAction
        }));
        for text in ["Checking ", "the index"] {
            let event = summary(1, text);
            assert!(p.accept(&event));
            p.live.apply(&app, &slot, &event);
        }
        assert!(!p.accept(&summary(2, "foreign")) && !p.accept(&summary(1, "bad\x1b")));
        let collapsed = app.render().text();
        assert!(collapsed.contains("Thinking summary") && !collapsed.contains("Checking"));
        p.live.toggle();
        crate::golden_frames::check(
            "public-summary",
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/golden/public-summary.frame"
            )),
            app.render(),
        );
        assert!(app.render().text().contains("Checking the index"));
        assert_eq!(slot.children().len(), 1);
        assert_eq!(p.live.take_calls(&app).len(), 1);
    }

    #[test]
    fn interrupted_tool_is_not_reported_as_finished_or_still_running() {
        let app = TestApp::new(72, 16);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let slot = super::super::mount_activity_slot(&app, &shell.transcript, 0);
        let mut rows = LiveRows::default();
        rows.apply(&app, &slot, &progress("a", Phase::Admitted, 0));
        rows.apply(&app, &slot, &progress("a", Phase::Dispatched, 2));
        rows.take_calls(&app);
        let frame = app.render().text();
        assert!(
            frame.contains("final status unavailable") && !frame.contains("dispatched ·"),
            "{frame}"
        );
    }
}
