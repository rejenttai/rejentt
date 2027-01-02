//! Bounded, ephemeral presentation scoped to a single admitted turn. The
//! caller validates session/task/turn before handing us owner-only payloads.
//! These widgets do not enter TaskSession history or recreate tool authority.
use crate::tool_call::{Outcome, ToolCall};
use opentui::prelude::*;
use rejentt::streaming::{
    ProcessOutputStream, StreamEvent, ToolDetailField, ToolProgressPhase as Phase,
};
use std::{cell::RefCell, collections::HashMap, ops::Range, rc::Rc, time::Instant};

// Bound retained local observation bytes to the same per-decision envelope as
// the host. The native expandable detail independently pages this text.
const MAX_OBSERVATION_BYTES: usize = rejentt::streaming::MAX_FRONTEND_RESULT_BYTES;
// Charge a conservative per-row widget/identity/settlement reserve against the
// same budget, even when its body is empty. This bounds metadata-only streams.
const ROW_RESERVE: usize = 4096;
const MAX_ROW_METADATA_BYTES: usize = MAX_OBSERVATION_BYTES;
const NOTICE: &str = "Local activity cache budget reached · further detail unavailable";

struct ActivityWindow {
    body: View,
    status: Text,
    views: Vec<View>,
    start: usize,
    page_size: usize,
    following: bool,
    mounted: Range<usize>,
}
impl ActivityWindow {
    fn page_size(app: &App) -> usize {
        // Collapsed rows consume a title and a margin. Keep at least a few
        // rows available for navigation on short terminals.
        usize::from(app.size().1.saturating_sub(6) / 2).clamp(3, 40)
    }

    fn new(app: &App, slot: &View, views: Vec<View>) -> Rc<RefCell<Self>> {
        let previous = Text::new(app, "‹ Older activity").fg(app.theme().muted);
        let next = Text::new(app, "Newer activity ›").fg(app.theme().muted);
        let status = Text::new(app, "").fg(app.theme().muted);
        let body = View::new(app).column().shrink(0.0);
        let state = Rc::new(RefCell::new(Self {
            body: body.clone(),
            status: status.clone(),
            views,
            start: 0,
            page_size: Self::page_size(app),
            following: true,
            mounted: 0..0,
        }));
        // The state owns only the body and the passive label; it does not own
        // the buttons, nav, or outer slot. No event-handler reference cycle.
        for (button, forward) in [(&previous, false), (&next, true)] {
            let state = state.clone();
            button.on_click(move |cx, _| {
                cx.stop_propagation();
                state.borrow_mut().move_page(cx.app(), forward);
            });
        }
        slot.clear();
        slot.add(
            &View::new(app)
                .row()
                .gap(2)
                .child(&previous)
                .child(&status)
                .child(&next),
        );
        slot.add(&body);
        state.borrow_mut().sync(app);
        state
    }

    fn sync(&mut self, app: &App) {
        self.page_size = Self::page_size(app);
        let tail = self.views.len().saturating_sub(self.page_size);
        self.start = if self.following {
            tail
        } else {
            self.start.min(tail)
        };
        let range = self.start
            ..self
                .start
                .saturating_add(self.page_size)
                .min(self.views.len());
        if range != self.mounted {
            // Keep overlapping row objects attached and in order, preserving
            // their selection, geometry and detail state across live updates.
            for index in self.mounted.clone().filter(|i| !range.contains(i)) {
                self.views[index].detach();
            }
            for index in range.clone().filter(|i| !self.mounted.contains(i)) {
                self.body.insert(index - range.start, &self.views[index]);
            }
            self.mounted = range;
        }
        self.status.set_text(format!(
            "{}–{} / {}",
            self.start + 1,
            self.mounted.end,
            self.views.len()
        ));
    }

    fn move_page(&mut self, app: &App, forward: bool) {
        let tail = self.views.len().saturating_sub(Self::page_size(app));
        self.start = if forward {
            self.start.saturating_add(self.page_size).min(tail)
        } else {
            self.start.saturating_sub(self.page_size)
        };
        self.following = self.start == tail;
        self.sync(app);
    }
}

#[derive(Default)]
pub(super) struct LiveRows {
    rows: Vec<Row>,
    overflow: bool,
    tool_index: HashMap<String, usize>,
    run_index: HashMap<String, usize>,
    summary_index: HashMap<(u64, u64, u64), usize>,
    body_bytes: usize,
    window: Option<Rc<RefCell<ActivityWindow>>>,
    slot: Option<View>,
}

struct Row {
    key: Key,
    call: ToolCall,
    clipped: bool,
    settled: bool,
    retained: Option<RetainedFieldCursor>,
}

struct RetainedFieldCursor {
    fields: Vec<ToolDetailField>,
    part: u32,
    last: bool,
    incomplete: bool,
}

impl RetainedFieldCursor {
    /// A valid initial field or a next contiguous part. Reject duplicates and
    /// never let an orphaned field extend the bounded per-invocation cache.
    fn advance(&mut self, field: ToolDetailField, part: u32, last: bool) -> bool {
        if self.fields.last() == Some(&field) {
            if self.last || part <= self.part {
                return false;
            }
            if self.part.checked_add(1) != Some(part) {
                self.incomplete = true;
            }
        } else {
            if self.fields.contains(&field) {
                return false;
            }
            if !self.last || part != 0 {
                self.incomplete = true;
            }
            self.fields.push(field);
        }
        self.part = part;
        self.last = last;
        true
    }
}

enum Key {
    Tool {
        operation: String,
        provider_id: Option<String>,
        run: Option<String>,
        phase: Phase,
        elapsed_ms: u64,
        observed_at: Instant,
        displayed_second: u64,
        output_seq: (u64, u32),
        last_stream: Option<ProcessOutputStream>,
    },
    Summary,
}

fn label(phase: Phase) -> (&'static str, Outcome) {
    match phase {
        Phase::Admitted => ("admitted", Outcome::Notice),
        Phase::AwaitingApproval => ("awaiting approval", Outcome::Notice),
        Phase::AwaitingUser => ("awaiting your answer", Outcome::Notice),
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
        Phase::AwaitingUser => 1,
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
    fn append(&mut self, text: &str, truncated: bool, available: usize) {
        if self.clipped {
            return;
        }
        let cap = if text.len() > available {
            available.saturating_sub("\n[local detail cache clipped]".len())
        } else {
            available
        };
        let end = text.floor_char_boundary(text.len().min(cap));
        self.call.append_body(&text[..end]);
        self.clipped = truncated || end < text.len();
        if end < text.len() {
            self.call.append_body("\n[local detail cache clipped]");
        }
        if truncated {
            self.call.append_body("\n[capture truncated]");
        }
    }
    fn replace(&mut self, app: &App, text: &str, available: usize) {
        let end = text.floor_char_boundary(text.len().min(available));
        self.clipped = end < text.len();
        let mut body = text[..end].to_owned();
        if self.clipped {
            body.push_str("\n[local detail cache clipped]");
        }
        self.call.set_body(app, &body);
    }
}
impl LiveRows {
    pub(super) fn contains_tool(&self, id: &str) -> bool {
        self.tool_index.contains_key(id)
    }
    pub(super) fn contains_run(&self, id: &str) -> bool {
        self.run_index.contains_key(id)
    }
    fn available(&self) -> usize {
        MAX_OBSERVATION_BYTES.saturating_sub(self.body_bytes)
    }

    fn reaccount(&mut self, index: usize, before: usize) {
        self.body_bytes = self
            .body_bytes
            .saturating_sub(before)
            .saturating_add(self.rows[index].call.body_len());
    }
    fn register_run(&mut self, run: Option<&str>, index: usize) {
        if let Some(run) = run {
            let current = self.run_index.entry(run.to_owned()).or_insert(index);
            *current = (*current).max(index);
        }
    }
    fn visible_range(&self) -> Range<usize> {
        self.window
            .as_ref()
            .map_or(0..self.rows.len(), |window| window.borrow().mounted.clone())
    }
    fn bind_window_call(call: &mut ToolCall, window: &Rc<RefCell<ActivityWindow>>) {
        let weak = Rc::downgrade(window);
        call.bind_activity_navigation(Rc::new(move |app, forward| {
            let Some(window) = weak.upgrade() else {
                return false;
            };
            window.borrow_mut().move_page(app, forward);
            true
        }));
    }
    fn open_window(&mut self, app: &App, slot: &View) {
        let views = self.rows.iter().map(|row| row.call.row_view()).collect();
        let window = ActivityWindow::new(app, slot, views);
        for row in &mut self.rows {
            Self::bind_window_call(&mut row.call, &window);
        }
        self.window = Some(window);
        if self.overflow {
            slot.add(&Text::new(app, NOTICE).fg(app.theme().muted));
        }
    }
    fn add_row(&mut self, app: &App, slot: &View, mut row: Row) {
        self.slot.get_or_insert_with(|| slot.clone());
        if let Some(window) = &self.window {
            Self::bind_window_call(&mut row.call, window);
            let mut window = window.borrow_mut();
            let view = row.call.row_view();
            view.detach();
            window.views.push(view);
            window.sync(app);
        }
        self.rows.push(row);
        if self.window.is_none() && self.rows.len() > ActivityWindow::page_size(app) {
            self.open_window(app, slot);
        }
    }

    pub(super) fn page_activity(&self, app: &App, forward: bool) -> bool {
        let Some(window) = &self.window else {
            return false;
        };
        window.borrow_mut().move_page(app, forward);
        true
    }

    pub(super) fn settle(
        &mut self,
        app: &App,
        run_id: &str,
        summary: crate::tool_call::ProcessSummary,
    ) {
        // A continuation may have its own invocation but the same process.
        // Apply settlement to the newest owning row, never by tool name.
        let Some(index) = self.run_index.get(run_id).copied() else {
            return;
        };
        let before = self.rows[index].call.body_len();
        let row = &mut self.rows[index];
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
        if row.settled {
            return;
        }
        row.settled = true;
        row.call.prepend_body(&format!(
            "Settlement: {status}\nCleanup: {} · recovery hold: {}\nRetained output: {} bytes{}\n",
            if summary.cleanup_confirmed {
                "confirmed"
            } else {
                "unconfirmed"
            },
            if summary.recovery_hold {
                "active"
            } else {
                "none"
            },
            summary.retained_output_bytes,
            if summary.truncated {
                " · truncated"
            } else {
                ""
            }
        ));
        self.reaccount(index, before);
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
        self.body_bytes = 0;
        self.tool_index.clear();
        self.run_index.clear();
        self.summary_index.clear();
        // The mounted navigation owns the window until the transcript slot
        // is removed; it can page already-settled rows without a running turn.
        self.window.take();
        self.slot.take();
        std::mem::take(&mut self.rows)
            .into_iter()
            .map(|r| r.call)
            .collect()
    }

    // Snapshot only at final handoff of the invocation's row collection.
    // Bound object lifetimes to the cache, not to detached native views.
    pub(super) fn for_each_settled(&self, mut visit: impl FnMut(&str, &str, Outcome, &ToolCall)) {
        let mut by_order = self.tool_index.iter().collect::<Vec<_>>();
        by_order.sort_unstable_by_key(|(_, index)| **index);
        for (id, index) in by_order {
            if let Some(Row {
                key: Key::Tool {
                    operation, phase, ..
                },
                call,
                ..
            }) = self.rows.get(*index)
            {
                if rank(*phase) >= rank(Phase::Yielded) {
                    visit(id, operation, label(*phase).1, call);
                }
            }
        }
    }
    pub(super) fn has_details(&self) -> bool {
        self.body_bytes != 0
    }

    pub(super) fn page_visible_details(
        &self,
        app: &App,
        transcript: &ScrollBox,
        forward: bool,
    ) -> bool {
        self.rows[self.visible_range()]
            .iter()
            .rev()
            .any(|r| r.call.page_visible_details(app, transcript, forward))
    }
    pub(super) fn toggle_visible_details(&mut self, app: &App, transcript: &ScrollBox) {
        let range = self.visible_range();
        for row in &mut self.rows[range] {
            row.call.toggle_visible_details(app, transcript);
        }
    }

    #[cfg(test)]
    pub(super) fn page_details(&self, forward: bool) -> bool {
        self.rows[self.visible_range()]
            .iter()
            .rev()
            .any(|r| r.call.page_details(forward))
    }

    #[cfg(test)]
    pub(super) fn toggle(&mut self) {
        let range = self.visible_range();
        for r in &mut self.rows[range] {
            r.call.toggle_details();
        }
    }

    fn room(&mut self, app: &App, slot: &View) -> bool {
        if self.overflow {
            return false;
        }
        if self
            .rows
            .len()
            .saturating_add(1)
            .saturating_mul(ROW_RESERVE)
            <= MAX_ROW_METADATA_BYTES
        {
            return true;
        }
        if !self.overflow {
            slot.add(&Text::new(app, NOTICE).fg(app.theme().muted));
            self.overflow = true;
        }
        false
    }

    // The owner's monotonic observation clock is not a new progress event.
    // Do not advance yielded, terminal, or unconfirmed work. A new host event
    // always replaces this estimate, even when its actual duration is shorter.
    pub(super) fn refresh_elapsed(&mut self, app: &App, now: Instant) {
        if let Some(window) = &self.window {
            if window.borrow().page_size != ActivityWindow::page_size(app) {
                window.borrow_mut().sync(app);
            }
        } else if self.rows.len() > ActivityWindow::page_size(app) {
            if let Some(slot) = self.slot.clone() {
                self.open_window(app, &slot);
            }
        }
        let range = self.visible_range();
        for row in &mut self.rows[range] {
            let Key::Tool {
                operation,
                phase,
                elapsed_ms,
                observed_at,
                displayed_second,
                ..
            } = &mut row.key
            else {
                continue;
            };
            if rank(*phase) >= rank(Phase::Yielded) {
                continue;
            }
            let age = now.saturating_duration_since(*observed_at);
            if age.as_secs() == 0 || age.as_secs() == *displayed_second {
                continue;
            }
            *displayed_second = age.as_secs();
            let estimated =
                elapsed_ms.saturating_add(u64::try_from(age.as_millis()).unwrap_or(u64::MAX));
            let (status, tone) = label(*phase);
            row.call.set_header(
                app,
                &format!("{operation} · {status} · ~{}s elapsed", estimated / 1000),
                tone,
            );
        }
    }

    #[cfg(test)]
    pub(super) fn apply(&mut self, app: &App, slot: &View, event: &StreamEvent) {
        self.apply_at(app, slot, event, Instant::now())
    }

    pub(super) fn apply_at(&mut self, app: &App, slot: &View, event: &StreamEvent, at: Instant) {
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
                let position = self.tool_index.get(invocation_id).copied();
                let (status, tone) = label(*phase);
                // Delivery/backpressure can lag behind the host. Report the
                // observation's real elapsed time, not a speculative live clock.
                let title = if rank(*phase) < 4 {
                    format!("{operation} · {status} · {elapsed_ms} ms at update")
                } else {
                    format!("{operation} · {status} · {elapsed_ms} ms")
                };
                if let Some(i) = position {
                    let before = self.rows[i].call.body_len();
                    let available = self.available().saturating_add(before);
                    let row = &mut self.rows[i];
                    let Key::Tool {
                        operation: op,
                        provider_id,
                        phase: previous,
                        elapsed_ms: ms,
                        observed_at,
                        displayed_second,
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
                    *observed_at = at;
                    *displayed_second = 0;
                    if run.is_none() {
                        run.clone_from(run_id);
                    }
                    let run = run.clone();
                    row.call.set_header(app, &title, tone);
                    if let Some(detail) = detail {
                        // The authoritative retained result replaces the streaming
                        // preview, including truncation and settlement metadata.
                        if let Some(retained) = &row.retained {
                            let note = if !retained.last || retained.incomplete {
                                "\n[retained detail delivery incomplete]"
                            } else {
                                ""
                            };
                            row.call
                                .prepend_body(&format!("{}{note}\n", detail.display_metadata()));
                        } else {
                            row.replace(app, &detail.display_text(), available);
                        }
                    }
                    if rank(*phase) >= rank(Phase::Yielded)
                        && detail.is_none()
                        && row.retained.is_some()
                    {
                        row.call
                            .prepend_body("[retained detail final metadata unavailable]\n");
                    }
                    self.reaccount(i, before);
                    self.register_run(run.as_deref(), i);
                } else if *phase == Phase::Admitted && self.room(app, slot) {
                    let i = self.rows.len();
                    self.tool_index.insert(invocation_id.clone(), i);
                    self.register_run(run_id.as_deref(), i);
                    self.add_row(
                        app,
                        slot,
                        Row {
                            key: Key::Tool {
                                operation: operation.clone(),
                                provider_id: tool_call_id.clone(),
                                run: run_id.clone(),
                                phase: *phase,
                                elapsed_ms: *elapsed_ms,
                                observed_at: at,
                                displayed_second: 0,
                                output_seq: (0, 0),
                                last_stream: None,
                            },
                            call: ToolCall::mount(app, slot, &title, tone, String::new()),
                            clipped: false,
                            settled: false,
                            retained: None,
                        },
                    );
                }
            }
            StreamEvent::TaskToolOutput {
                invocation_id,
                run_id,
                output_sequence,
                output_part,
                stream,
                text,
                truncated,
                ..
            } if identifier(run_id) && text.len() <= 16384 && super::safe_text(text) == *text => {
                let Some(index) = self.tool_index.get(invocation_id).copied() else {
                    return;
                };
                let available = self.available();
                let before = self.rows[index].call.body_len();
                let row = &mut self.rows[index];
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
                    || row.retained.is_some()
                    || run.as_ref().is_some_and(|known| known != run_id)
                    || (*output_sequence, *output_part) <= *output_seq
                {
                    return;
                }
                if run.is_none() {
                    *run = Some(run_id.clone());
                }
                *output_seq = (*output_sequence, *output_part);
                if *last_stream == Some(*stream) {
                    row.append(text, *truncated, available);
                } else {
                    *last_stream = Some(*stream);
                    let stream = match stream {
                        ProcessOutputStream::Stdout => "stdout",
                        ProcessOutputStream::Stderr => "stderr",
                    };
                    let sep = if row.call.body_len() == 0 { "" } else { "\n" };
                    row.append(&format!("{sep}{stream}: {text}"), *truncated, available);
                }
                self.reaccount(index, before);
                self.register_run(Some(run_id), index);
            }

            StreamEvent::TaskToolDetailPart {
                invocation_id,
                run_id,
                field,
                part,
                last,
                text,
                ..
            } if run_id.as_deref().is_none_or(identifier)
                && text.len() <= 16384
                && super::safe_text(text) == *text =>
            {
                let Some(index) = self.tool_index.get(invocation_id).copied() else {
                    return;
                };
                let available = self.available();
                let before = self.rows[index].call.body_len();
                let row = &mut self.rows[index];
                let Key::Tool { run, phase, .. } = &mut row.key else {
                    return;
                };
                // Parts are owner-authorized observations for this already
                // admitted invocation, immediately before actual settlement.
                if rank(*phase) >= rank(Phase::Yielded)
                    || run
                        .as_ref()
                        .is_some_and(|known| run_id.as_ref() != Some(known))
                {
                    return;
                }
                if run.is_none() {
                    run.clone_from(run_id);
                }
                if row.retained.is_none() {
                    row.retained = Some(RetainedFieldCursor {
                        fields: vec![*field],
                        part: *part,
                        last: *last,
                        incomplete: *part != 0,
                    });
                    // The authoritative retained output supersedes preview.
                    // Replace once, not with a second independent raw buffer.
                    row.replace(
                        app,
                        &format!("{}: {text}", field.label()),
                        available.saturating_add(before),
                    );
                } else if let Some(cursor) = &mut row.retained {
                    let new_field = cursor.fields.last() != Some(field);
                    if !cursor.advance(*field, *part, *last) {
                        return;
                    }
                    if new_field {
                        row.append(&format!("\n{}: {text}", field.label()), false, available);
                    } else {
                        row.append(text, false, available);
                    }
                }
                self.reaccount(index, before);
                self.register_run(run_id.as_deref(), index);
            }

            StreamEvent::PublicReasoningSummaryDelta {
                decision,
                item_index,
                part_index,
                text,
                ..
            } => {
                let key = (*decision, *item_index, *part_index);
                let i = if let Some(i) = self.summary_index.get(&key).copied() {
                    i
                } else if self.room(app, slot) {
                    let i = self.rows.len();
                    self.summary_index.insert(key, i);
                    self.add_row(
                        app,
                        slot,
                        Row {
                            key: Key::Summary,
                            call: ToolCall::mount(
                                app,
                                slot,
                                "Thinking summary",
                                Outcome::Notice,
                                String::new(),
                            ),
                            clipped: false,
                            settled: false,
                            retained: None,
                        },
                    );
                    i
                } else {
                    return;
                };
                let available = self.available();
                let before = self.rows[i].call.body_len();
                self.rows[i].append(text, false, available);
                self.reaccount(i, before);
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
            output_part: 0,
            text: text.into(),
            stream: ProcessOutputStream::Stdout,
            truncated: false,
        }
    }

    #[test]
    fn offscreen_rows_reconcile_by_id_and_remain_pageable_after_settlement() {
        let app = TestApp::new(90, 28);
        let shell = Shell::mount(&app, Path::new("workspace"), None);
        let slot = super::super::mount_activity_slot(&app, &shell.transcript, 0);
        let mut rows = LiveRows::default();
        for i in 0..100 {
            let id = format!("id-{i}");
            let mut event = progress(&id, Phase::Admitted, 0);
            if let StreamEvent::TaskToolProgress { operation, .. } = &mut event {
                *operation = format!("tool-{i}");
            }
            rows.apply(&app, &slot, &event);
        }
        assert_eq!(rows.rows.len(), 100);
        let window = rows.window.clone().unwrap();
        assert!(window.borrow().mounted.start > 32);
        assert!(window.borrow().body.children().len() <= ActivityWindow::page_size(&app));
        let mut finished = progress("id-0", Phase::Completed, 777);
        if let StreamEvent::TaskToolProgress {
            operation, detail, ..
        } = &mut finished
        {
            *operation = "tool-0".into();
            *detail = Some(ToolPresentationDetail::Written { bytes: 99 });
        }
        rows.apply(&app, &slot, &finished);
        let id = rows.rows[0].call.row_view().id();
        assert!(rows.rows[0].call.has_details());
        while window.borrow().start > 0 {
            assert!(rows.page_activity(&app, false));
        }
        assert_eq!(window.borrow().body.children()[0].id(), id);
        app.render();
        shell.transcript.scroll_to(0.0, 0.0);
        let frame = app.render().text();
        assert!(frame.contains("tool-0 · completed · 777 ms"), "{frame}");
        let calls = rows.take_calls(&app);
        assert_eq!(calls.len(), 100);
        assert!(calls[99].belongs_to(&shell.transcript));
        assert!(calls[0].has_activity_navigation());
        assert!(calls[0].page_activity(&app, true));
        assert!(window.borrow().start > 0);
        slot.detach();
        assert!(!calls[99].belongs_to(&shell.transcript));
    }

    #[test]
    fn aggregate_tool_bytes_and_metadata_have_an_explicit_cache_boundary() {
        let app = TestApp::new(90, 28);
        let shell = Shell::mount(&app, Path::new("workspace"), None);
        let slot = super::super::mount_activity_slot(&app, &shell.transcript, 0);
        let mut rows = LiveRows::default();
        let fragment = "🦀x".repeat(3000);
        for i in 0..8 {
            let id = format!("id-{i}");
            rows.apply(&app, &slot, &progress(&id, Phase::Admitted, 0));
            rows.apply(&app, &slot, &progress(&id, Phase::Dispatched, 0));
            for seq in 1..=64 {
                rows.apply(&app, &slot, &chunk(&id, seq, &fragment));
            }
        }
        assert!(rows.body_bytes <= MAX_OBSERVATION_BYTES + rows.rows.len() * ROW_RESERVE);
        // Even an exhausted output cache retains new typed identities/state.
        for n in 0..MAX_ROW_METADATA_BYTES / ROW_RESERVE {
            rows.apply(
                &app,
                &slot,
                &progress(&format!("meta-{n}"), Phase::Admitted, 0),
            );
        }
        assert!(rows.overflow);
        assert_eq!(rows.rows.len(), MAX_ROW_METADATA_BYTES / ROW_RESERVE);
        assert!(rows.rows.iter().any(|row| row.clipped));
        assert_eq!(
            rows.body_bytes,
            rows.rows.iter().map(|r| r.call.body_len()).sum::<usize>()
        );
        let count = rows.rows.len();
        rows.apply(
            &app,
            &slot,
            &progress("unadmitted-presentation", Phase::Admitted, 0),
        );
        assert_eq!(rows.rows.len(), count);
    }

    #[test]
    fn split_native_output_deduplicates_by_sequence_and_part() {
        let app = TestApp::new(90, 28);
        let shell = Shell::mount(&app, Path::new("workspace"), None);
        let slot = super::super::mount_activity_slot(&app, &shell.transcript, 0);
        let mut rows = LiveRows::default();
        rows.apply(&app, &slot, &progress("a", Phase::Admitted, 0));
        rows.apply(&app, &slot, &progress("a", Phase::Dispatched, 0));
        rows.apply(&app, &slot, &chunk("a", 1, &"x".repeat(8192)));
        let mut suffix = chunk("a", 1, "suffix-marker");
        if let StreamEvent::TaskToolOutput { output_part, .. } = &mut suffix {
            *output_part = 1;
        }
        rows.apply(&app, &slot, &suffix);
        let before = rows.body_bytes;
        rows.apply(&app, &slot, &suffix);
        assert_eq!(rows.body_bytes, before);
        assert_eq!(before, "stdout: ".len() + 8192 + "suffix-marker".len());
        rows.toggle();
        while rows.page_details(true) {}
        assert!(app.render().text().contains("suffix-marker"));
    }

    #[test]
    fn retained_detail_reconciles_without_replacing_large_suffix_with_excerpt() {
        use rejentt::streaming::ToolDetailField;
        let app = TestApp::new(90, 28);
        let shell = Shell::mount(&app, Path::new("workspace"), None);
        let slot = super::super::mount_activity_slot(&app, &shell.transcript, 0);
        let mut rows = LiveRows::default();
        rows.apply(&app, &slot, &progress("a", Phase::Admitted, 0));
        rows.apply(&app, &slot, &progress("a", Phase::Dispatched, 0));
        let fragment = |id: &str, part, last, text: &str| StreamEvent::TaskToolDetailPart {
            session_id: "session".into(),
            task_id: "task".into(),
            turn_id: "turn".into(),
            invocation_id: id.into(),
            run_id: None,
            field: ToolDetailField::ExtensionResult,
            part,
            last,
            text: text.into(),
        };
        rows.apply(&app, &slot, &fragment("foreign", 0, true, "forbidden"));
        assert_eq!(rows.body_bytes, 0);
        let first = "🐘".repeat(2048);
        rows.apply(&app, &slot, &fragment("a", 0, false, &first));
        rows.apply(&app, &slot, &fragment("a", 1, true, "tail-retained-marker"));
        let before = rows.body_bytes;
        rows.apply(&app, &slot, &fragment("a", 1, true, "duplicated"));
        assert_eq!(rows.body_bytes, before);
        let mut finish = progress("a", Phase::Completed, 100);
        if let StreamEvent::TaskToolProgress { detail, .. } = &mut finish {
            *detail = Some(
                serde_json::from_value(serde_json::json!({
                    "kind":"extension","result":{"text":"tiny-settlement-excerpt","clipped":true}
                }))
                .unwrap(),
            );
        }
        rows.apply(&app, &slot, &finish);
        assert!(rows.body_bytes >= before);
        rows.toggle();
        while rows.page_details(true) {}
        let frame = app.render().text();
        assert!(frame.contains("tail-retained-marker"), "{frame}");
        assert!(!frame.contains("tiny-settlement-excerpt"));
        assert!(!frame.contains("duplicated") && !frame.contains("forbidden"));
    }

    #[test]
    fn elapsed_is_observational_and_settlement_replaces_the_estimate() {
        use std::time::Duration;
        let app = TestApp::new(90, 28);
        let shell = Shell::mount(&app, Path::new("workspace"), None);
        let slot = super::super::mount_activity_slot(&app, &shell.transcript, 0);
        let mut rows = LiveRows::default();
        let at = Instant::now();
        rows.apply_at(&app, &slot, &progress("a", Phase::Admitted, 0), at);
        rows.apply_at(&app, &slot, &progress("a", Phase::Dispatched, 450), at);
        rows.refresh_elapsed(&app, at + Duration::from_secs(2));
        assert!(app.render().text().contains("dispatched · ~2s elapsed"));
        rows.apply_at(
            &app,
            &slot,
            &progress("a", Phase::Completed, 760),
            at + Duration::from_secs(3),
        );
        rows.refresh_elapsed(&app, at + Duration::from_secs(8));
        let frame = app.render().text();
        assert!(frame.contains("completed · 760 ms"));
        assert!(!frame.contains("~2s elapsed"));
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
