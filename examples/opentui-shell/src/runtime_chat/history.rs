//! Paged presentation of the retained, host-authorized session. Cursors index
//! the existing Core slices: discovering a page does not flatten, clone or
//! rescan the conversation. UI budgets never reject a turn or trim stored data.
mod detail_cache;
use super::*;
use detail_cache::DetailCache;
use rejentt::task_lifecycle::{TaskHistoryRecord, TaskHistoryView, Turn, TurnActivitySummary};

// A boundary immediately before a record. Part 0 is a task prompt, parts
// 1..=activity_count are observations, and the last part is the outcome.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Cursor(usize, usize, usize);

impl Cursor {
    fn at_task(index: usize) -> Self {
        Self(index, 0, 0)
    }

    fn last_part(turn: Option<&Turn>) -> usize {
        turn.map_or(1, |turn| turn.activity_history().len() + 1)
    }

    fn previous(self, tasks: &[TaskHistoryRecord]) -> Option<Self> {
        let Self(task, turn, part) = self;
        if part > 1 || (part == 1 && turn == 0) {
            return Some(Self(task, turn, part - 1));
        }
        if part == 1 {
            return Some(Self(
                task,
                turn - 1,
                Self::last_part(tasks[task].turns().get(turn - 1)),
            ));
        }
        let task = task.checked_sub(1)?;
        let turns = tasks[task].turns();
        Some(Self(
            task,
            turns.len().saturating_sub(1),
            Self::last_part(turns.last()),
        ))
    }

    fn next(self, tasks: &[TaskHistoryRecord]) -> Self {
        let Self(task, turn, part) = self;
        let turns = tasks[task].turns();
        if part < Self::last_part(turns.get(turn)) {
            Self(task, turn, part + 1)
        } else if turn + 1 < turns.len() {
            Self(task, turn + 1, 1)
        } else {
            Self::at_task(task + 1)
        }
    }

    fn bytes(self, tasks: &[TaskHistoryRecord]) -> usize {
        let Self(index, turn, part) = self;
        let task = &tasks[index];
        if part == 0 {
            return task.description().len();
        }
        match task.turns().get(turn) {
            Some(t) if part == Self::last_part(Some(t)) => match t.outcome() {
                Some(TurnOutcome::Success { result }) => result.len(),
                _ => 0,
            },
            _ => 0,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Budget {
    pub(super) entries: usize,
    pub(super) bytes: usize,
}

impl Budget {
    pub(super) fn for_screen((cols, rows): (u16, u16)) -> Self {
        // Two viewports of overscan; cap the hot cache even if a host reports
        // enormous geometry. Oversized individual authorized entries are shown
        // intact on their own page, not silently dropped at a cache boundary.
        Self {
            entries: (usize::from(rows) * 2).clamp(12, 192),
            bytes: (usize::from(cols) * usize::from(rows))
                .saturating_mul(8)
                .clamp(16 * 1024, 256 * 1024),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Page {
    start: Cursor,
    end: Cursor,
}

impl Page {
    fn from_edge(
        tasks: &[TaskHistoryRecord],
        edge: Cursor,
        limit: Cursor,
        backwards: bool,
        budget: Budget,
    ) -> Self {
        let mut cursor = edge;
        let mut bytes = 0usize;
        for n in 0..budget.entries {
            if cursor == limit {
                break;
            }
            let row = if backwards {
                cursor.previous(tasks).expect("noninitial page edge")
            } else {
                cursor
            };
            let next_bytes = bytes.saturating_add(row.bytes(tasks));
            if n != 0 && next_bytes > budget.bytes {
                break;
            }
            bytes = next_bytes;
            cursor = if backwards { row } else { row.next(tasks) };
        }
        if backwards {
            Self {
                start: cursor,
                end: edge,
            }
        } else {
            Self {
                start: edge,
                end: cursor,
            }
        }
    }

    fn render(
        self,
        app: &App,
        transcript: &ScrollBox,
        calls: &mut VecDeque<crate::tool_call::ToolCall>,
        session: &TaskHistoryView,
        cache: &DetailCache,
    ) {
        let tasks = session.list_tasks();
        let owner = session.id().to_string();
        let mut pos = self.start;
        while pos != self.end {
            let Cursor(index, turn, part) = pos;
            let task = &tasks[index];
            if part == 0 {
                let text = task.description();
                // Check terminal safety on the complete authorized item; never
                // expose a partial unsafe prompt, raw error, or private summary.
                if text.chars().all(displayable_char) {
                    transcript.add(&crate::RejenttDark::submitted_prompt(app, text, None));
                } else {
                    add_history_note(app, transcript, "Saved prompt has unsafe terminal text");
                }
            } else if let Some(turn) = task.turns().get(turn) {
                if let Some(summary) = turn.activity_history().get(part - 1) {
                    let call = cache
                        .mount(&owner, task, turn, part - 1, app, transcript)
                        .or_else(|| match summary {
                            TurnActivitySummary::ExtensionCompleted => {
                                Some(crate::tool_call::ToolCall::mount(
                                    app,
                                    transcript,
                                    "Extension completed",
                                    crate::tool_call::Outcome::Complete,
                                    "Live detail not retained for this view".into(),
                                ))
                            }
                            _ => crate::tool_call::ToolCall::retained_activity(
                                app, transcript, *summary,
                            )
                            .inspect(|call| {
                                if matches!(
                                    summary,
                                    TurnActivitySummary::ProcessFinished { .. }
                                        | TurnActivitySummary::OfflineReadOnlyExecFinished { .. }
                                        | TurnActivitySummary::TextReplaced { .. }
                                ) {
                                    call.append_body("\nLive detail not retained for this view");
                                }
                            }),
                        });
                    if let Some(call) = call.filter(|c| c.has_details()) {
                        calls.push_back(call);
                    }
                } else {
                    match turn.outcome() {
                        Some(TurnOutcome::Success { result }) => {
                            if !result.chars().all(displayable_char) {
                                add_history_note(
                                    app,
                                    transcript,
                                    "Saved reply has unsafe terminal text",
                                );
                            } else if AssistantMessage::mount(app, transcript, result.len())
                                .complete(result)
                                .is_err()
                            {
                                add_history_note(
                                    app,
                                    transcript,
                                    "Saved reply could not be displayed",
                                );
                            }
                        }
                        Some(TurnOutcome::Failure { .. }) => {
                            add_history_note(app, transcript, "Turn failed")
                        }
                        None => add_history_note(
                            app,
                            transcript,
                            match turn.state() {
                                TurnState::Pending => "Saved turn not started",
                                TurnState::Running => "Saved turn was interrupted",
                                TurnState::Cancelled => "Turn cancelled",
                                TurnState::Failed => "Turn failed",
                                TurnState::Succeeded => "Turn completed without a saved reply",
                            },
                        ),
                    }
                }
            } else {
                add_history_note(
                    app,
                    transcript,
                    match task.state() {
                        TaskState::Pending => "Saved task not started",
                        TaskState::Running => "Saved task was interrupted",
                        TaskState::Succeeded => "Task completed without a saved turn",
                        TaskState::Failed => "Task failed",
                        TaskState::Cancelled => "Task cancelled",
                    },
                );
            }
            pos = pos.next(tasks);
        }
    }
}

struct MountedGroup {
    end: Cursor,
    rows: Vec<AnyWidget>,
    bytes: usize,
}

// A rolling window keeps at most three adjacent groups mounted. Keeping
// shared widget handles preserves selection and expanded rows at a seam.
struct Tile {
    page: Page,
    rows: Vec<AnyWidget>,
    calls: VecDeque<crate::tool_call::ToolCall>,
    live: bool,
}

struct ParkedTail {
    page: Page,
    rows: Vec<AnyWidget>,
    calls: VecDeque<crate::tool_call::ToolCall>,
    position: (f64, f64),
}

#[derive(Default)]
pub(super) struct HistoryWindow {
    // End of archived records, exclusive. Everything after this cursor is
    // represented by live widgets rather than a synthesized history replay.
    boundary: Cursor,
    details: DetailCache,
    groups: VecDeque<MountedGroup>,
    parked: Option<ParkedTail>,
    tiles: VecDeque<Tile>,
    anchor: Option<(AnyWidget, f64)>,
}

impl HistoryWindow {
    pub(super) fn remember(&mut self, projection: &Projection) {
        if let (Some(owner), Some(task), Some(turn)) =
            (&projection.session, &projection.task, &projection.turn)
        {
            projection
                .live
                .for_each_settled(|invocation, op, tone, call| {
                    self.details
                        .remember(owner, [task, turn, invocation], op, tone, call);
                });
        }
    }
    pub(super) fn revoke_details(&mut self) {
        self.details = DetailCache::default();
    }

    pub(super) fn restore(
        app: &App,
        transcript: &ScrollBox,
        calls: &mut VecDeque<crate::tool_call::ToolCall>,
        session: &TaskSession,
    ) -> Self {
        let session = session.committed_history_view();
        let tasks = session.list_tasks();
        // The host replaces the single pending placeholder task in place
        // during first submission. It is not a historical user turn.
        if tasks.is_empty()
            || (tasks.len() == 1
                && tasks[0].state() == TaskState::Pending
                && tasks[0].turns().is_empty())
        {
            return Self::default();
        }
        let end = Cursor::at_task(tasks.len());
        let page = Page::from_edge(
            tasks,
            end,
            Cursor::default(),
            true,
            Budget::for_screen(app.size()),
        );
        let details = DetailCache::default();
        page.render(app, transcript, calls, &session, &details);
        let mut bytes = 0;
        let mut pos = page.start;
        while pos < end {
            bytes += pos.bytes(tasks);
            pos = pos.next(tasks);
        }
        Self {
            boundary: page.start,
            details,
            groups: [MountedGroup {
                end,
                rows: transcript.children(),
                bytes,
            }]
            .into(),
            ..Self::default()
        }
    }

    // Called only after an invocation is settled. Keep complete recent live
    // groups. Older widgets are released; canonical records remain reachable
    // via the same host session. Never evict current/in-flight widgets.
    pub(super) fn settle(
        &mut self,
        app: &App,
        transcript: &ScrollBox,
        prompt_id: u32,
        session: &TaskSession,
    ) {
        let rows: Vec<_> = transcript
            .children()
            .into_iter()
            .skip_while(|row| row.id() != prompt_id)
            .collect();
        if rows.is_empty() {
            return;
        }
        let view = session.committed_history_view();
        let tasks = view.list_tasks();
        let end = Cursor::at_task(tasks.len());
        let begin = self.groups.back().map_or(self.boundary, |group| group.end);
        let mut pos = begin;
        let mut bytes = 0usize;
        while pos < end {
            bytes = bytes.saturating_add(pos.bytes(tasks));
            pos = pos.next(tasks);
        }
        self.groups.push_back(MountedGroup { end, rows, bytes });
        let budget = Budget::for_screen(app.size());
        let mut nodes: usize = self.groups.iter().map(|g| g.rows.len()).sum();
        let mut size: usize = self.groups.iter().map(|g| g.bytes).sum();
        let position = transcript.scroll_position();
        let max_scroll =
            f64::from(transcript.content_view().rect().height - transcript.rect().height);
        let was_following = position.1 + 1.0 >= max_scroll;
        let mut removed_height = 0.0;
        while self.groups.len() > 1 && (nodes > budget.entries || size > budget.bytes) {
            let oldest = self.groups.pop_front().expect("nonempty window");
            self.boundary = oldest.end;
            nodes -= oldest.rows.len();
            size -= oldest.bytes;
            // Coordinates of adjacent rows include their margins and wrapping.
            let start_y = oldest.rows.first().map(|row| row.rect().screen_y);
            let next_y = self
                .groups
                .front()
                .and_then(|g| g.rows.first())
                .map(|row| row.rect().screen_y);
            if let (Some(start), Some(next)) = (start_y, next_y) {
                removed_height += (next - start).max(0.0);
            }
            for row in oldest.rows {
                row.detach();
            }
        }
        if !was_following && removed_height > 0.0 {
            transcript.scroll_to(position.0, (position.1 - removed_height).max(0.0));
        }
    }

    pub(super) fn has_older(&self) -> bool {
        self.boundary != Cursor::default()
    }

    pub(super) fn return_to_tail(
        &mut self,
        transcript: &ScrollBox,
        calls: &mut VecDeque<crate::tool_call::ToolCall>,
    ) {
        self.tiles.clear();
        self.anchor = None;
        if let Some(tail) = self.parked.take() {
            transcript.clear();
            for row in tail.rows {
                transcript.add(&row);
            }
            *calls = tail.calls;
            transcript.scroll_to(tail.position.0, tail.position.1);
        }
    }

    #[cfg(test)]
    pub(super) fn tile_count(&self) -> usize {
        self.tiles.len()
    }

    #[cfg(test)]
    pub(super) fn seam_diagnostics(&self) -> String {
        format!(
            "boundary={:?} groups={:?} tiles={:?} parked={} anchor={}",
            self.boundary,
            self.groups
                .iter()
                .map(|g| (g.end, g.rows.len()))
                .collect::<Vec<_>>(),
            self.tiles
                .iter()
                .map(|t| (t.page.start, t.page.end, t.rows.len(), t.live))
                .collect::<Vec<_>>(),
            self.parked.is_some(),
            self.anchor.is_some(),
        )
    }

    pub(super) fn layout_pending(&self) -> bool {
        self.anchor.is_some()
    }

    // Must run after the native frame publishes its Public geometry, not
    // inside layout-changed (which still exposes the preceding frame).
    pub(super) fn reconcile_anchor(&mut self, transcript: &ScrollBox) {
        if let Some((row, relative_y)) = self.anchor.take() {
            let rect = row.rect();
            let (x, y) = transcript.scroll_position();
            let target = (f64::from(rect.top) - relative_y).max(0.0);
            #[cfg(test)]
            if std::env::var_os("REJENTT_TEST_NATIVE_HISTORY_HOME").is_some() {
                eprintln!(
                    "history anchor apply id={} local={} screen={} height={} y={y} target={target}",
                    row.id(),
                    rect.top,
                    rect.screen_y,
                    rect.height
                );
            }
            if (target - y).abs() >= 1.0 {
                transcript.scroll_to(x, target);
            }
        }
    }

    // On approaching a seam, materialize just the adjoining range and evict
    // the farthest range. All source records remain with TaskSession.
    pub(super) fn extend(
        &mut self,
        app: &App,
        transcript: &ScrollBox,
        calls: &mut VecDeque<crate::tool_call::ToolCall>,
        session: &TaskSession,
        older: bool,
    ) -> bool {
        self.extend_view(
            app,
            transcript,
            calls,
            &session.committed_history_view(),
            None,
            older,
        )
    }

    fn extend_view(
        &mut self,
        app: &App,
        transcript: &ScrollBox,
        calls: &mut VecDeque<crate::tool_call::ToolCall>,
        session: &TaskHistoryView,
        shared_details: Option<&DetailCache>,
        older: bool,
    ) -> bool {
        if self.anchor.is_some() {
            return true;
        }
        let tasks = session.list_tasks();
        let tail_page = Page {
            start: self.boundary,
            end: Cursor::at_task(tasks.len()),
        };
        let current = self.parked.as_ref().map_or(tail_page, |p| p.page);
        let edge = if older {
            self.tiles.front().map_or(current.start, |t| t.page.start)
        } else {
            self.tiles.back().map_or(current.end, |t| t.page.end)
        };
        if (older && edge == Cursor::default()) || (!older && edge >= tail_page.end) {
            return false;
        }
        let (scroll_x, scroll_y) = transcript.scroll_position();
        let viewport_height = f64::from(transcript.rect().height);
        let anchor = transcript
            .children()
            .into_iter()
            .find(|r| {
                let rect = r.rect();
                // Direct children are laid out in content coordinates,
                // independent of clipping and translated screen positions.
                rect.height > 0.0
                    && f64::from(rect.top + rect.height) > scroll_y
                    && f64::from(rect.top) < scroll_y + viewport_height
            })
            .map(|row| {
                let rect = row.rect();
                let relative = f64::from(rect.top) - scroll_y;
                #[cfg(test)]
                if std::env::var_os("REJENTT_TEST_NATIVE_HISTORY_HOME").is_some() {
                    eprintln!("history anchor capture id={} local={} screen={} height={} y={scroll_y} relative={relative}",
                        row.id(), rect.top, rect.screen_y, rect.height);
                }
                (row, relative)
            });
        if self.tiles.is_empty() {
            let rows = transcript.children();
            let live = self.parked.is_none();
            if live {
                self.parked = Some(ParkedTail {
                    page: tail_page,
                    rows: rows.clone(),
                    calls: calls.clone(),
                    position: transcript.scroll_position(),
                });
            }
            self.tiles.push_back(Tile {
                page: current,
                rows,
                calls: calls.clone(),
                live,
            });
        }
        let live = !older && edge == self.boundary;
        let tile = if live {
            let tail = self.parked.as_ref().expect("saved live tail");
            for row in &tail.rows {
                transcript.add(row);
            }
            Tile {
                page: tail_page,
                rows: tail.rows.clone(),
                calls: tail.calls.clone(),
                live,
            }
        } else {
            let limit = if older {
                Cursor::default()
            } else {
                self.boundary
            };
            let page = Page::from_edge(tasks, edge, limit, older, Budget::for_screen(app.size()));
            let existing = transcript.children().len();
            let mut detail = VecDeque::new();
            page.render(
                app,
                transcript,
                &mut detail,
                session,
                shared_details.unwrap_or(&self.details),
            );
            if transcript.children().len() == existing {
                add_history_note(app, transcript, "No displayable saved entries");
            }
            let rows: Vec<_> = transcript.children().into_iter().skip(existing).collect();
            if older {
                for (index, row) in rows.iter().enumerate() {
                    transcript.insert(index, row);
                }
            }
            Tile {
                page,
                rows,
                calls: detail,
                live,
            }
        };
        if older {
            self.tiles.push_front(tile);
        } else {
            self.tiles.push_back(tile);
        }
        if self.tiles.len() > 3 {
            let far = if older {
                self.tiles.pop_back()
            } else {
                self.tiles.pop_front()
            };
            let far = far.expect("nonempty window");
            if !older {
                // Both rows belong to previously laid-out adjacent tiles.
                // Their content-local positions include wrapping and margins,
                // so compensate the measured evicted prefix before painting.
                // The deferred anchor correction verifies the final extent.
                if let (Some(first), Some(next)) = (
                    far.rows.first(),
                    self.tiles.front().and_then(|tile| tile.rows.first()),
                ) {
                    let removed = f64::from(next.rect().top - first.rect().top).max(0.0);
                    #[cfg(test)]
                    if std::env::var_os("REJENTT_TEST_NATIVE_HISTORY_HOME").is_some() {
                        eprintln!("history anchor front eviction first={} next={} removed={removed} y={scroll_y}",
                            first.id(), next.id());
                    }
                    transcript.scroll_to(scroll_x, (scroll_y - removed).max(0.0));
                }
            }
            for row in far.rows {
                row.detach();
            }
        }
        self.anchor = anchor.filter(|(row, _)| {
            transcript
                .children()
                .iter()
                .any(|item| item.id() == row.id())
        });
        *calls = self
            .tiles
            .iter()
            .flat_map(|t| t.calls.iter().cloned())
            .collect();
        true
    }

    pub(super) fn navigate(
        &mut self,
        app: &App,
        transcript: &ScrollBox,
        calls: &mut VecDeque<crate::tool_call::ToolCall>,
        session: &TaskSession,
        older: bool,
    ) -> bool {
        if !self.tiles.is_empty() {
            // Explicit jumps use the same cursor as the rolling viewport;
            // switching navigation modes must never duplicate a record.
            let at = if older {
                self.tiles.front()
            } else {
                self.tiles.back()
            }
            .unwrap();
            if older && at.page.start == Cursor::default() {
                transcript.scroll_to(0.0, 0.0);
                return true;
            }
            if at.live && !older {
                self.return_to_tail(transcript, calls);
                return true;
            }
            if let Some(parked) = &mut self.parked {
                parked.page = at.page;
            }
            self.tiles.clear();
            self.anchor = None;
        }
        let edge = match &self.parked {
            Some(tail) => {
                if older {
                    tail.page.start
                } else {
                    tail.page.end
                }
            }
            None if older => self.boundary,
            None => return false,
        };
        if older && edge == Cursor::default() {
            return false;
        }
        if !older && edge == self.boundary {
            self.return_to_tail(transcript, calls);
            return true;
        }
        let limit = if older {
            Cursor::default()
        } else {
            self.boundary
        };
        let session = session.committed_history_view();
        let tasks = session.list_tasks();
        let page = Page::from_edge(tasks, edge, limit, older, Budget::for_screen(app.size()));
        if self.parked.is_none() {
            self.parked = Some(ParkedTail {
                page,
                rows: transcript.children(),
                calls: std::mem::take(calls),
                position: transcript.scroll_position(),
            });
        } else if let Some(tail) = &mut self.parked {
            tail.page = page;
        }
        transcript.clear();
        calls.clear();
        page.render(app, transcript, calls, &session, &self.details);
        if transcript.children().is_empty() {
            add_history_note(app, transcript, "No displayable entries on this page");
        }
        // Older page is adjacent at its bottom, newer page at its top.
        if older {
            transcript.scroll_to_bottom();
        } else {
            transcript.scroll_to(0.0, 0.0);
        }
        true
    }
}

pub(super) enum ArchiveScroll {
    Unchanged,
    LayoutPending,
    RevealLive,
}

/// Separate surface only while browsing during a worker invocation. The
/// snapshot contains committed data, not a worker lock or execution authority.
/// Active output widgets stay mounted in their original transcript.
pub(super) struct ActiveArchive {
    view: TaskHistoryView,
    window: HistoryWindow,
    pub(super) calls: VecDeque<crate::tool_call::ToolCall>,
    align_bottom: bool,
}
impl ActiveArchive {
    pub(super) fn new(view: TaskHistoryView) -> Self {
        Self {
            view,
            window: HistoryWindow::default(),
            calls: VecDeque::new(),
            align_bottom: false,
        }
    }

    pub(super) fn open(&mut self, app: &App, archive: &ScrollBox, live: &HistoryWindow) -> bool {
        let end = Cursor::at_task(self.view.list_tasks().len());
        if live.boundary == Cursor::default() || live.boundary > end {
            return false;
        }
        archive.clear();
        self.calls.clear();
        self.window = HistoryWindow {
            boundary: live.boundary,
            ..HistoryWindow::default()
        };
        let page = Page::from_edge(
            self.view.list_tasks(),
            live.boundary,
            Cursor::default(),
            true,
            Budget::for_screen(app.size()),
        );
        page.render(app, archive, &mut self.calls, &self.view, &live.details);
        if archive.children().is_empty() {
            add_history_note(app, archive, "No displayable saved entries");
        }
        self.window.tiles.push_back(Tile {
            page,
            rows: archive.children(),
            calls: self.calls.clone(),
            live: false,
        });
        self.align_bottom = true;
        true
    }

    pub(super) fn settle(&mut self, view: TaskHistoryView, live: &HistoryWindow) -> bool {
        if self.view.id() != view.id() || self.view.history_epoch() != view.history_epoch() {
            self.hide();
            return false;
        }
        self.view = view;
        self.window.boundary = live.boundary;
        true
    }

    #[cfg(test)]
    pub(super) fn has_newer_page(&self) -> bool {
        self.window
            .tiles
            .back()
            .is_some_and(|tile| tile.page.end < self.window.boundary)
    }

    #[cfg(test)]
    pub(super) fn seam_diagnostics(&self) -> String {
        format!(
            "align_bottom={} {}",
            self.align_bottom,
            self.window.seam_diagnostics()
        )
    }

    pub(super) fn hide(&mut self) {
        self.window = HistoryWindow::default();
        self.calls.clear();
        self.align_bottom = false;
    }

    pub(super) fn layout_pending(&self) -> bool {
        self.align_bottom || self.window.layout_pending()
    }

    pub(super) fn reconcile(&mut self, archive: &ScrollBox) {
        if self.align_bottom {
            self.align_bottom = false;
            archive.scroll_to_bottom();
        }
        self.window.reconcile_anchor(archive);
    }

    // Report whether the caller should wait for the new layout rather than
    // queue a relative scroll against the previous content extent.
    pub(super) fn scroll(
        &mut self,
        app: &App,
        archive: &ScrollBox,
        live: &HistoryWindow,
        older: bool,
    ) -> ArchiveScroll {
        if self.align_bottom || self.window.anchor.is_some() {
            return ArchiveScroll::LayoutPending;
        }
        let end = self.window.boundary;
        if !older
            && self
                .window
                .tiles
                .back()
                .is_some_and(|tile| tile.page.end == end)
        {
            let remaining = f64::from(archive.content_view().rect().height - archive.rect().height)
                .max(0.0)
                - archive.scroll_position().1;
            return if remaining > 1.0 {
                ArchiveScroll::Unchanged
            } else {
                ArchiveScroll::RevealLive
            };
        }
        if self.window.extend_view(
            app,
            archive,
            &mut self.calls,
            &self.view,
            Some(&live.details),
            older,
        ) {
            ArchiveScroll::LayoutPending
        } else {
            ArchiveScroll::Unchanged
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use opentui::testing::TestApp;
    use rejentt::task_lifecycle::TurnActivitySummary;

    #[test]
    fn forward_eviction_keeps_visible_anchor_despite_native_end_request() {
        // Reproduce the native seam failure with actual variable-height
        // layout: discard a prefix, append a taller tile, and let a request
        // targeting the old end settle against the new range.
        let app = TestApp::new(80, 16);
        let scroll = ScrollBox::new(&app)
            .axes(false, true)
            .sticky(false)
            .height(6);
        app.root().child(&scroll);
        for index in 0..18 {
            scroll.add(
                &Text::new(&app, format!("saved-row-{index:02}"))
                    .height(if index % 2 == 0 { 1 } else { 3 })
                    .shrink(0.0),
            );
        }
        app.render();
        scroll.scroll_to_bottom();
        app.render();
        let old_offset = scroll.scroll_position().1;
        let rows = scroll.children();
        let anchor = rows
            .iter()
            .find(|row| {
                let rect = row.rect();
                rect.height > 0.0 && f64::from(rect.top + rect.height) > old_offset
            })
            .expect("visible anchor")
            .clone();
        let relative = f64::from(anchor.rect().top) - old_offset;
        let mut history = HistoryWindow {
            anchor: Some((anchor.clone(), relative)),
            ..HistoryWindow::default()
        };
        for row in rows.iter().take(6) {
            row.detach();
        }
        for index in 18..28 {
            scroll.add(
                &Text::new(&app, format!("saved-row-{index:02}"))
                    .height(if index % 2 == 0 { 3 } else { 2 })
                    .shrink(0.0),
            );
        }
        scroll.scroll_by(0.0, 6.0);
        app.render();
        assert!(
            scroll.scroll_position().1 > old_offset,
            "fixture must encounter a native end jump"
        );
        history.reconcile_anchor(&scroll);
        app.render();
        assert!(
            (anchor.rect().screen_y - scroll.rect().screen_y - relative).abs() < 1.0,
            "existing visible row must retain its position after front eviction"
        );
        assert!(
            scroll.scroll_position().1 < old_offset,
            "evicted laid-out height must be compensated"
        );
    }

    #[test]
    fn active_archive_rejects_foreign_or_restored_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let session = TaskSession::new_in_workspace(dir.path()).unwrap();
        let mut archive = ActiveArchive::new(session.committed_history_view());
        let live = HistoryWindow::default();
        assert!(archive.settle(session.committed_history_view(), &live));
        assert!(!archive.settle(TaskSession::new().committed_history_view(), &live));
        let restored = TaskSession::restore_checkpoint_in_workspace(
            &session.export_checkpoint().unwrap(),
            dir.path(),
        )
        .unwrap();
        assert_eq!(restored.id(), session.id());
        assert!(!archive.settle(restored.committed_history_view(), &live));
    }

    #[test]
    fn bidirectional_pages_visit_every_observation_without_scanning_previous_tasks() {
        let dir = tempfile::tempdir().unwrap();
        let mut session = TaskSession::new_in_workspace(dir.path()).unwrap();
        let task = session.create_task("run");
        task.transition(TaskState::Running).unwrap();
        let turn = task.create_turn().unwrap();
        task.transition_turn(turn, TurnState::Running).unwrap();
        task.complete_turn(
            turn,
            TurnOutcome::Success {
                result: "長".repeat(12_000),
            },
        )
        .unwrap();
        let second = task.create_turn().unwrap();
        task.transition_turn(second, TurnState::Running).unwrap();
        let id = task.id();
        session
            .cancel_turn_with_activity(id, second, &[TurnActivitySummary::DirectoryCreated; 99])
            .unwrap();
        session.create_task("pending");
        let view = session.committed_history_view();
        let tasks = view.list_tasks();
        let end = Cursor::at_task(tasks.len());
        let small = Budget {
            entries: 7,
            bytes: 64,
        };
        let mut starts = vec![];
        let mut cursor = Cursor::default();
        let mut n = 0;
        while cursor != end {
            let page = Page::from_edge(tasks, cursor, end, false, small);
            assert!(page.end > cursor);
            while cursor != page.end {
                starts.push(cursor);
                let next = cursor.next(tasks);
                assert_eq!(next.previous(tasks), Some(cursor));
                n += 1;
                cursor = next;
            }
        }
        assert_eq!(n, 104); // 1 prompt + 2 outcomes + 99 activities + empty task prompt/status
        let mut backwards = Vec::new();
        while cursor != Cursor::default() {
            let page = Page::from_edge(tasks, cursor, Cursor::default(), true, small);
            while cursor != page.start {
                cursor = cursor.previous(tasks).unwrap();
                backwards.push(cursor);
            }
        }
        backwards.reverse();
        assert_eq!(starts, backwards);
    }

    #[test]
    fn window_preserves_native_tail_and_can_reach_the_oldest_saved_reply() {
        let app = TestApp::new(80, 16);
        let dir = tempfile::tempdir().unwrap();
        let shell = Shell::mount(&app, dir.path(), None);
        let scroll = &shell.transcript;
        let mut session = TaskSession::new_in_workspace(dir.path()).unwrap();
        let mut calls = VecDeque::new();
        let mut history = HistoryWindow::default();
        for i in 0..80 {
            let text = format!("prompt-{i:02}");
            let reply = if i == 0 {
                format!("{}\n\n**oldest-文**", "many lines here\n".repeat(2_000))
            } else {
                format!("reply-{i:02}")
            };
            let task = session.create_task(&text);
            task.transition(TaskState::Running).unwrap();
            let turn = task.create_turn().unwrap();
            task.transition_turn(turn, TurnState::Running).unwrap();
            task.complete_turn(
                turn,
                TurnOutcome::Success {
                    result: reply.clone(),
                },
            )
            .unwrap();
            task.transition(TaskState::Succeeded).unwrap();
            let prompt = crate::RejenttDark::submitted_prompt(&app, &text, None);
            scroll.add(&prompt);
            AssistantMessage::mount(&app, scroll, reply.len())
                .complete(&reply)
                .unwrap();
            history.settle(&app, scroll, prompt.id(), &session);
            assert!(scroll.children().len() <= Budget::for_screen(app.size()).entries);
        }
        scroll.scroll_to_bottom();
        let tail_frame = app.render().text();
        assert!(tail_frame.contains("reply-79"), "{tail_frame}");
        let ids = scroll.children();
        let scroll_pos = scroll.scroll_position();
        let mut saw_oversize = false;
        while history.navigate(&app, scroll, &mut calls, &session, true) {
            let frame = app.render().text();
            saw_oversize |= frame.contains("oldest-文");
        }
        assert!(saw_oversize, "32 KiB Markdown missing from all pages");
        scroll.scroll_to(0.0, 0.0);
        assert!(app.render().text().contains("prompt-00"));
        while history.navigate(&app, scroll, &mut calls, &session, false) {
            app.render();
        }
        assert_eq!(ids, scroll.children());
        assert_eq!(scroll_pos, scroll.scroll_position());
        assert_eq!(tail_frame, app.render().text());
    }
}
