//! Read-only presentation of one explicitly selected, recorded event stream.

#[cfg(any(test, target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::streaming::JsonlEventReader;
use crate::streaming::TaskInvocationOutcome;
use crate::streaming::{StreamEnvelope, StreamEvent, TaskLifecycleTransition};
use crate::task_lifecycle::{TaskActivityKind, TaskState};
use std::io;
#[cfg(any(test, target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::num::NonZeroUsize;
use std::ops::Range;
use uuid::Uuid;

mod status;

pub use status::EventStatus;
use status::TokenReport;

#[cfg(any(test, target_os = "linux", target_os = "macos", target_os = "windows"))]
const MAX_CAPTURE_BYTES: usize = 256 * 1024;
const MAX_EVENTS: u64 = 1024;
const MAX_TEXT_BYTES: usize = 4096;
// A live pipe is a window onto one invocation, not a finite capture. Keep
// at most one maximum frame of visible text (labels and separators included).
const LIVE_WINDOW_BYTES: usize = 16 * 1024;

#[derive(Default)]
pub struct EventCapture {
    text: String,
    normalized_tab_offsets: Vec<usize>,
    outcome: Option<TaskInvocationOutcome>,
    recovered_incomplete_tail: bool,
    token_report: Option<TokenReport>,
    task: Option<Uuid>,
    is_live: bool,
    active_usage_turn: Option<Uuid>,
    last_usage_decision: Option<u64>,
    reply_bytes: usize,
    // Only a complete surviving reply item can be interpreted as Markdown.
    first_reply_is_partial: bool,
    evicted_bytes: u64,
    after_activity: bool,
    last_text_item: Option<String>,
    reply_ranges: Vec<Range<usize>>,
    last_activity: Option<EventStatus>,
    last_visible_activity_turn: Option<Uuid>,
    reported_task_state: Option<TaskState>,
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn unsupported_capture_view() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "event capture view is available only on Linux and macOS",
    )
}

impl EventCapture {
    pub fn live() -> Self {
        Self {
            is_live: true,
            ..Self::default()
        }
    }

    pub fn from_fd(fd: i32, recover_tail: bool) -> io::Result<Self> {
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (fd, recover_tail);
            Err(unsupported_capture_view())
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::unix::fs::FileExt;

            let (file, flags) = duplicate_input(fd)?;
            if !file.metadata()?.is_file() {
                return Err(invalid("event capture must be a regular file"));
            }
            if flags & libc::O_ACCMODE != libc::O_RDONLY {
                return Err(invalid("capture descriptor must be read-only"));
            }

            // Positional reads do not advance the offset in the caller's handle.
            let mut bytes = Vec::new();
            let mut chunk = [0_u8; 8192];
            while bytes.len() <= MAX_CAPTURE_BYTES {
                let limit = chunk.len().min(MAX_CAPTURE_BYTES + 1 - bytes.len());
                match file.read_at(&mut chunk[..limit], bytes.len() as u64) {
                    Ok(0) => break,
                    Ok(count) => bytes.extend_from_slice(&chunk[..count]),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(invalid("could not read event capture descriptor")),
                }
            }
            if recover_tail {
                Self::decode_recovering_tail(&bytes)
            } else {
                Self::decode(&bytes)
            }
        }
    }

    #[cfg(any(test, target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_CAPTURE_BYTES {
            return Err(invalid("invalid event capture size"));
        }
        let budget = NonZeroUsize::new(MAX_CAPTURE_BYTES).unwrap_or(NonZeroUsize::MIN);
        let mut reader = JsonlEventReader::new(bytes, budget);
        let mut capture = Self::default();
        while let Some(envelope) = reader
            .next_event()
            .map_err(|error| invalid(error.to_string()))?
        {
            capture.apply(envelope)?;
        }
        Ok(capture)
    }

    #[cfg(any(test, target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn decode_recovering_tail(bytes: &[u8]) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_CAPTURE_BYTES || bytes.ends_with(b"\n") {
            return Self::decode(bytes);
        }
        // Accept only a wholly validated prefix. The trailing bytes are not
        // a frame, even if they happen to parse as JSON without a delimiter.
        let prefix_end = bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .ok_or_else(|| invalid("event capture has no complete record to recover"))?;
        let mut capture = Self::decode(&bytes[..=prefix_end])?;
        if capture.outcome.is_some() {
            return Err(invalid("incomplete event after the recorded outcome"));
        }
        capture.recovered_incomplete_tail = true;
        Ok(capture)
    }

    pub fn apply(&mut self, envelope: StreamEnvelope) -> io::Result<()> {
        if (!self.is_live && envelope.sequence > MAX_EVENTS) || self.outcome.is_some() {
            return Err(invalid("too many events or events after the outcome"));
        }
        match envelope.event {
            StreamEvent::TextDelta { item_id, text } => {
                if text.is_empty() {
                    return Ok(());
                }
                let separator = self
                    .last_text_item
                    .as_ref()
                    .is_some_and(|id| id != &item_id);
                let reply_bytes = self
                    .reply_bytes
                    .saturating_add(text.len())
                    .saturating_add(usize::from(separator));
                // Validate even text that will not be displayed.
                if text
                    .chars()
                    .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t'))
                {
                    return Err(invalid("unsafe or oversized event capture text"));
                }
                if !self.is_live {
                    if reply_bytes > MAX_TEXT_BYTES {
                        return Err(invalid("unsafe or oversized event capture text"));
                    }
                    self.reply_bytes = reply_bytes;
                }
                if separator && !self.after_activity {
                    self.text.push('\n');
                }
                let start = self.text.len();
                let continues_reply = !separator && !self.after_activity;
                self.after_activity = false;
                self.last_text_item = Some(item_id);
                // A tab becomes one ASCII space for display. Keep its byte
                // offset so that rendering does not mistake it for indentation
                // written as spaces. Offsets are sorted and bounded by reply bytes.
                let mut offset = 0;
                for (tab, _) in text.match_indices('\t') {
                    self.text.push_str(&text[offset..tab]);
                    self.normalized_tab_offsets.push(start + tab);
                    self.text.push(' ');
                    offset = tab + 1;
                }
                // Normal deltas have no tabs: copy the validated UTF-8 slice
                // once rather than decoding and re-encoding every scalar.
                self.text.push_str(&text[offset..]);
                let end = self.text.len();
                // One range per contiguous text item or visible boundary,
                // bounded by the number of visible text bytes.
                match self.reply_ranges.last_mut() {
                    Some(range) if continues_reply && range.end == start => range.end = end,
                    _ => self.reply_ranges.push(start..end),
                }
            }
            StreamEvent::TaskOutcome {
                task_id,
                turn_id,
                outcome,
            } => {
                bind_task(&mut self.task, &task_id)?;
                if self.is_live && self.active_usage_turn != Uuid::parse_str(&turn_id).ok() {
                    self.token_report = None;
                }
                self.outcome = Some(outcome);
            }
            StreamEvent::TaskActivityRecorded {
                task_id,
                turn_id,
                kind,
                ..
            } => {
                bind_task(&mut self.task, &task_id)?;
                let live_activity_turn = if self.is_live {
                    Uuid::parse_str(&turn_id).ok()
                } else {
                    None
                };
                if let (Some(active), Some(observed)) = (self.active_usage_turn, live_activity_turn)
                {
                    if active != observed {
                        // Activity can reveal a missed boundary, but cannot
                        // establish the start needed for that turn's report.
                        self.active_usage_turn = None;
                        self.last_usage_decision = None;
                        self.token_report = None;
                    }
                }
                // Only use fixed labels for authoritative metadata. Never show a
                // path, argument, tool-call identifier, or raw process output.
                let label = match kind {
                    TaskActivityKind::FileRead | TaskActivityKind::FileRangeRead => {
                        Some("[File read]\n")
                    }
                    TaskActivityKind::DirectoryCreated => Some("[Directory created]\n"),
                    TaskActivityKind::DirectoryListed => Some("[Directory listed]\n"),
                    TaskActivityKind::FileCreated => Some("[File created]\n"),
                    TaskActivityKind::TextReplaced => Some("[Text replaced]\n"),
                    TaskActivityKind::ProcessFinished
                    | TaskActivityKind::OfflineReadOnlyExecFinished => Some("[Process finished]\n"),
                    TaskActivityKind::OfflineCargoTestFinished => Some("[Cargo test finished]\n"),
                    TaskActivityKind::TextSearched | TaskActivityKind::TreeTextSearched => {
                        Some("[Text search]\n")
                    }
                    TaskActivityKind::ActionFailed => Some("[Action failed]\n"),
                    TaskActivityKind::BudgetExhausted => Some("[Action budget exhausted]\n"),
                    _ => None,
                };
                if let Some(label) = label.filter(|_| self.is_live) {
                    // A turn divider describes a visible activity boundary,
                    // not the start, completion or outcome of an invocation.
                    if let Some(turn) = live_activity_turn {
                        if self
                            .last_visible_activity_turn
                            .replace(turn)
                            .is_some_and(|old| old != turn)
                        {
                            self.append_label("[Turn changed]\n");
                        }
                    }
                    // At most two fixed labels per bounded event, without
                    // consuming the reply-text allowance or exposing IDs.
                    self.append_label(label);
                }
                let generic = EventStatus::new("Activity received", "Activity");
                self.last_activity = Some(match kind {
                    TaskActivityKind::FileRead | TaskActivityKind::FileRangeRead => {
                        EventStatus::new("Activity: file read", "File read")
                    }
                    TaskActivityKind::OfflineCargoTestFinished if self.is_live => {
                        EventStatus::new("Activity: Cargo test finished", "Test ended")
                    }
                    TaskActivityKind::ActionFailed if self.is_live => {
                        EventStatus::new("Activity: action failed", "Action error")
                    }
                    TaskActivityKind::BudgetExhausted if self.is_live => {
                        EventStatus::new("Activity: action budget exhausted", "Budget limit")
                    }
                    // A continuation marker can arrive in the same batch as
                    // the action it followed; do not replace that action label.
                    TaskActivityKind::Continued => self.last_activity.unwrap_or(generic),
                    _ => generic,
                });
            }
            StreamEvent::TaskLifecycleChanged {
                task_id,
                transition,
                ..
            } => {
                bind_task(&mut self.task, &task_id)?;
                if let TaskLifecycleTransition::Task { to, .. } = transition {
                    self.reported_task_state = Some(to);
                }
            }
            StreamEvent::TurnStarted { task_id, turn_id } => {
                bind_task(&mut self.task, &task_id)?;
                if self.is_live {
                    self.reported_task_state.get_or_insert(TaskState::Running);
                    let turn = Uuid::parse_str(&turn_id).ok();
                    if self.active_usage_turn != turn {
                        self.active_usage_turn = turn;
                        self.last_usage_decision = None;
                        self.token_report = None;
                    }
                }
            }
            ref event @ StreamEvent::TaskModelUsageFinal { .. } => {
                let usage = event
                    .final_model_usage()
                    .ok_or_else(|| invalid("expected final model usage"))?;
                bind_task(&mut self.task, usage.task_id)?;
                // The live pipe can start mid-turn. Do not label a report
                // current without a matching start, or replace it with replay.
                let fresh_live_report = self.is_live
                    && self
                        .active_usage_turn
                        .is_some_and(|active| Uuid::parse_str(usage.turn_id).ok() == Some(active))
                    && usage.attempt == 1
                    && self
                        .last_usage_decision
                        .is_none_or(|last| usage.decision > last);
                if fresh_live_report {
                    self.last_usage_decision = Some(usage.decision);
                }
                if !self.is_live || fresh_live_report {
                    // Replace the entire report. Never fill missing counts from
                    // an earlier turn, infer a total or add cached subsets.
                    self.token_report = usage.has_aggregate_counts().then_some(TokenReport {
                        input: usage.prompt_tokens,
                        output: usage.completion_tokens,
                        total: usage.total_tokens,
                    });
                }
            }
            // Transient owner-session presentation must not contribute text
            // or authoritative status to the read-only viewer. Still enforce
            // its single-task boundary, as for the other scoped records.
            StreamEvent::TaskToolProgress { task_id, .. }
            | StreamEvent::TaskUsageProgress { task_id, .. }
            | StreamEvent::TaskUsageSnapshot { task_id, .. }
            | StreamEvent::TaskToolDetailPart { task_id, .. }
            | StreamEvent::TaskToolOutput { task_id, .. }
            | StreamEvent::PublicReasoningSummaryDelta { task_id, .. }
            | StreamEvent::AssistantTextDelta { task_id, .. }
            | StreamEvent::TaskPhaseChanged { task_id, .. }
            | StreamEvent::TurnCompleted { task_id, .. }
            | StreamEvent::ProcessOutputDelta { task_id, .. }
            | StreamEvent::TaskProcessSettled { task_id, .. }
            | StreamEvent::ActivityPositionUpdated { task_id, .. } => {
                bind_task(&mut self.task, &task_id)?;
            }
            // No raw tool, process, diagnostic or approval data is shown.
            _ => {}
        }
        if self.is_live && self.text.len() > LIVE_WINDOW_BYTES {
            self.compact_live_window();
        }
        Ok(())
    }

    fn compact_live_window(&mut self) {
        // Amortize shifting/rebasing: leave headroom for the next burst. Trim
        // on a UTF-8 boundary and prefer a line boundary near the cut. Very
        // long lines must still make progress without discarding the tail.
        let target = self.text.len() - LIVE_WINDOW_BYTES * 3 / 4;
        let mut cut = self.text.ceil_char_boundary(target);
        if !self.text[..cut].ends_with('\n') {
            let end = self
                .text
                .floor_char_boundary((cut + 256).min(self.text.len()));
            if let Some(next) = self.text[cut..end].find('\n') {
                cut += next + 1;
            }
        }
        let gone = self.reply_ranges.partition_point(|r| r.end <= cut);
        self.first_reply_is_partial = self
            .reply_ranges
            .get(gone)
            .is_some_and(|r| r.start < cut || (gone == 0 && self.first_reply_is_partial));
        self.reply_ranges.drain(..gone);
        for r in &mut self.reply_ranges {
            r.start = r.start.saturating_sub(cut);
            r.end -= cut;
        }
        let tabs = self
            .normalized_tab_offsets
            .partition_point(|offset| *offset < cut);
        self.normalized_tab_offsets.drain(..tabs);
        for offset in &mut self.normalized_tab_offsets {
            *offset -= cut;
        }
        self.text.drain(..cut);
        self.evicted_bytes = self.evicted_bytes.saturating_add(cut as u64);
    }

    #[cfg(any(test, target_os = "linux", target_os = "macos"))]
    pub(super) fn evicted_bytes(&self) -> u64 {
        self.evicted_bytes
    }

    fn append_label(&mut self, label: &str) {
        if !self.text.is_empty() && !self.text.ends_with('\n') {
            self.text.push('\n');
        }
        self.text.push_str(label);
        self.after_activity = true;
    }

    pub fn reply_ranges(&self) -> &[Range<usize>] {
        if self.first_reply_is_partial {
            // The opener of a literal/code fence may be outside the window.
            // Show the remaining text literally until the next complete item.
            &self.reply_ranges[1..]
        } else {
            &self.reply_ranges
        }
    }

    pub fn live_reply_finished(&self, stream_ended: bool) -> bool {
        stream_ended || self.outcome.is_some()
    }

    pub fn normalized_tab_offsets(&self) -> &[usize] {
        &self.normalized_tab_offsets
    }

    pub fn text(&self) -> &str {
        self.display_text().unwrap_or("No reply text recorded.")
    }

    pub fn display_text(&self) -> Option<&str> {
        (!self.text.is_empty()).then_some(self.text.as_str())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn duplicate_input(fd: i32) -> io::Result<(std::fs::File, i32)> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    // Duplicate the caller's already-open handle, never an input path.
    // SAFETY: F_DUPFD_CLOEXEC takes only integer arguments and returns a new
    // owned descriptor on success.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(invalid("capture descriptor is not open"));
    }
    // SAFETY: fcntl freshly allocated this descriptor above.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(copy) });
    // SAFETY: F_GETFL checks an owned FD and takes no pointer arguments.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(invalid("cannot read descriptor access flags"));
    }
    Ok((file, flags))
}

fn bind_task(task: &mut Option<Uuid>, id: &str) -> io::Result<()> {
    let id = Uuid::parse_str(id).map_err(|_| invalid("invalid captured task identity"))?;
    if task.is_some_and(|previous| previous != id) {
        return Err(invalid("capture contains multiple task identities"));
    }
    *task = Some(id);
    Ok(())
}

fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::streaming::{JsonlSink, StreamEmitter};

    fn encode(events: impl IntoIterator<Item = StreamEvent>) -> Vec<u8> {
        let mut emitter = StreamEmitter::new(JsonlSink::new(Vec::new()));
        for event in events {
            emitter.emit(event).unwrap();
        }
        emitter.into_inner().into_inner()
    }

    fn delta(text: &str) -> StreamEvent {
        StreamEvent::TextDelta {
            item_id: "answer".into(),
            text: text.into(),
        }
    }

    fn outcome(task: Uuid) -> StreamEvent {
        StreamEvent::TaskOutcome {
            task_id: task.to_string(),
            turn_id: Uuid::new_v4().to_string(),
            outcome: TaskInvocationOutcome::Succeeded,
        }
    }

    #[test]
    fn capture_ignores_transient_owner_presentation_but_checks_task_identity() {
        use crate::streaming::{ProcessOutputStream, ToolPresentationDetail, ToolProgressPhase};

        let task_id = Uuid::new_v4().to_string();
        let other_id = Uuid::new_v4().to_string();
        let turn_id = Uuid::new_v4().to_string();
        let session_id = Uuid::new_v4().to_string();
        let invocation_id = Uuid::new_v4().to_string();
        let run_id = Uuid::new_v4().to_string();
        let events = |task_id: &str| {
            [
                StreamEvent::TaskToolProgress {
                    session_id: session_id.clone(),
                    task_id: task_id.into(),
                    turn_id: turn_id.clone(),
                    invocation_id: invocation_id.clone(),
                    tool_call_id: None,
                    operation: "operation-marker".into(),
                    phase: ToolProgressPhase::Completed,
                    elapsed_ms: 42,
                    run_id: Some(run_id.clone()),
                    detail: Some(
                        serde_json::from_value::<ToolPresentationDetail>(serde_json::json!({
                            "kind": "extension",
                            "result": {"text":"owner-result-marker","clipped":false}
                        }))
                        .unwrap(),
                    ),
                },
                StreamEvent::TaskToolDetailPart {
                    session_id: session_id.clone(),
                    task_id: task_id.into(),
                    turn_id: turn_id.clone(),
                    invocation_id: invocation_id.clone(),
                    run_id: None,
                    field: crate::streaming::ToolDetailField::DiffBefore,
                    part: 0,
                    last: true,
                    text: "owner-diff-marker".into(),
                },
                StreamEvent::TaskToolOutput {
                    session_id: session_id.clone(),
                    task_id: task_id.into(),
                    turn_id: turn_id.clone(),
                    invocation_id: invocation_id.clone(),
                    run_id: run_id.clone(),
                    output_sequence: 1,
                    output_part: 0,
                    stream: ProcessOutputStream::Stdout,
                    text: "owner-output-marker".into(),
                    truncated: false,
                },
                StreamEvent::PublicReasoningSummaryDelta {
                    task_id: task_id.into(),
                    turn_id: turn_id.clone(),
                    decision: 1,
                    item_index: 0,
                    part_index: 0,
                    text: "public-summary-marker".into(),
                },
                StreamEvent::AssistantTextDelta {
                    task_id: task_id.into(),
                    turn_id: turn_id.clone(),
                    decision: 1,
                    text: "transient-answer-marker".into(),
                },
            ]
        };
        let start = StreamEvent::TurnStarted {
            task_id: task_id.clone(),
            turn_id: turn_id.clone(),
        };
        for event in events(&other_id) {
            assert!(EventCapture::decode(&encode([start.clone(), event])).is_err());
        }
        let view = EventCapture::decode(&encode(
            [start.clone()]
                .into_iter()
                .chain(events(&task_id))
                .chain([delta("authorized answer")]),
        ))
        .unwrap();
        assert_eq!(view.text(), "authorized answer");
        assert!(view.outcome.is_none());
        assert_eq!(
            view.live_status(true).label(80),
            "Stream ended; outcome unknown"
        );
        let mut live = EventCapture::live();
        for (sequence, event) in [start].into_iter().chain(events(&task_id)).enumerate() {
            live.apply(StreamEnvelope {
                version: crate::streaming::STREAM_ENVELOPE_VERSION,
                sequence: sequence as u64 + 1,
                event,
            })
            .unwrap();
        }
        assert!(live.display_text().is_none());
        assert_eq!(live.text(), "No reply text recorded.");
        assert!(live.outcome.is_none());
        assert_eq!(
            live.live_status(true).label(80),
            "Stream ended; outcome unknown"
        );
    }

    #[test]
    fn live_lifecycle_status_does_not_infer_an_outcome() {
        let task = Uuid::new_v4();
        let transition = |history_position, from, to| StreamEvent::TaskLifecycleChanged {
            task_id: task.to_string(),
            history_position,
            transition: TaskLifecycleTransition::Task { from, to },
        };
        let start = transition(1, TaskState::Pending, TaskState::Running);
        let finish = transition(2, TaskState::Running, TaskState::Succeeded);
        let view = EventCapture::decode(&encode([start.clone()])).unwrap();
        assert_eq!(view.live_status(false).label(32), "Task running");
        let view = EventCapture::decode(&encode([start, finish])).unwrap();
        assert_eq!(view.live_status(false).label(32), "Awaiting task outcome");
        assert_eq!(
            view.live_status(true).label(32),
            "Stream ended; outcome unknown"
        );
        assert_eq!(view.recorded_status().label(32), "No outcome recorded");
    }

    #[test]
    fn recorded_usage_keeps_only_the_last_report_and_never_implies_an_outcome() {
        let id = Uuid::new_v4();
        let usage = StreamEvent::TaskModelUsageFinal {
            task_id: id.to_string(),
            turn_id: Uuid::new_v4().to_string(),
            decision: 1,
            attempt: 1,
            provider: "groq".into(),
            model: "fixture-model".into(),
            prompt_tokens: Some(42),
            completion_tokens: None,
            total_tokens: None,
            cached_prompt_tokens: None,
            reasoning_completion_tokens: None,
        };
        let view = EventCapture::decode(&encode([usage.clone()])).unwrap();
        let status = view.recorded_status();
        assert_eq!(
            status.label_and_usage(46).1,
            Some(" | Last token report: in 42".into())
        );
        assert_eq!(
            status.label_and_usage(45).1.as_deref(),
            Some(" | Last I:42")
        );
        assert_eq!(
            status.label_and_usage(31).1.as_deref(),
            Some(" | Last I:42")
        );
        assert_eq!(status.label_and_usage(30).1, None);
        let mut later = usage.clone();
        if let StreamEvent::TaskModelUsageFinal {
            turn_id,
            decision,
            prompt_tokens,
            completion_tokens,
            cached_prompt_tokens,
            ..
        } = &mut later
        {
            *turn_id = Uuid::new_v4().to_string();
            *decision = 2;
            *prompt_tokens = None;
            *completion_tokens = Some(0);
            *cached_prompt_tokens = Some(99);
        }
        let valid = encode([usage.clone(), later.clone()]);
        let newest = EventCapture::decode(&valid).unwrap();
        assert_eq!(
            newest.recorded_status().label_and_usage(80).1,
            Some(" | Last token report: out 0".into())
        );
        let mut damaged = valid;
        damaged.extend_from_slice(b"{");
        let recovered = EventCapture::decode_recovering_tail(&damaged).unwrap();
        assert_eq!(recovered.recorded_status().label(9), "!");
        assert_eq!(recovered.recorded_status().label_and_usage(80).1, None);
        if let StreamEvent::TaskModelUsageFinal {
            completion_tokens, ..
        } = &mut later
        {
            *completion_tokens = None;
        }
        assert_eq!(
            EventCapture::decode(&encode([usage.clone(), later]))
                .unwrap()
                .recorded_status()
                .label_and_usage(80)
                .1,
            None
        );
        let mut live = EventCapture::live();
        live.apply(StreamEnvelope {
            version: 1,
            sequence: 1,
            event: usage.clone(),
        })
        .unwrap();
        assert_eq!(live.live_status(false).label_and_usage(80).1, None);
        assert!(view.display_text().is_none());
        assert_eq!(view.recorded_status().label(32), "No outcome recorded");
        assert!(EventCapture::decode(&encode([usage, outcome(Uuid::new_v4())])).is_err());
    }

    #[test]
    fn live_usage_needs_current_turn_and_ignores_stale_or_duplicate_decisions() {
        let task = Uuid::new_v4();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let report = |turn: Uuid, decision, attempt, output| StreamEvent::TaskModelUsageFinal {
            task_id: task.to_string(),
            turn_id: turn.to_string(),
            decision,
            attempt,
            provider: "groq".into(),
            model: "fixture-model".into(),
            prompt_tokens: None,
            completion_tokens: output,
            total_tokens: None,
            cached_prompt_tokens: None,
            reasoning_completion_tokens: None,
        };
        let start = |turn: Uuid| StreamEvent::TurnStarted {
            task_id: task.to_string(),
            turn_id: turn.to_string(),
        };
        let steps = [
            (report(first, 1, 1, Some(5)), None),
            (start(first), None),
            (
                report(first, 1, 1, Some(5)),
                Some(" | Last token report: out 5"),
            ),
            (
                report(first, 1, 1, Some(9)),
                Some(" | Last token report: out 5"),
            ),
            (
                report(first, 2, 2, Some(9)),
                Some(" | Last token report: out 5"),
            ),
            (
                StreamEvent::TaskActivityRecorded {
                    task_id: task.to_string(),
                    turn_id: second.to_string(),
                    activity_position: 1,
                    kind: TaskActivityKind::FileRead,
                    invocation_id: None,
                    tool_call_id: None,
                },
                None,
            ),
            (report(second, 1, 1, Some(9)), None),
            (report(first, 3, 1, Some(9)), None),
            (start(second), None),
            (
                report(second, 1, 1, Some(0)),
                Some(" | Last token report: out 0"),
            ),
            (report(second, 2, 1, None), None),
            (
                report(second, 3, 1, Some(7)),
                Some(" | Last token report: out 7"),
            ),
            (
                StreamEvent::TaskOutcome {
                    task_id: task.to_string(),
                    turn_id: first.to_string(),
                    outcome: TaskInvocationOutcome::Failed,
                },
                None,
            ),
        ];
        let mut capture = EventCapture::live();
        for (index, (event, expected)) in steps.into_iter().enumerate() {
            capture
                .apply(StreamEnvelope {
                    version: 1,
                    sequence: (index + 1) as u64,
                    event,
                })
                .unwrap();
            assert_eq!(
                capture.live_status(false).label_and_usage(80).1.as_deref(),
                expected
            );
            assert_eq!(capture.live_status(false).label_and_usage(16).1, None);
            assert_eq!(capture.live_status(true).label_and_usage(80).1, None);
        }
        assert_eq!(capture.live_status(false).label(80), "Outcome: failed");
    }

    #[test]
    fn live_file_read_metadata_never_substitutes_for_a_task_outcome() {
        let task = Uuid::new_v4();
        let activity = |kind| StreamEvent::TaskActivityRecorded {
            task_id: task.to_string(),
            turn_id: Uuid::new_v4().to_string(),
            activity_position: 1,
            kind,
            invocation_id: None,
            tool_call_id: Some("test-only-tool-identifier".into()),
        };
        for kind in [TaskActivityKind::FileRead, TaskActivityKind::FileRangeRead] {
            let view = EventCapture::decode(&encode([activity(kind)])).unwrap();
            assert_eq!(view.live_status(false).label(32), "Activity: file read");
            assert_eq!(view.live_status(false).label(12), "File read");
            assert_eq!(
                view.live_status(true).label(32),
                "Stream ended; outcome unknown"
            );
            assert_eq!(view.text(), "No reply text recorded.");
            assert_eq!(view.recorded_status().label(32), "No outcome recorded");
        }
        let view = EventCapture::decode(&encode([
            activity(TaskActivityKind::FileRead),
            activity(TaskActivityKind::Continued),
        ]))
        .unwrap();
        assert_eq!(view.live_status(false).label(32), "Activity: file read");
        let view = EventCapture::decode(&encode([activity(TaskActivityKind::Completed)])).unwrap();
        assert_eq!(view.live_status(false).label(32), "Activity received");
        let view = EventCapture::decode(&encode([
            activity(TaskActivityKind::FileRead),
            outcome(task),
        ]))
        .unwrap();
        assert_eq!(view.live_status(false).label(32), "Outcome: succeeded");
    }

    #[test]
    fn live_action_warnings_are_visible_without_becoming_invocation_outcomes() {
        let task = Uuid::new_v4();
        let turn = Uuid::new_v4();
        let activity = |activity_position, kind| StreamEvent::TaskActivityRecorded {
            task_id: task.to_string(),
            turn_id: turn.to_string(),
            activity_position,
            kind,
            invocation_id: None,
            tool_call_id: Some("hidden-tool-id".into()),
        };
        let bytes = encode([
            activity(1, TaskActivityKind::ActionFailed),
            activity(2, TaskActivityKind::Continued),
            activity(3, TaskActivityKind::BudgetExhausted),
            outcome(task),
        ]);
        let mut reader = JsonlEventReader::new(
            bytes.as_slice(),
            NonZeroUsize::new(MAX_CAPTURE_BYTES).unwrap(),
        );
        let mut live = EventCapture::live();
        live.apply(reader.next_event().unwrap().unwrap()).unwrap();
        assert_eq!(live.live_status(false).label(40), "Activity: action failed");
        assert_eq!(live.live_status(false).label(12), "Action error");
        assert_eq!(
            live.live_status(true).label(32),
            "Stream ended; outcome unknown"
        );
        live.apply(reader.next_event().unwrap().unwrap()).unwrap();
        assert_eq!(live.live_status(false).label(12), "Action error");
        live.apply(reader.next_event().unwrap().unwrap()).unwrap();
        assert_eq!(
            live.live_status(false).label(40),
            "Activity: action budget exhausted"
        );
        assert_eq!(live.live_status(false).label(12), "Budget limit");
        assert_eq!(live.text(), "[Action failed]\n[Action budget exhausted]\n");
        live.apply(reader.next_event().unwrap().unwrap()).unwrap();
        assert_eq!(live.live_status(false).label(32), "Outcome: succeeded");
        let recorded = EventCapture::decode(&bytes).unwrap();
        assert_eq!(recorded.text(), "No reply text recorded.");
        assert_eq!(
            recorded.recorded_status().label(32),
            "Recorded outcome: succeeded"
        );
    }

    #[test]
    fn live_turn_divider_only_follows_a_change_between_visible_activity_turns() {
        let task = Uuid::new_v4();
        let before = Uuid::new_v4().to_string();
        let after = Uuid::new_v4().to_string();
        let activity = |position, turn_id: &str, kind| StreamEvent::TaskActivityRecorded {
            task_id: task.to_string(),
            turn_id: turn_id.to_owned(),
            activity_position: position,
            kind,
            invocation_id: None,
            tool_call_id: None,
        };
        let bytes = encode([
            activity(1, &before, TaskActivityKind::FileCreated),
            activity(2, &before, TaskActivityKind::Continued),
            activity(3, &after, TaskActivityKind::Continued),
            activity(4, "invalid-turn", TaskActivityKind::FileRead),
            activity(5, &after, TaskActivityKind::FileRead),
            activity(6, &after, TaskActivityKind::FileCreated),
        ]);
        let mut reader = JsonlEventReader::new(
            bytes.as_slice(),
            NonZeroUsize::new(MAX_CAPTURE_BYTES).unwrap(),
        );
        let mut live = EventCapture::live();
        while let Some(event) = reader.next_event().unwrap() {
            live.apply(event).unwrap();
        }
        assert_eq!(
            live.text(),
            "[File created]\n[File read]\n[Turn changed]\n[File read]\n[File created]\n"
        );
        assert_eq!(
            live.live_status(true).label(32),
            "Stream ended; outcome unknown"
        );
        assert_eq!(
            EventCapture::decode(&bytes).unwrap().text(),
            "No reply text recorded."
        );
    }

    #[test]
    fn live_file_reads_stay_between_replies_without_leaking_metadata() {
        let task = Uuid::new_v4();
        let turn = Uuid::new_v4();
        let activity = |position, kind| StreamEvent::TaskActivityRecorded {
            task_id: task.to_string(),
            turn_id: turn.to_string(),
            activity_position: position,
            kind,
            invocation_id: None,
            tool_call_id: Some("hidden-tool-id".into()),
        };
        let events = [
            delta("Before"),
            activity(1, TaskActivityKind::FileRead),
            activity(2, TaskActivityKind::Continued),
            delta("After"),
            activity(3, TaskActivityKind::FileRangeRead),
            StreamEvent::TextDelta {
                item_id: "another-item".into(),
                text: "Later".into(),
            },
            outcome(task),
        ];
        let bytes = encode(events);
        let mut reader = JsonlEventReader::new(
            bytes.as_slice(),
            NonZeroUsize::new(MAX_CAPTURE_BYTES).unwrap(),
        );
        let mut live = EventCapture::live();
        while let Some(event) = reader.next_event().unwrap() {
            live.apply(event).unwrap();
        }
        assert_eq!(
            live.display_text(),
            Some("Before\n[File read]\nAfter\n[File read]\nLater")
        );
        assert_eq!(live.live_status(false).label(32), "Outcome: succeeded");
        assert_eq!(
            EventCapture::decode(&bytes).unwrap().text(),
            "BeforeAfter\nLater"
        );
    }

    #[test]
    fn live_file_changes_and_failed_actions_do_not_infer_an_outcome() {
        let mut live = EventCapture::live();
        let task = Uuid::new_v4();
        let turn = Uuid::new_v4();
        let activity = |sequence, kind| StreamEnvelope {
            version: 1,
            sequence,
            event: StreamEvent::TaskActivityRecorded {
                task_id: task.to_string(),
                turn_id: turn.to_string(),
                activity_position: sequence,
                kind,
                invocation_id: None,
                tool_call_id: Some("hidden-change-tool-id".into()),
            },
        };
        for (index, kind) in [
            TaskActivityKind::FileCreated,
            TaskActivityKind::Continued,
            TaskActivityKind::ActionFailed,
            TaskActivityKind::TextReplaced,
        ]
        .into_iter()
        .enumerate()
        {
            live.apply(activity(index as u64 + 1, kind)).unwrap();
        }
        assert_eq!(
            live.display_text(),
            Some("[File created]\n[Action failed]\n[Text replaced]\n")
        );
        assert_eq!(live.live_status(false).label(32), "Activity received");
        assert_eq!(
            live.live_status(true).label(32),
            "Stream ended; outcome unknown"
        );
    }

    #[test]
    fn live_action_budget_label_is_not_an_invocation_outcome() {
        let task_id = Uuid::new_v4().to_string();
        let turn_id = Uuid::new_v4().to_string();
        let activity = StreamEvent::TaskActivityRecorded {
            task_id: task_id.clone(),
            turn_id: turn_id.clone(),
            activity_position: 1,
            kind: TaskActivityKind::BudgetExhausted,
            invocation_id: None,
            tool_call_id: Some("hidden-budget-tool-id".into()),
        };
        let bytes = encode(vec![activity.clone()]);
        let mut live = EventCapture::live();
        live.apply(StreamEnvelope {
            version: 1,
            sequence: 1,
            event: activity,
        })
        .unwrap();
        assert_eq!(live.display_text(), Some("[Action budget exhausted]\n"));
        assert_eq!(
            live.live_status(true).label(32),
            "Stream ended; outcome unknown"
        );
        assert_eq!(EventCapture::decode(&bytes).unwrap().display_text(), None);

        live.apply(StreamEnvelope {
            version: 1,
            sequence: 2,
            event: StreamEvent::TaskOutcome {
                task_id,
                turn_id,
                outcome: TaskInvocationOutcome::Failed,
            },
        })
        .unwrap();
        assert_eq!(live.live_status(false).label(32), "Outcome: failed");
        assert_eq!(live.display_text(), Some("[Action budget exhausted]\n"));
    }

    #[test]
    fn live_directory_activity_is_redacted_and_does_not_imply_a_task_outcome() {
        let task = Uuid::new_v4();
        let turn = Uuid::new_v4();
        let activity = |kind| StreamEvent::TaskActivityRecorded {
            task_id: task.to_string(),
            turn_id: turn.to_string(),
            activity_position: 1,
            kind,
            invocation_id: None,
            tool_call_id: Some("hidden-directory-tool-id".into()),
        };
        let bytes = encode(vec![
            activity(TaskActivityKind::DirectoryCreated),
            activity(TaskActivityKind::Continued),
            activity(TaskActivityKind::DirectoryListed),
        ]);
        let mut reader = JsonlEventReader::new(
            bytes.as_slice(),
            NonZeroUsize::new(MAX_CAPTURE_BYTES).unwrap(),
        );
        let mut live = EventCapture::live();
        while let Some(event) = reader.next_event().unwrap() {
            live.apply(event).unwrap();
        }
        assert_eq!(
            live.display_text(),
            Some("[Directory created]\n[Directory listed]\n")
        );
        assert_eq!(live.live_status(false).label(32), "Activity received");
        assert_eq!(
            live.live_status(true).label(32),
            "Stream ended; outcome unknown"
        );
        assert_eq!(EventCapture::decode(&bytes).unwrap().display_text(), None);
    }

    #[test]
    fn live_text_search_draws_only_one_fixed_label_per_typed_event() {
        let mut live = EventCapture::live();
        let task = Uuid::new_v4();
        let turn = Uuid::new_v4();
        for (i, kind) in [
            TaskActivityKind::TextSearched,
            TaskActivityKind::Continued,
            TaskActivityKind::TreeTextSearched,
            TaskActivityKind::ActionFailed,
        ]
        .into_iter()
        .enumerate()
        {
            let sequence = i as u64 + 1;
            live.apply(StreamEnvelope {
                version: 1,
                sequence,
                event: StreamEvent::TaskActivityRecorded {
                    task_id: task.to_string(),
                    turn_id: turn.to_string(),
                    activity_position: sequence,
                    kind,
                    invocation_id: None,
                    tool_call_id: Some("hidden-search-tool-id".into()),
                },
            })
            .unwrap();
        }
        assert_eq!(
            live.display_text(),
            Some("[Text search]\n[Text search]\n[Action failed]\n")
        );
        assert_eq!(live.live_status(false).label(32), "Activity: action failed");
        assert_eq!(
            live.live_status(true).label(32),
            "Stream ended; outcome unknown"
        );
    }

    #[test]
    fn live_cargo_completion_is_neutral_and_does_not_expose_tool_metadata() {
        let task = Uuid::new_v4();
        let bytes = encode([
            delta("Before"),
            StreamEvent::TaskActivityRecorded {
                task_id: task.to_string(),
                turn_id: Uuid::new_v4().to_string(),
                activity_position: 1,
                kind: TaskActivityKind::OfflineCargoTestFinished,
                invocation_id: None,
                tool_call_id: Some("synthetic-id-not-for-display".into()),
            },
            outcome(task),
        ]);
        let mut reader = JsonlEventReader::new(
            bytes.as_slice(),
            NonZeroUsize::new(MAX_CAPTURE_BYTES).unwrap(),
        );
        let mut live = EventCapture::live();
        for _ in 0..2 {
            live.apply(reader.next_event().unwrap().unwrap()).unwrap();
        }
        assert_eq!(live.text(), "Before\n[Cargo test finished]\n");
        assert_eq!(
            live.live_status(false).label(32),
            "Activity: Cargo test finished"
        );
        assert_eq!(live.live_status(false).label(12), "Test ended");
        assert_eq!(
            live.live_status(true).label(32),
            "Stream ended; outcome unknown"
        );
        live.apply(reader.next_event().unwrap().unwrap()).unwrap();
        assert_eq!(live.live_status(false).label(32), "Outcome: succeeded");
        let recorded = EventCapture::decode(&bytes).unwrap();
        assert_eq!(recorded.text(), "Before");
        assert_eq!(
            recorded.recorded_status().label(32),
            "Recorded outcome: succeeded"
        );
    }

    #[test]
    fn live_process_completion_reports_neither_status_code_nor_task_success() {
        let task = Uuid::new_v4().to_string();
        let turn = Uuid::new_v4().to_string();
        let emit_activity = |activity_position, kind| StreamEvent::TaskActivityRecorded {
            task_id: task.clone(),
            turn_id: turn.clone(),
            activity_position,
            kind,
            invocation_id: None,
            tool_call_id: Some("synthetic-process-id".into()),
        };
        let events = encode([
            emit_activity(1, TaskActivityKind::ProcessFinished),
            StreamEvent::ProcessOutputDelta {
                item_id: "synthetic-output".into(),
                task_id: task.clone(),
                turn_id: turn.clone(),
                run_id: Uuid::new_v4().to_string(),
                output_sequence: 1,
                stream: crate::streaming::ProcessOutputStream::Stdout,
                bytes: b"hidden fixture output".to_vec(),
            },
            emit_activity(2, TaskActivityKind::Continued),
            emit_activity(3, TaskActivityKind::OfflineReadOnlyExecFinished),
        ]);
        let mut reader = JsonlEventReader::new(
            events.as_slice(),
            NonZeroUsize::new(MAX_CAPTURE_BYTES).unwrap(),
        );
        let mut live = EventCapture::live();
        while let Some(event) = reader.next_event().unwrap() {
            live.apply(event).unwrap();
        }
        assert_eq!(
            live.display_text(),
            Some("[Process finished]\n[Process finished]\n")
        );
        assert_eq!(live.live_status(false).label(32), "Activity received");
        assert_eq!(
            live.live_status(true).label(32),
            "Stream ended; outcome unknown"
        );
        assert_eq!(
            EventCapture::decode(&events).unwrap().text(),
            "No reply text recorded."
        );
    }

    #[test]
    fn live_rolls_text_and_metadata_together_without_losing_late_outcomes() {
        let task = Uuid::new_v4();
        let id = task.to_string();
        let mut live = EventCapture::live();
        let mut sequence = 0;
        let mut apply = |live: &mut EventCapture, event| {
            sequence += 1;
            live.apply(StreamEnvelope {
                version: 1,
                sequence,
                event,
            })
        };
        // Deliberately cross a frame-count threshold and multiple windows.
        for i in 0..1500 {
            apply(&mut live, delta(&format!("界{i:04}\tpublic line\n"))).unwrap();
            assert!(live.text.len() <= LIVE_WINDOW_BYTES);
        }
        assert!(live.evicted_bytes() > 0);
        assert!(!live.text.contains("界0000"));
        assert!(live.text.ends_with("界1499 public line\n"));
        assert!(live
            .normalized_tab_offsets()
            .iter()
            .all(|&i| &live.text[i..i + 1] == " "));
        assert!(
            live.reply_ranges().is_empty(),
            "never fold a cut reply as a new Markdown item"
        );
        apply(
            &mut live,
            StreamEvent::TaskActivityRecorded {
                task_id: id.clone(),
                turn_id: id.clone(),
                activity_position: 1,
                invocation_id: None,
                tool_call_id: None,
                kind: TaskActivityKind::FileRead,
            },
        )
        .unwrap();
        apply(
            &mut live,
            StreamEvent::TextDelta {
                item_id: "next".into(),
                text: "fresh item".into(),
            },
        )
        .unwrap();
        let ranges = live.reply_ranges();
        assert_eq!(ranges.len(), 1);
        assert_eq!(&live.text[ranges[0].clone()], "fresh item");
        apply(&mut live, outcome(task)).unwrap();
        assert_eq!(live.live_status(false).label(32), "Outcome: succeeded");
        assert!(apply(&mut live, delta("after outcome")).is_err());
    }

    #[test]
    fn live_bounds_an_activity_only_timeline_and_keeps_latest_safe_label() {
        let id = Uuid::new_v4().to_string();
        let mut live = EventCapture::live();
        for sequence in 1..=2300 {
            live.apply(StreamEnvelope {
                version: 1,
                sequence,
                event: StreamEvent::TaskActivityRecorded {
                    task_id: id.clone(),
                    turn_id: id.clone(),
                    activity_position: sequence,
                    invocation_id: None,
                    tool_call_id: Some("not-for-display".into()),
                    kind: TaskActivityKind::FileRead,
                },
            })
            .unwrap();
        }
        assert!(live.text.len() <= LIVE_WINDOW_BYTES && live.evicted_bytes() > 0);
        assert!(live.text.lines().all(|line| line == "[File read]"));
        assert!(live.reply_ranges().is_empty());
        assert!(live.normalized_tab_offsets().is_empty());
    }

    #[test]
    fn recorded_budgets_and_late_live_validation_remain_strict() {
        let mut events: Vec<_> = (0..=MAX_EVENTS).map(|_| delta("")).collect();
        assert!(EventCapture::decode(&encode(events.drain(..))).is_err());
        assert!(EventCapture::decode(&encode([delta(&"x".repeat(MAX_TEXT_BYTES + 1))])).is_err());
        let mut live = EventCapture::live();
        for (i, text) in ["x".repeat(LIVE_WINDOW_BYTES), "é".repeat(200)]
            .into_iter()
            .enumerate()
        {
            live.apply(StreamEnvelope {
                version: 1,
                sequence: i as u64 + 1,
                event: delta(&text),
            })
            .unwrap();
        }
        let before = live.text.clone();
        assert!(live
            .apply(StreamEnvelope {
                version: 1,
                sequence: 3,
                event: delta("bad\x1b")
            })
            .is_err());
        assert_eq!(live.text, before);
    }

    #[test]
    fn recorded_text_and_outcome_are_read_only_with_no_implicit_success() {
        let text = delta("first\n\tsecond");
        let capture = EventCapture::decode(&encode([text.clone()])).unwrap();
        assert_eq!(capture.text(), "first\n second");
        assert_eq!(capture.recorded_status().label(80), "No outcome recorded");
        let capture = EventCapture::decode(&encode([text, outcome(Uuid::new_v4())])).unwrap();
        assert_eq!(
            capture.recorded_status().label(80),
            "Recorded outcome: succeeded"
        );
    }

    #[test]
    fn preserves_text_item_boundaries_without_rendering_ids() {
        let other = |text: &str| StreamEvent::TextDelta {
            item_id: "other".into(),
            text: text.into(),
        };
        let capture = EventCapture::decode(&encode([
            delta("fir"),
            other(""),
            delta("st"),
            other("second"),
            delta("back"),
        ]))
        .unwrap();
        assert_eq!(capture.text(), "first\nsecond\nback");
        assert!(EventCapture::decode(&encode([
            delta(&"x".repeat(MAX_TEXT_BYTES - 1)),
            other("y"),
        ]))
        .is_err());
    }

    #[test]
    fn recovers_only_complete_recorded_frames_without_inferred_outcome() {
        let mut bytes = encode([delta("validated reply")]);
        let prefix_len = bytes.len();
        // Even an otherwise valid outcome is not a frame without its delimiter.
        let mut suffix = encode([delta("validated reply"), outcome(Uuid::new_v4())]);
        suffix.pop();
        bytes.extend_from_slice(&suffix[prefix_len..]);

        assert!(EventCapture::decode(&bytes).is_err());
        let recovered = EventCapture::decode_recovering_tail(&bytes).unwrap();
        assert_eq!(recovered.text(), "validated reply");
        assert!(recovered.outcome.is_none());
        assert_eq!(
            recovered.recorded_status().label(80),
            "Incomplete capture: no outcome recorded"
        );
        let status = recovered.recorded_status();
        assert_eq!(status.label(12), "Incomplete");
        assert_eq!(status.label(10), "Incomplete");
        for width in 1..10 {
            assert_eq!(status.label(width), "!", "width {width}");
        }
        assert_eq!(status.label(0), "");
        assert!(
            !EventCapture::decode_recovering_tail(&bytes[..prefix_len])
                .unwrap()
                .recovered_incomplete_tail
        );
    }

    #[test]
    fn recovery_keeps_strict_validation_for_complete_records_and_capture_bounds() {
        assert!(EventCapture::decode_recovering_tail(b"{partial").is_err());
        assert!(EventCapture::decode_recovering_tail(&vec![b'x'; MAX_CAPTURE_BYTES + 1]).is_err());
        let prefix = encode([delta("validated reply")]);
        for invalid_tail in [b"{broken}\n{truncated".as_slice(), b"\n{truncated"] {
            let mut bytes = prefix.clone();
            bytes.extend_from_slice(invalid_tail);
            assert!(EventCapture::decode_recovering_tail(&bytes).is_err());
        }

        let identity = StreamEvent::ActivityPositionUpdated {
            task_id: Uuid::new_v4().to_string(),
            lifecycle_position: 1,
            activity_position: 0,
        };
        let mut mismatched = encode([identity, outcome(Uuid::new_v4())]);
        mismatched.extend_from_slice(b"{truncated");
        assert!(EventCapture::decode_recovering_tail(&mismatched).is_err());

        let mut terminal = encode([outcome(Uuid::new_v4())]);
        let complete = EventCapture::decode_recovering_tail(&terminal).unwrap();
        assert_eq!(
            complete.recorded_status().label(80),
            "Recorded outcome: succeeded"
        );
        terminal.extend_from_slice(b"{truncated");
        assert!(EventCapture::decode_recovering_tail(&terminal).is_err());
    }

    #[test]
    fn rejects_wrong_task_late_text_controls_and_oversized_input() {
        let start = StreamEvent::ActivityPositionUpdated {
            task_id: Uuid::new_v4().to_string(),
            lifecycle_position: 1,
            activity_position: 0,
        };
        assert!(EventCapture::decode(&encode([start, outcome(Uuid::new_v4())])).is_err());
        assert!(EventCapture::decode(&encode([outcome(Uuid::new_v4()), delta("late")])).is_err());
        assert!(EventCapture::decode(&encode([delta("hidden\x1b[0m")])).is_err());
        assert!(EventCapture::decode(&encode([delta(&"x".repeat(MAX_TEXT_BYTES + 1))])).is_err());
        assert!(EventCapture::decode(&vec![0; MAX_CAPTURE_BYTES + 1]).is_err());
        let mut partial = encode([delta("incomplete")]);
        partial.pop();
        assert!(EventCapture::decode(&partial).is_err());
    }
}
