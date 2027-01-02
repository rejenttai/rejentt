//! Native presentation for retained local chats. All task effects stay in the
//! existing authorized host; this layer projects validated session history and
//! typed metadata without owning execution or reconstructing provider output.

mod history;
mod live_rows;
use history::{ActiveArchive, ArchiveScroll, HistoryWindow};
use live_rows::LiveRows;

use crate::motion::title::{TitleMode, TitleStatus};
use crate::ui::DialogResult;
use crate::{
    home_screen::{HomeScreen, RecentSession},
    provider_menu::{
        Command, FollowUpBehavior, FollowUpCapabilities, MenuAction, ProviderMenu, SlashMenu,
    },
    streaming_presentation::AssistantMessage,
    Shell,
};
use opentui::prelude::*;
use rejentt::agent_loop::{AgentQuestionRequest, AgentQuestionResponse};
use rejentt::cli::{
    run_retained_tui_streaming_message_events_with_question, session_model_default,
    tui_full_access_supported, tui_reasoning_options, ChatProcessCleanupPending, ChatSession,
    LocalReadCancellation, LocalReadWorkspace, TuiAgentQuestionPrompt, TuiFullAccessSession,
    TuiMessageTurn, TuiReasoning, TuiReasoningState, TuiWorkModeState, TuiWorkspacePermission,
};
use rejentt::frontend::session_model::{SessionModelDefault, SessionModelRoute};
use rejentt::frontend::turn_control::{LaunchOutcome, SessionFollowUpQueue};
use rejentt::streaming::{StreamEnvelope, StreamEvent, TaskInvocationOutcome, TaskPhase};
use rejentt::task_lifecycle::{TaskSession, TaskState, TurnOutcome, TurnState};
use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::io;
use std::path::Path;
use std::rc::{Rc, Weak};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const CHANNEL_CAPACITY: usize = 16;
const EVENTS_PER_TICK: usize = 8;
const TICK: Duration = crate::motion::scheduler::FRAME_INTERVAL;
const MAX_RECENT_SESSIONS: usize = 20;
const MAX_REPLY_BYTES: usize = rejentt::streaming::MAX_FRONTEND_RESULT_BYTES;
const SHUTDOWN_GRACE: Duration = Duration::from_millis(250);

pub(crate) struct Host {
    workspace: LocalReadWorkspace,
    route: Option<SessionModelRoute>,
    follow_ups: SessionFollowUpQueue,
    active_chat: Option<Arc<Mutex<ChatSession>>>,
    recent_sessions: Vec<RecentSession>,
    session_list_available: bool,
    skipped_sessions: usize,
}

impl Host {
    pub(crate) fn capture(workspace: &Path) -> io::Result<Self> {
        let route = match session_model_default()? {
            SessionModelDefault::Manual(route) => Some(route),
            SessionModelDefault::Unconfigured | SessionModelDefault::Automatic => None,
        };
        let mut host = Self {
            workspace: LocalReadWorkspace::capture(workspace)?,
            route,
            follow_ups: SessionFollowUpQueue::default(),
            active_chat: None,
            recent_sessions: Vec::new(),
            session_list_available: true,
            skipped_sessions: 0,
        };
        host.refresh_sessions();
        Ok(host)
    }

    fn refresh_sessions(&mut self) {
        match self.workspace.list_recent_chats(MAX_RECENT_SESSIONS) {
            Ok(listing) => {
                self.recent_sessions = listing
                    .sessions
                    .into_iter()
                    .take(MAX_RECENT_SESSIONS)
                    .map(RecentSession::from)
                    .collect();
                self.skipped_sessions = listing.skipped;
                self.session_list_available = true;
            }
            Err(_) => {
                self.recent_sessions.clear();
                self.skipped_sessions = 0;
                self.session_list_available = false;
            }
        }
    }
}

enum Update {
    Event(Box<StreamEnvelope>, Instant),
    Finished(io::Result<TuiTurnResult>),
    Approval {
        task_id: String,
        turn_id: String,
        preview: String,
        expires_at: Instant,
        response: SyncSender<bool>,
    },
    Question {
        task_id: String,
        turn_id: String,
        request: AgentQuestionRequest,
        response: SyncSender<AgentQuestionResponse>,
    },
}

impl Update {
    fn event(event: StreamEnvelope, at: Instant) -> Self {
        Self::Event(Box::new(event), at)
    }
}

struct TuiTurnResult {
    turn: TuiMessageTurn,
    save_failed: bool,
}

struct Running {
    route: SessionModelRoute,
    rx: Receiver<Update>,
    cancellation: LocalReadCancellation,
    worker: JoinHandle<()>,
    prompt: View,
    prompt_time: Option<Text>,
    submitted: Option<String>,
    projection: Projection,
    started: Option<Instant>,
    elapsed_success: Option<Duration>,
    assistant: Option<AssistantMessage>,
    activity_slot: Option<View>,
    activity_slot_index: Option<usize>,
    assistant_visible: bool,
    assistant_blocked: bool,
    assistant_decision: Option<u64>,
    pending_finish: Option<io::Result<TuiTurnResult>>,
}

#[derive(Default)]
struct Projection {
    session: Option<String>,
    live: LiveRows,
    last_sequence: u64,
    task: Option<String>,
    turn: Option<String>,
    terminal: Option<(String, TaskInvocationOutcome)>,
    last_decision: Option<u64>,
    last_usage_snapshot: Option<u64>,
    progress: Option<(u64, u8)>,
    usage: Option<String>,
    token_label: Option<String>,
    settled_before_progress: Option<(Option<String>, Option<String>)>,
    details_advertised: bool,
    last_activity_position: u64,
    activity_events: Vec<rejentt::task_lifecycle::TaskActivityKind>,
    process_settlements: Vec<(crate::tool_call::ProcessSummary, bool)>,
    process_run_ids: HashSet<String>,
}

impl Projection {
    fn in_turn(&self, task: &str, turn: &str) -> bool {
        self.terminal.is_none()
            && self.task.as_deref() == Some(task)
            && self.turn.as_deref() == Some(turn)
    }

    fn clear_usage_progress(&mut self) {
        if let Some((label, usage)) = self.settled_before_progress.take() {
            self.token_label = label;
            self.usage = usage;
        }
    }

    fn has_pending_presentations(&self) -> bool {
        !self.process_settlements.is_empty()
            || self.activity_events.iter().any(|kind| {
                !matches!(
                    kind,
                    rejentt::task_lifecycle::TaskActivityKind::Completed
                        | rejentt::task_lifecycle::TaskActivityKind::ExtensionCompleted
                        | rejentt::task_lifecycle::TaskActivityKind::Continued
                        | rejentt::task_lifecycle::TaskActivityKind::Cancelled
                )
            })
    }

    fn accept(&mut self, event: &StreamEvent) -> bool {
        if self.terminal.is_some() {
            return false;
        }
        match event {
            StreamEvent::TurnStarted { task_id, turn_id } => {
                if self.task.as_ref().is_some_and(|task| task != task_id) {
                    return false;
                }
                if self.turn.as_ref() == Some(turn_id) {
                    return false;
                }
                self.task = Some(task_id.clone());
                self.turn = Some(turn_id.clone());
                self.last_decision = None;
                self.last_usage_snapshot = None;
                self.settled_before_progress = None;
                self.progress = None;
                self.usage = None;
                self.token_label = None;
                self.details_advertised = false;
                self.last_activity_position = 0;
                self.activity_events.clear();
                self.process_settlements.clear();
                self.process_run_ids.clear();
                true
            }
            StreamEvent::TaskPhaseChanged {
                task_id,
                turn_id,
                decision,
                phase,
            } if self.task.as_ref() == Some(task_id) && self.turn.as_ref() == Some(turn_id) => {
                let stage = match phase {
                    TaskPhase::SelectingAction => 0,
                    TaskPhase::ContextCompacted => 1,
                    TaskPhase::ActionSelected { .. } => 2,
                };
                let next = (*decision, stage);
                if *decision == 0 || self.progress.is_some_and(|previous| next <= previous) {
                    return false;
                }
                self.clear_usage_progress();
                self.progress = Some(next);
                true
            }
            StreamEvent::AssistantTextDelta {
                task_id,
                turn_id,
                decision,
                text,
            } => {
                self.task.as_ref() == Some(task_id)
                    && self.turn.as_ref() == Some(turn_id)
                    && self
                        .progress
                        .is_some_and(|(active, stage)| active == *decision && stage < 2)
                    && !text.is_empty()
            }
            StreamEvent::PublicReasoningSummaryDelta {
                task_id,
                turn_id,
                decision,
                text,
                ..
            } => {
                self.in_turn(task_id, turn_id)
                    && self.progress.is_some_and(|(d, s)| d == *decision && s < 2)
                    && !text.is_empty()
                    && text.len() <= MAX_REPLY_BYTES
                    && safe_text(text) == *text
            }
            StreamEvent::TaskToolProgress {
                session_id,
                task_id,
                turn_id,
                ..
            }
            | StreamEvent::TaskToolDetailPart {
                session_id,
                task_id,
                turn_id,
                ..
            }
            | StreamEvent::TaskToolOutput {
                session_id,
                task_id,
                turn_id,
                ..
            } => self.in_turn(task_id, turn_id) && self.session.as_ref() == Some(session_id),
            StreamEvent::TaskActivityRecorded {
                invocation_id,
                task_id,
                turn_id,
                activity_position,
                kind,
                ..
            } if self.task.as_ref() == Some(task_id) && self.turn.as_ref() == Some(turn_id) => {
                if *activity_position == 0 || *activity_position <= self.last_activity_position {
                    return false;
                }
                self.last_activity_position = *activity_position;
                if !invocation_id
                    .as_ref()
                    .is_some_and(|id| self.live.contains_tool(id))
                {
                    self.activity_events.push(*kind);
                }
                true
            }
            StreamEvent::TaskProcessSettled {
                task_id,
                turn_id,
                run_id,
                profile,
                outcome,
                cleanup_confirmed,
                recovery_hold,
                retained_output_bytes,
                truncated,
            } if self.task.as_ref() == Some(task_id)
                && self.turn.as_ref() == Some(turn_id)
                && event.is_valid_process_settlement() =>
            {
                if !self.process_run_ids.insert(run_id.clone()) {
                    return false;
                }
                self.process_settlements.push((
                    crate::tool_call::ProcessSummary {
                        profile: *profile,
                        outcome: *outcome,
                        cleanup_confirmed: *cleanup_confirmed,
                        recovery_hold: *recovery_hold,
                        retained_output_bytes: *retained_output_bytes,
                        truncated: *truncated,
                    },
                    self.live.contains_run(run_id),
                ));
                true
            }
            StreamEvent::TaskOutcome {
                task_id,
                turn_id,
                outcome,
            } if self.task.as_ref() == Some(task_id) && self.turn.as_ref() == Some(turn_id) => {
                self.clear_usage_progress();
                self.terminal = Some((turn_id.clone(), *outcome));
                true
            }
            StreamEvent::TaskUsageProgress {
                session_id,
                task_id,
                turn_id,
                decision,
                reported,
                estimated_remaining_tokens,
            } => {
                if !self.in_turn(task_id, turn_id)
                    || self.session.as_ref() != Some(session_id)
                    || self
                        .progress
                        .is_none_or(|(active, stage)| active != *decision || stage != 0)
                    || self
                        .last_usage_snapshot
                        .is_some_and(|last| last >= *decision)
                {
                    return false;
                }
                let Some(label) =
                    provider_token_count(reported.total, reported.input, reported.output)
                else {
                    return false;
                };
                if self.settled_before_progress.is_none() {
                    self.settled_before_progress =
                        Some((self.token_label.take(), self.usage.take()));
                }
                self.token_label = Some(format!("{label} · current decision"));
                self.usage =
                    estimated_remaining_tokens.map(|n| format!("~{} left", compact_token_count(n)));
                true
            }
            StreamEvent::TaskUsageSnapshot {
                session_id,
                task_id,
                turn_id,
                decision,
                last,
                turn,
                session,
                untracked_prior_turns,
                context,
            } => {
                if !self.in_turn(task_id, turn_id)
                    || self.session.as_ref() != Some(session_id)
                    || self.progress.is_none_or(|(active, _)| active != *decision)
                    || self.last_usage_snapshot.is_some_and(|old| old >= *decision)
                {
                    return false;
                }
                self.clear_usage_progress();
                self.last_usage_snapshot = Some(*decision);
                // Header contains measured decision usage; it never infers a total from
                // incomplete fields. Context remaining is explicitly an estimate.
                self.token_label = provider_token_label(last.total, last.input, last.output);
                let format_usage = |tokens: &rejentt::core::usage::ReportedTokens| {
                    if let Some(total) = tokens.total {
                        return Some(compact_token_count(total));
                    }
                    if tokens.input.is_none() && tokens.output.is_none() {
                        return None;
                    }
                    let count = |n: Option<u64>| n.map_or_else(|| "?".into(), compact_token_count);
                    Some(format!(
                        "{}/{} in/out",
                        count(tokens.input),
                        count(tokens.output)
                    ))
                };
                let mut parts = Vec::new();
                let turn_label = format_usage(&turn.reported);
                let session_label = format_usage(&session.reported);
                if turn_label.is_some() || session_label.is_some() {
                    parts.push(format!(
                        "Turn {} · {} {}",
                        turn_label.as_deref().unwrap_or("?"),
                        if *untracked_prior_turns == 0 {
                            "session"
                        } else {
                            "tracked"
                        },
                        session_label.as_deref().unwrap_or("?")
                    ));
                }
                if let (Some(input), Some(left)) = (
                    context.reported_input_tokens,
                    context.estimated_remaining_tokens,
                ) {
                    parts.push(format!(
                        "Last input {} · ~{} left",
                        compact_token_count(input),
                        compact_token_count(left)
                    ));
                }
                if context.projected_with_summary {
                    parts.push("Compacted".into());
                }
                self.usage = (!parts.is_empty()).then(|| parts.join(" · "));
                true
            }
            _ => {
                let Some(usage) = event.final_model_usage() else {
                    // Never render raw provider decision text as an answer.
                    return false;
                };
                if self.task.as_deref() != Some(usage.task_id)
                    || self.turn.as_deref() != Some(usage.turn_id)
                    || usage.attempt != 1
                    || self
                        .last_decision
                        .is_some_and(|last| usage.decision <= last)
                {
                    return false;
                }
                self.clear_usage_progress();
                self.last_decision = Some(usage.decision);
                self.token_label = provider_token_label(
                    usage.total_tokens,
                    usage.prompt_tokens,
                    usage.completion_tokens,
                );
                self.usage = usage.has_aggregate_counts().then(|| {
                    let count = |n: Option<u64>| n.map_or_else(|| "?".into(), |v| v.to_string());
                    format!(
                        "Reported decision {}: in {} · out {} · total {}",
                        usage.decision,
                        count(usage.prompt_tokens),
                        count(usage.completion_tokens),
                        count(usage.total_tokens),
                    )
                });
                true
            }
        }
    }

    fn take_presentations(
        &mut self,
    ) -> (
        Vec<rejentt::task_lifecycle::TaskActivityKind>,
        Vec<crate::tool_call::ProcessSummary>,
    ) {
        // Settled process summaries are appended after the action observations
        // in TaskSession history. Activity events omit run IDs, so match the
        // trailing category for each authoritative process profile in order.
        let process_kinds: Vec<_> = self
            .process_settlements
            .iter()
            .flat_map(|(summary, _)| {
                crate::tool_call::settlement_activity_kinds(summary.profile)
                    .iter()
                    .copied()
            })
            .collect();
        let mut suppress = process_kinds.len();
        let mut include = vec![true; self.activity_events.len()];
        for (index, kind) in self.activity_events.iter().enumerate().rev() {
            if suppress == 0 {
                break;
            }
            if *kind == process_kinds[suppress - 1] {
                include[index] = false;
                suppress -= 1;
            }
        }
        let activities = std::mem::take(&mut self.activity_events)
            .into_iter()
            .zip(include)
            .filter_map(|(kind, include)| include.then_some(kind))
            .collect();
        let processes = std::mem::take(&mut self.process_settlements)
            .into_iter()
            .filter_map(|(summary, live)| (!live).then_some(summary))
            .collect();
        (activities, processes)
    }
}

fn mount_presentations(
    app: &App,
    transcript: &impl Container,
    projection: &mut Projection,
    history: &mut HistoryWindow,
) -> Vec<crate::tool_call::ToolCall> {
    history.remember(projection);
    let (activities, processes) = projection.take_presentations();
    let mut calls = projection.live.take_calls(app);
    for kind in activities {
        if let Some(call) = crate::tool_call::ToolCall::activity(app, transcript, kind) {
            if call.has_details() {
                calls.push(call);
            }
        }
    }
    for process in processes {
        calls.push(crate::tool_call::ToolCall::process(
            app, transcript, process,
        ));
    }
    calls
}

fn mount_activity_slot(app: &App, transcript: &ScrollBox, index: usize) -> View {
    let slot = View::new(app).column().min_width(0).shrink(0.0);
    transcript.insert(index, &slot);
    slot
}

fn ensure_activity_slot(
    app: &App,
    transcript: &ScrollBox,
    slot: &mut Option<View>,
    slot_index: Option<usize>,
    projection: &Projection,
) {
    if slot.is_none() && projection.has_pending_presentations() {
        *slot = Some(mount_activity_slot(
            app,
            transcript,
            slot_index.unwrap_or_else(|| transcript.children().len()),
        ));
    }
}

fn retain_tool_details(
    app: &App,
    retained: &mut VecDeque<crate::tool_call::ToolCall>,
    calls: impl IntoIterator<Item = crate::tool_call::ToolCall>,
) {
    let budget = history::Budget::for_screen(app.size());
    let mut bytes = retained
        .iter()
        .map(crate::tool_call::ToolCall::body_len)
        .sum::<usize>();
    for call in calls {
        if !call.has_details() && !call.has_activity_navigation() {
            continue;
        }
        bytes = bytes.saturating_add(call.body_len());
        retained.push_back(call);
        // Keep the latest admitted output intact even if that single item
        // exceeds the cache target. It remains bounded by its host contract.
        while retained.len() > 1 && (retained.len() > budget.entries || bytes > budget.bytes) {
            if let Some(mut oldest) = retained.pop_front() {
                bytes -= oldest.body_len();
                oldest.prune_details();
            }
        }
    }
}

// Compact decimal presentation only; never combine or reclassify counts.
fn compact_token_count(count: u64) -> String {
    let (unit, suffix, decimals) = match count {
        0..=999 => return count.to_string(),
        1_000..=9_999 => (1_000, 'k', 2),
        10_000..=99_999 => (1_000, 'k', 1),
        100_000..=999_999 => return format!("{}k", count / 1_000),
        1_000_000..=9_999_999 => (1_000_000, 'm', 2),
        _ => (1_000_000, 'm', 1),
    };
    format!("{:.decimals$}{suffix}", count as f64 / f64::from(unit))
}

fn provider_token_label(
    total: Option<u64>,
    input: Option<u64>,
    output: Option<u64>,
) -> Option<String> {
    provider_token_count(total, input, output).map(|count| format!("{count} · last decision"))
}

fn provider_token_count(
    total: Option<u64>,
    input: Option<u64>,
    output: Option<u64>,
) -> Option<String> {
    let count = match (total, input, output) {
        (Some(total), _, _) => format!("{} tokens", compact_token_count(total)),
        (None, Some(input), Some(output)) => format!(
            "{} in · {} out",
            compact_token_count(input),
            compact_token_count(output)
        ),
        (None, Some(input), None) => format!("{} input tokens", compact_token_count(input)),
        (None, None, Some(output)) => format!("{} output tokens", compact_token_count(output)),
        (None, None, None) => return None,
    };
    Some(count)
}

// Only fixed labels; an operation proposal is not a dispatched action.
fn phase_label(phase: &TaskPhase) -> &'static str {
    match phase {
        TaskPhase::SelectingAction => "Working",
        TaskPhase::ContextCompacted => "Observation context compacted",
        TaskPhase::ActionSelected { operation } => match operation.as_str() {
            "read_file" | "read_range" => "Preparing file read",
            "list_directory" => "Preparing directory listing",
            "search_text" | "search_tree_text" => "Preparing search",
            "complete_task" => "Finalizing response",
            "continue" => "Preparing next step",
            "cancel" => "Cancellation selected",
            _ => "Checking action",
        },
    }
}

// Decline if the entire effect cannot be presented. Do not truncate the
// path or content and ask the user to approve an unseen change.
fn workspace_approval_preview(action: &rejentt::agent_loop::WorkspaceAction) -> Option<String> {
    use rejentt::agent_loop::WorkspaceAction;
    let preview = match action {
        WorkspaceAction::CreateDirectory { path } => format!("Make directory {:?}", path),
        WorkspaceAction::CreateFile { path, contents } => {
            format!("Create {:?} = {:?}", path, contents)
        }
        WorkspaceAction::ReplaceText {
            path,
            match_text,
            replacement_text,
        } => {
            format!(
                "Edit {:?}: {:?} -> {:?}",
                path, match_text, replacement_text
            )
        }
        WorkspaceAction::ApplyPatch { path, patch } => format!("Patch {:?}: {:?}", path, patch),
        _ => return None,
    };
    // Escape Unicode and control characters so terminal width and the
    // material contents of an approval never depend on terminal rendering.
    let mut visible = String::new();
    for c in preview.chars() {
        if c.is_ascii() && !c.is_control() {
            visible.push(c);
        } else {
            visible.extend(c.escape_unicode());
        }
        if visible.len() > 100 {
            return None;
        }
    }
    Some(visible)
}

enum ReasoningReply {
    Options(io::Result<Vec<TuiReasoning>>),
    Selected(io::Result<(TuiReasoningState, TuiReasoning)>),
}

struct ReasoningPending {
    route: SessionModelRoute,
    rx: Receiver<ReasoningReply>,
    timer: TimerId,
}

pub(crate) struct Chat {
    shell: Shell,
    host: Host,
    menu: ProviderMenu,
    slash: SlashMenu,
    follow_up: FollowUpBehavior,
    mode: TuiWorkModeState,
    reasoning: TuiReasoningState,
    shown_reasoning: Option<TuiReasoning>,
    reasoning_pending: Option<ReasoningPending>,
    weak_self: Weak<RefCell<Self>>,
    approval: Option<(Instant, SyncSender<bool>)>,
    question: Option<SyncSender<AgentQuestionResponse>>,
    full_access_session: TuiFullAccessSession,
    running: Option<Running>,
    timer: Option<TimerId>,
    title: TitleStatus,
    history: HistoryWindow,
    archive: Option<ActiveArchive>,
    live_top_pending: bool,
    last_unstarted_prompt: Option<View>,
    tool_calls: VecDeque<crate::tool_call::ToolCall>,
    home: Option<HomeScreen>,
}

fn set_idle_footer(
    shell: &Shell,
    host: &Host,
    shown_reasoning: Option<TuiReasoning>,
    has_tool_details: bool,
    show_history_navigation: bool,
) {
    let mut model = Vec::new();
    let hint = if let Some(route) = &host.route {
        model.push(Span::raw(safe_text(&route.model)));
        if let Some(reasoning) = shown_reasoning {
            model.push(Span::raw(" · "));
            model.push(Span::styled(
                reasoning.label(),
                Style::new().fg(crate::RejenttDark::REASONING_LABEL).bold(),
            ));
        }
        ""
    } else {
        "Manual model required · "
    };
    shell.set_footer_model(model);
    let detail_hint = if has_tool_details {
        " · Ctrl+Shift+D details"
    } else {
        ""
    };
    let mut footer = crate::RejenttDark::shortcut(hint, "Ctrl+P", " commands");
    if !detail_hint.is_empty() {
        footer.push(Span::raw(detail_hint));
    }
    if show_history_navigation {
        footer.push(Span::raw(" · Scroll for history"));
    }
    shell.footer.set_text(footer);
}

impl Chat {
    pub(crate) fn install(app: &App, shell: Shell, host: Host) -> Rc<RefCell<Self>> {
        let mut menu = ProviderMenu::mount(app, &shell);
        menu.set_active_model(host.route.clone());
        menu.set_recent_sessions(host.recent_sessions.clone());
        menu.set_session_list_available(host.session_list_available);
        let home = Some(HomeScreen::mount(
            app,
            &shell,
            host.route.as_ref(),
            &host.recent_sessions,
            host.session_list_available,
            host.skipped_sessions,
        ));
        let slash = SlashMenu::mount(app, &shell);
        let draft = shell.draft.clone();
        let state = Rc::new(RefCell::new(Self {
            shell,
            host,
            menu,
            slash,
            follow_up: FollowUpBehavior::default(),
            mode: TuiWorkModeState::new(),
            reasoning: TuiReasoningState::default(),
            shown_reasoning: None,
            reasoning_pending: None,
            weak_self: Weak::new(),
            approval: None,
            question: None,
            full_access_session: TuiFullAccessSession::default(),
            running: None,
            timer: None,
            title: TitleStatus::new(app),
            history: HistoryWindow::default(),
            archive: None,
            live_top_pending: false,
            last_unstarted_prompt: None,
            tool_calls: VecDeque::new(),
            home,
        }));
        {
            let mut chat = state.borrow_mut();
            chat.weak_self = Rc::downgrade(&state);
            let mode = chat.mode.selected();
            chat.menu.set_mode(mode);
            let permission = chat.mode.build_permission();
            chat.menu.set_build_permission(permission);
            chat.refresh_full_access_availability();
            chat.refresh_access_display();
        }
        let weak = Rc::downgrade(&state);
        state.borrow().menu.on_result(move |app, result| {
            if let Some(state) = weak.upgrade() {
                let mut chat = state.borrow_mut();
                if !chat.menu.is_open() {
                    return;
                }
                if chat.menu.question_is_open() {
                    let response = match result {
                        DialogResult::Submitted(answer) => chat.menu.question_answer(&answer),
                        DialogResult::ActivateSelection => chat.menu.question_answer(""),
                        DialogResult::Cancelled | DialogResult::Dismissed => {
                            Some(AgentQuestionResponse::Dismissed)
                        }
                        DialogResult::Acknowledged => None,
                    };
                    if let Some(response) = response {
                        chat.complete_question(app, response);
                    }
                    return;
                }
                match result {
                    DialogResult::ActivateSelection
                    | DialogResult::Submitted(_)
                    | DialogResult::Acknowledged => chat.activate_menu(app),
                    DialogResult::Cancelled => chat.back_or_close_menu(app),
                    DialogResult::Dismissed => chat.close_menu(app),
                }
            }
        });
        let weak = Rc::downgrade(&state);
        state.borrow().slash.on_activate(move |app| {
            if let Some(state) = weak.upgrade() {
                let mut chat = state.borrow_mut();
                if chat.slash.is_visible(app) && !chat.menu.is_open() {
                    if let Some(command) = chat.slash.selected() {
                        chat.open_command(app, command);
                    }
                }
            }
        });
        let weak = Rc::downgrade(&state);
        app.on_layout_changed(move |cx, _width, _height| {
            if let Some(state) = weak.upgrade() {
                if let Ok(chat) = state.try_borrow() {
                    chat.shell.layout_slash(cx.app().size().1);
                    chat.menu.keep_selection_visible();
                    chat.slash.keep_selection_visible(cx.app());
                }
            }
        });
        let weak = Rc::downgrade(&state);
        app.on_layout_changed(move |cx, _, _| {
            let Some(state) = weak.upgrade() else { return };
            // OpenTUI's layout notification still observes the previous
            // Public widget geometry. Defer until this frame publishes its
            // content-local positions; the next input sees the restored anchor.
            if !state.try_borrow().is_ok_and(|chat| {
                chat.history.layout_pending()
                    || chat.live_top_pending
                    || chat
                        .archive
                        .as_ref()
                        .is_some_and(ActiveArchive::layout_pending)
            }) {
                return;
            }
            let weak = Rc::downgrade(&state);
            cx.app().defer(move |_| {
                if let Some(state) = weak.upgrade() {
                    if let Ok(mut chat) = state.try_borrow_mut() {
                        let transcript = chat.shell.transcript.clone();
                        chat.history.reconcile_anchor(&transcript);
                        if chat.live_top_pending
                            && !chat.shell.archive_selected.get()
                            && transcript.is_visible()
                            && transcript.rect().height > 0.0
                            && transcript.content_view().rect().height > 0.0
                        {
                            transcript.scroll_to(0.0, 0.0).sticky(true);
                            chat.live_top_pending = false;
                        }
                        if chat.shell.archive_selected.get() {
                            let archive = chat.shell.archive.clone();
                            if let Some(active) = chat.archive.as_mut() {
                                active.reconcile(&archive);
                            }
                        }
                    }
                }
            });
        });
        let surfaces = {
            let chat = state.borrow();
            [chat.shell.transcript.clone(), chat.shell.archive.clone()]
        };
        for surface in surfaces {
            let weak = Rc::downgrade(&state);
            surface.on_mouse(move |cx, event| {
                use opentui::input::{Modifiers, MouseEventKind};
                // Shift+wheel is horizontal and must not browse history.
                if event.modifiers.contains(Modifiers::SHIFT) {
                    return;
                }
                let older = match event.kind {
                    MouseEventKind::ScrollUp => true,
                    MouseEventKind::ScrollDown => false,
                    _ => return,
                };
                if let Some(state) = weak.upgrade() {
                    if let Ok(mut chat) = state.try_borrow_mut() {
                        if chat.prefetch_history(cx.app(), older) {
                            // Native dispatch calls this handler before its
                            // ScrollBox wheel behavior. A pending layout owns
                            // this event; do not scroll against the old range.
                            cx.prevent_default();
                            cx.stop_propagation();
                        }
                    }
                }
            });
        }
        let edits = Rc::downgrade(&state);
        draft.on_change(move |cx, text| {
            if let Some(state) = edits.upgrade() {
                if let Ok(mut chat) = state.try_borrow_mut() {
                    if !chat.menu.is_open() && chat.shell.draft.is_focused() {
                        let busy = chat.running.is_some();
                        chat.slash.refresh(cx.app(), text, busy);
                    }
                }
            }
        });
        let keys = state.clone();
        app.on_key_capture(move |cx, key| {
            if keys.borrow().menu.is_open() {
                let mut chat = keys.borrow_mut();
                if chat.menu.question_is_open() {
                    if key.matches("ctrl+c") {
                        cx.prevent_default();
                        cx.stop_propagation();
                        chat.cancel(cx.app());
                    } else if key.matches("up") || key.matches("down") {
                        cx.prevent_default();
                        cx.stop_propagation();
                        chat.menu
                            .move_question_option(cx.app(), key.matches("down"));
                    } else if key.matches("pageup") || key.matches("pagedown") {
                        cx.prevent_default();
                        cx.stop_propagation();
                        chat.menu.scroll_question_page(key.matches("pagedown"));
                    }
                    return;
                }
                if key.matches("ctrl+c") {
                    cx.prevent_default();
                    cx.stop_propagation();
                    if !chat.menu.clear_filter_or_input(cx.app()) {
                        chat.back_or_close_menu(cx.app());
                    }
                } else if key.matches("up") || key.matches("down") {
                    cx.prevent_default();
                    cx.stop_propagation();
                    chat.menu.move_selection(cx.app(), key.matches("down"));
                } else if let Some(action) = ["pageup", "pagedown", "home", "end"]
                    .into_iter()
                    .find(|action| key.matches(*action))
                {
                    if chat.menu.navigate_list(cx.app(), action) {
                        cx.prevent_default();
                        cx.stop_propagation();
                    }
                } else if (key.matches("left") || key.matches("right"))
                    && chat.menu.cycle_choice(cx.app(), key.matches("right"))
                {
                    cx.prevent_default();
                    cx.stop_propagation();
                } else if key.matches("enter") && !chat.menu.input_has_focus() {
                    cx.prevent_default();
                    cx.stop_propagation();
                    chat.menu.acknowledge(cx.app());
                }
                return;
            }
            if key.matches("alt+up") || key.matches("alt+down") {
                let forward = key.matches("alt+down");
                let chat = keys.borrow();
                if chat
                    .running
                    .as_ref()
                    .is_some_and(|r| r.projection.live.page_activity(cx.app(), forward))
                    || chat
                        .tool_calls
                        .iter()
                        .rev()
                        .any(|call| call.page_activity(cx.app(), forward))
                {
                    cx.prevent_default();
                    cx.stop_propagation();
                    return;
                }
            }
            if key.matches("alt+right") || key.matches("alt+left") {
                let forward = key.matches("alt+right");
                let chat = keys.borrow();
                if chat.running.as_ref().is_some_and(|r| {
                    r.projection.live.page_visible_details(
                        cx.app(),
                        &chat.shell.transcript,
                        forward,
                    )
                }) || chat.tool_calls.iter().rev().any(|call| {
                    call.page_visible_details(cx.app(), &chat.shell.transcript, forward)
                }) {
                    cx.prevent_default();
                    cx.stop_propagation();
                    return;
                }
            }
            if key.matches("ctrl+p") {
                cx.prevent_default();
                cx.stop_propagation();
                let mut chat = keys.borrow_mut();
                chat.slash.close(cx.app());
                chat.refresh_sessions(cx.app());
                let behavior = chat.follow_up;
                let busy = chat.running.is_some();
                chat.menu
                    .open_commands(cx.app(), behavior, FollowUpCapabilities::default(), busy);
                return;
            }
            if keys.borrow().slash.is_visible(cx.app()) && keys.borrow().shell.draft.is_focused() {
                if key.matches("up") || key.matches("down") {
                    cx.prevent_default();
                    cx.stop_propagation();
                    keys.borrow()
                        .slash
                        .move_selection(cx.app(), key.matches("down"));
                    return;
                }
                if key.matches("esc") {
                    cx.prevent_default();
                    cx.stop_propagation();
                    keys.borrow_mut().slash.close(cx.app());
                    return;
                }
                if key.matches("tab") {
                    cx.prevent_default();
                    cx.stop_propagation();
                    let mut chat = keys.borrow_mut();
                    if let Some(command) = chat.slash.selected() {
                        let completed = command.slash();
                        chat.shell.draft.set_text(completed);
                        let busy = chat.running.is_some();
                        chat.slash.refresh(cx.app(), completed, busy);
                    }
                    return;
                }
                if key.matches("enter") {
                    let mut chat = keys.borrow_mut();
                    if let Some(command) =
                        Command::parse(&chat.shell.draft.text()).or_else(|| chat.slash.selected())
                    {
                        cx.prevent_default();
                        cx.stop_propagation();
                        chat.open_command(cx.app(), command);
                        return;
                    }
                }
            }
            if key.matches("pageup") || key.matches("pagedown") {
                let mut chat = keys.borrow_mut();
                let older = key.matches("pageup");
                // Do not queue navigation against the previous scroll range
                // while mounting/evicting a tile. In OpenTUI a request that
                // reaches that old range's end means follow the *new* end.
                if !chat.prefetch_history(cx.app(), older) {
                    let transcript = chat.shell.visible_transcript();
                    let rows = (f64::from(transcript.rect().height) - 1.0).max(1.0);
                    transcript.scroll_by(0.0, if older { -rows } else { rows });
                }
                cx.prevent_default();
                cx.stop_propagation();
            } else if (key.matches("ctrl+pageup") || key.matches("ctrl+pagedown"))
                && keys
                    .borrow_mut()
                    .navigate_history(cx.app(), key.matches("ctrl+pageup"))
            {
                cx.prevent_default();
                cx.stop_propagation();
            } else if key.matches("enter") && keys.borrow().shell.draft.is_focused() {
                cx.prevent_default();
                cx.stop_propagation();
                Self::submit(&keys, cx.app());
            } else if key.matches("tab")
                && keys.borrow().running.is_some()
                && keys.borrow().shell.draft.is_focused()
            {
                cx.prevent_default();
                cx.stop_propagation();
                keys.borrow_mut().queue_draft(cx.app());
            } else if key.matches("alt+up") && keys.borrow().host.follow_ups.can_recover() {
                cx.prevent_default();
                cx.stop_propagation();
                keys.borrow_mut().recover_follow_up(cx.app());
            } else if key.matches("ctrl+shift+d") && keys.borrow().has_tool_details() {
                cx.prevent_default();
                cx.stop_propagation();
                let mut chat = keys.borrow_mut();
                let transcript = chat.shell.visible_transcript().clone();
                if chat.shell.archive_selected.get() {
                    if let Some(archive) = chat.archive.as_mut() {
                        for call in &mut archive.calls {
                            call.toggle_visible_details(cx.app(), &transcript);
                        }
                    }
                } else {
                    if let Some(running) = &mut chat.running {
                        running
                            .projection
                            .live
                            .toggle_visible_details(cx.app(), &transcript);
                    }
                    for call in &mut chat.tool_calls {
                        call.toggle_visible_details(cx.app(), &transcript);
                    }
                }
                chat.idle_footer();
                chat.shell.resize(cx.app().size().0, cx.app().size().1);
            } else if key.matches("ctrl+c") {
                cx.prevent_default();
                cx.stop_propagation();
                let mut chat = keys.borrow_mut();
                chat.cancel(cx.app());
                chat.title.set(cx.app(), TitleMode::Idle);
                cx.app().quit();
            } else if key.matches("esc")
                && (keys.borrow().running.is_some() || keys.borrow().host.follow_ups.can_recover())
            {
                cx.prevent_default();
                cx.stop_propagation();
                keys.borrow_mut().cancel(cx.app());
            }
        });
        state
    }

    pub(crate) fn resize_menu(&self, app: &App, cols: u16, rows: u16) {
        self.menu.resize_with_app(app, cols, rows);
        self.menu.keep_selection_visible();
    }

    #[cfg(windows)]
    pub(crate) fn open_model_picker(&mut self, app: &App) {
        self.menu.open_models(app, None);
    }

    fn activate_menu(&mut self, app: &App) {
        match self.menu.activate(app) {
            MenuAction::Stay => {}
            MenuAction::Close => self.close_menu(app),
            MenuAction::Select(route) => {
                if self.running.is_none() {
                    if self.host.route.as_ref() != Some(&route) {
                        self.full_access_session.revoke();
                        if self.mode.build_permission() == TuiWorkspacePermission::FullAccess {
                            let _ = self
                                .mode
                                .select_build_permission(TuiWorkspacePermission::Ask, true);
                            self.menu.set_build_permission(TuiWorkspacePermission::Ask);
                        }
                        self.reasoning.clear();
                        self.shown_reasoning = None;
                    }
                    self.menu.set_active_model(Some(route.clone()));
                    self.host.route = Some(route);
                    self.refresh_full_access_availability();
                    self.shell.set_tokens(None);
                    self.notice(app, "");
                    self.close_menu(app);
                    self.refresh_access_display();
                }
            }
            MenuAction::SetMode(mode) => {
                if self.running.is_none() {
                    if let Ok(selected) = self.mode.select(mode, true) {
                        self.menu.set_mode(selected);
                        self.close_menu(app);
                        self.refresh_access_display();
                    }
                }
            }
            MenuAction::SetWorkspacePermission(permission) => {
                if self.running.is_some()
                    || (permission == TuiWorkspacePermission::FullAccess
                        && !self.full_access_available())
                {
                    return;
                }
                let previous = self.mode.build_permission();
                if self.mode.select_build_permission(permission, true).is_err() {
                    return;
                }
                if permission == TuiWorkspacePermission::FullAccess {
                    let granted = self.host.route.as_ref().is_some_and(|route| {
                        self.full_access_session
                            .authorize_selection(&self.host.workspace, route, self.mode.snapshot())
                            .is_ok()
                    });
                    if !granted {
                        let _ = self.mode.select_build_permission(previous, true);
                        self.notice(app, "Full Access could not be granted for this session");
                        return;
                    }
                } else {
                    self.full_access_session.revoke();
                }
                self.menu.set_build_permission(permission);
                self.close_menu(app);
                self.refresh_access_display();
            }
            MenuAction::OpenReasoning => {
                self.request_reasoning(app, None);
            }
            MenuAction::SetReasoning(choice) => {
                self.request_reasoning(app, Some(choice));
            }
            MenuAction::ApproveBuild(allowed) => {
                if let Some((deadline, response)) = self.approval.take() {
                    let active = self
                        .running
                        .as_ref()
                        .is_some_and(|run| !run.cancellation.requested());
                    let _ = response.try_send(allowed && active && Instant::now() < deadline);
                }
                self.close_menu(app);
            }
            MenuAction::SetFollowUp(behavior) => {
                self.follow_up = behavior;
                self.close_menu(app);
            }
            MenuAction::ResumeSession(id) => self.resume_session(app, &id),
            MenuAction::NewChat => self.begin_new_chat(app),
        }
    }

    fn back_or_close_menu(&mut self, app: &App) {
        if self.menu.is_open() && !self.menu.back(app) {
            self.close_menu(app);
        }
    }

    fn complete_question(&mut self, app: &App, response: AgentQuestionResponse) {
        if let Some(sender) = self.question.take() {
            let _ = sender.try_send(response);
        }
        self.menu.close_question(app);
    }

    fn close_menu(&mut self, app: &App) {
        // Dismissal alone must not erase a completed or failed task status.
        if self.question.is_some() {
            self.complete_question(app, AgentQuestionResponse::Dismissed);
        }
        self.menu.close(app);
        if let Some((_, response)) = self.approval.take() {
            let _ = response.try_send(false);
        }
    }

    fn refresh_sessions(&mut self, app: &App) {
        self.host.refresh_sessions();
        self.menu
            .set_recent_sessions(self.host.recent_sessions.clone());
        self.menu
            .set_session_list_available(self.host.session_list_available);
        if self.home.is_some() {
            if let Some(home) = self.home.take() {
                home.dismiss();
            }
            self.mount_home(app);
        }
    }

    fn mount_home(&mut self, app: &App) {
        if self.home.is_none() {
            self.home = Some(HomeScreen::mount(
                app,
                &self.shell,
                self.host.route.as_ref(),
                &self.host.recent_sessions,
                self.host.session_list_available,
                self.host.skipped_sessions,
            ));
        }
    }

    fn prepare_session_transition(&mut self, app: &App) -> bool {
        if self.running.is_some() || self.reasoning_pending.is_some() {
            self.notice(app, "Finish the current operation before switching chats");
            return false;
        }
        if self.host.follow_ups.preview().is_some() {
            if self.host.follow_ups.can_recover() && self.shell.draft.text().is_empty() {
                self.recover_follow_up(app);
            } else {
                self.notice(app, "Resolve the queued request before switching chats");
                return false;
            }
        }
        true
    }

    fn close_active_chat(&mut self) -> io::Result<(usize, bool)> {
        let Some(active) = self.host.active_chat.as_ref() else {
            return Ok((0, false));
        };
        let mut active = active
            .lock()
            .map_err(|_| io::Error::other("chat session lock unavailable"))?;
        if active.background_cleanup_pending() {
            // The Core lifetime marker keeps future admission blocked. Saved
            // history remains readable even when cleanup cannot be confirmed.
            return Ok((0, true));
        }
        let settled = active.close_background_processes(None)?;
        let cleanup_pending = cleanup_pending_after_close(
            settled
                .iter()
                .map(|result| (result.cleanup_confirmed, result.recovery_hold)),
            active.background_cleanup_pending(),
        );
        active.save()?;
        Ok((
            settled.len(),
            cleanup_pending || active.background_cleanup_pending(),
        ))
    }

    fn close_archive(&mut self) {
        self.shell.show_archive(false);
        self.shell.archive.clear();
        self.archive = None;
        if self.live_top_pending {
            self.shell.transcript.sticky(true);
            self.live_top_pending = false;
        }
    }

    fn return_to_tail(&mut self) {
        self.close_archive();
        self.history
            .return_to_tail(&self.shell.transcript, &mut self.tool_calls);
    }

    // Returns true if the key was consumed by a layout/surface change.
    fn prefetch_history(&mut self, app: &App, older: bool) -> bool {
        if self.menu.is_open() || self.approval.is_some() || self.live_top_pending {
            return self.live_top_pending;
        }
        if if self.shell.archive_selected.get() {
            self.archive
                .as_ref()
                .is_some_and(ActiveArchive::layout_pending)
        } else {
            self.history.layout_pending()
        } {
            return true;
        }
        let transcript = self.shell.visible_transcript();
        let y = transcript.scroll_position().1;
        let height = f64::from(transcript.rect().height).max(1.0);
        let bottom = (f64::from(transcript.content_view().rect().height) - height).max(0.0);
        if (older && y > height) || (!older && bottom - y > height) {
            return false;
        }
        if self.shell.archive_selected.get() {
            if let Some(archive) = self.archive.as_mut() {
                match archive.scroll(app, &self.shell.archive, &self.history, older) {
                    ArchiveScroll::Unchanged => return false,
                    ArchiveScroll::LayoutPending => return true,
                    ArchiveScroll::RevealLive => {
                        // Disable bottom-follow before the hidden viewport is
                        // revealed. Its stale range is not the live seam.
                        self.shell.transcript.sticky(false);
                        self.live_top_pending = true;
                        self.shell.show_archive(false);
                        self.shell.archive.clear();
                        archive.hide();
                        if self.running.is_none() {
                            self.archive = None;
                        }
                        self.shell.transcript.scroll_to(0.0, 0.0);
                        return true;
                    }
                }
            }
            return false;
        }
        if self.running.is_some() {
            if older
                && y <= 1.0
                && self
                    .archive
                    .as_mut()
                    .is_some_and(|archive| archive.open(app, &self.shell.archive, &self.history))
            {
                self.shell.show_archive(true);
                return true;
            }
            return false;
        }
        if let Some(session) = self
            .host
            .active_chat
            .as_ref()
            .and_then(|chat| chat.try_lock().ok())
        {
            return self.history.extend(
                app,
                transcript,
                &mut self.tool_calls,
                session.session(),
                older,
            );
        }
        false
    }

    fn navigate_history(&mut self, app: &App, older: bool) -> bool {
        if self.running.is_some() || self.shell.archive_selected.get() {
            let transcript = self.shell.visible_transcript().clone();
            if older {
                transcript.scroll_to(0.0, 0.0);
            } else {
                transcript.scroll_to_bottom();
            }
            self.prefetch_history(app, older);
            return true;
        }
        let changed = self
            .host
            .active_chat
            .as_ref()
            .and_then(|chat| chat.try_lock().ok())
            .is_some_and(|session| {
                self.history.navigate(
                    app,
                    &self.shell.transcript,
                    &mut self.tool_calls,
                    session.session(),
                    older,
                )
            });
        if changed {
            self.idle_footer();
        }
        changed
    }

    fn clear_transcript(&mut self) {
        self.close_archive();
        if let Some(home) = self.home.take() {
            home.dismiss();
        }
        if let Some(prompt) = self.last_unstarted_prompt.take() {
            prompt.detach();
        }
        self.shell.transcript.clear();
        self.history = HistoryWindow::default();
        self.tool_calls.clear();
    }

    fn reset_session_authority(&mut self) {
        self.close_archive();
        self.history.revoke_details();
        self.full_access_session.revoke();
        if self.mode.build_permission() == TuiWorkspacePermission::FullAccess {
            let _ = self
                .mode
                .select_build_permission(TuiWorkspacePermission::Ask, true);
            self.menu.set_build_permission(TuiWorkspacePermission::Ask);
        }
        self.shell.set_tokens(None);
        self.refresh_full_access_availability();
    }

    fn begin_new_chat(&mut self, app: &App) {
        if !self.prepare_session_transition(app) {
            return;
        }
        match self.close_active_chat() {
            Ok((settled, cleanup_pending)) => {
                self.host.active_chat = None;
                self.clear_transcript();
                self.reset_session_authority();
                self.refresh_sessions(app);
                self.mount_home(app);
                self.close_menu(app);
                self.notice(app, new_chat_status(settled, cleanup_pending));
            }
            Err(_) => self.notice(app, "Could not safely close the current chat"),
        }
    }

    fn resume_session(&mut self, app: &App, id: &str) {
        if !self.prepare_session_transition(app) {
            return;
        }
        if self.host.active_chat.as_ref().is_some_and(|active| {
            active
                .lock()
                .is_ok_and(|active| active.thread_id().to_string() == id)
        }) {
            self.close_menu(app);
            return;
        }
        let resumed = id
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid saved chat identity"))
            .and_then(|id| self.host.workspace.resume_chat(id));
        let mut resumed = match resumed {
            Ok(session) => session,
            Err(_) => {
                self.refresh_sessions(app);
                self.notice(app, "Saved chat could not be opened or validated");
                return;
            }
        };
        if !resumed.background_cleanup_pending()
            && has_interrupted_work(resumed.session())
            && resumed.recover_after_host_failure().is_err()
        {
            self.notice(app, "Saved chat recovery could not be completed safely");
            return;
        }
        let target_cleanup_pending = resumed.background_cleanup_pending();
        let (settled, prior_cleanup_pending) = match self.close_active_chat() {
            Ok(settled) => settled,
            Err(_) => {
                self.notice(app, "Could not safely close the current chat");
                return;
            }
        };
        let cleanup_pending = resume_cleanup_pending(target_cleanup_pending, prior_cleanup_pending);
        self.clear_transcript();
        self.reset_session_authority();
        self.history = HistoryWindow::restore(
            app,
            &self.shell.transcript,
            &mut self.tool_calls,
            resumed.session(),
        );
        self.host.active_chat = Some(Arc::new(Mutex::new(resumed)));
        self.refresh_sessions(app);
        self.close_menu(app);
        self.notice(app, resumed_chat_status(settled, cleanup_pending));
        self.idle_footer();
        self.shell.resize(app.size().0, app.size().1);
    }

    fn full_access_available(&self) -> bool {
        self.host
            .route
            .as_ref()
            .is_some_and(tui_full_access_supported)
    }

    fn refresh_full_access_availability(&mut self) {
        let available = self.full_access_available();
        self.menu.set_full_access_available(available);
        if !available && self.mode.build_permission() == TuiWorkspacePermission::FullAccess {
            let _ = self
                .mode
                .select_build_permission(TuiWorkspacePermission::Ask, true);
            self.menu.set_build_permission(TuiWorkspacePermission::Ask);
        }
    }

    fn refresh_access_display(&self) {
        let mode = self.mode.selected();
        let permission = self.mode.snapshot().effective_permission();
        self.shell
            .set_work_mode(Some(mode.label()), Some(permission));
        self.idle_footer();
    }

    fn has_tool_details(&self) -> bool {
        if self.shell.archive_selected.get() {
            return self
                .archive
                .as_ref()
                .is_some_and(|a| a.calls.iter().any(crate::tool_call::ToolCall::has_details));
        }
        self.tool_calls
            .iter()
            .any(crate::tool_call::ToolCall::has_details)
            || self
                .running
                .as_ref()
                .is_some_and(|r| r.projection.live.has_details())
    }

    fn idle_footer(&self) {
        set_idle_footer(
            &self.shell,
            &self.host,
            self.shown_reasoning,
            self.has_tool_details(),
            self.history.has_older(),
        );
    }

    fn notice(&self, app: &App, text: impl Into<String>) {
        let text = text.into();
        let spans = if text.is_empty() {
            Vec::new()
        } else {
            vec![Span::styled(text, Style::new().fg(app.theme().muted))]
        };
        self.shell.status.notice(app, spans);
        self.shell.resize(app.size().0, app.size().1);
    }

    fn request_reasoning(&mut self, app: &App, choice: Option<TuiReasoning>) -> bool {
        if self.running.is_some() || self.reasoning_pending.is_some() {
            self.notice(app, "Reasoning is busy");
            return false;
        }
        let Some(route) = self.host.route.clone() else {
            self.menu
                .reasoning_information(app, "Select a model first.");
            return true;
        };

        let (tx, rx) = mpsc::sync_channel(1);
        let worker_route = route.clone();
        let mut reasoning = self.reasoning.clone();
        if thread::Builder::new()
            .name("opentui-reasoning".into())
            .spawn(move || {
                let reply = match choice {
                    None => ReasoningReply::Options(tui_reasoning_options(&worker_route)),
                    Some(choice) => {
                        let selected = reasoning
                            .select(&worker_route, choice)
                            .map(|confirmed| (reasoning, confirmed));
                        ReasoningReply::Selected(selected)
                    }
                };
                let _ = tx.try_send(reply);
            })
            .is_err()
        {
            self.menu
                .reasoning_information(app, "Could not check reasoning options.");
            return true;
        }

        self.menu
            .open_reasoning_wait(app, "Checking model options…");
        let weak = self.weak_self.clone();
        let timer = app.set_interval(TICK, move |cx| {
            if let Some(chat) = weak.upgrade() {
                chat.borrow_mut().drain_reasoning(cx.app());
            }
        });
        self.reasoning_pending = Some(ReasoningPending { route, rx, timer });
        true
    }

    fn drain_reasoning(&mut self, app: &App) {
        let Some(pending) = &self.reasoning_pending else {
            return;
        };
        let reply = match pending.rx.try_recv() {
            Ok(reply) => Some(reply),
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => None,
        };
        let Some(pending) = self.reasoning_pending.take() else {
            return;
        };
        app.cancel_timer(pending.timer);
        if !self.menu.waiting_for_reasoning()
            || self.running.is_some()
            || self.host.route.as_ref() != Some(&pending.route)
        {
            return;
        }
        match reply {
            Some(ReasoningReply::Options(Ok(options))) => {
                let selected = self.reasoning.selected(&pending.route);
                if !options.contains(&selected)
                    || !options
                        .iter()
                        .any(|choice| *choice != TuiReasoning::Default)
                {
                    self.reasoning.clear();
                    self.shown_reasoning = None;
                    self.idle_footer();
                }
                self.menu
                    .show_reasoning(app, options, self.reasoning.selected(&pending.route));
            }
            Some(ReasoningReply::Selected(Ok((reasoning, confirmed)))) => {
                self.reasoning = reasoning;
                self.shown_reasoning = Some(confirmed);
                self.idle_footer();
                self.close_menu(app);
            }
            _ => self
                .menu
                .reasoning_information(app, "Could not verify reasoning for this model."),
        }
    }

    fn refresh_follow_up(&self, app: &App) {
        let recoverable = self.host.follow_ups.can_recover();
        let label = self
            .host
            .follow_ups
            .preview()
            .map_or_else(String::new, |(text, status)| {
                let preview: String = text.chars().take(80).collect();
                let preview = preview.replace(['\n', '\t'], " ");
                let hint = if recoverable {
                    " · Alt+Up to edit"
                } else {
                    ""
                };
                format!("↳ {status}: {preview}{hint}")
            });
        self.shell.follow_up.set_text(label);
        self.shell.resize(app.size().0, app.size().1);
    }

    fn queue_draft(&mut self, app: &App) {
        let Some(owner) = self.running.as_ref() else {
            return;
        };
        if owner.cancellation.requested() {
            self.notice(app, "Follow-up unavailable · draft retained");
            return;
        }
        let text = self.shell.draft.text();
        if self.host.follow_ups.enqueue(&owner.route, &text).is_err() {
            self.notice(app, "Could not queue request · draft retained");
            return;
        }
        self.shell.draft.set_text("");
        self.refresh_follow_up(app);
    }

    fn recover_follow_up(&mut self, app: &App) {
        if !self.shell.draft.text().is_empty() {
            self.notice(app, "Clear or submit current draft before editing queue");
            return;
        }
        if let Some((text, uncertain)) = self.host.follow_ups.recover_for_edit() {
            self.shell.draft.set_text(&text);
            self.shell.draft.focus();
            self.refresh_follow_up(app);
            self.notice(
                app,
                if uncertain {
                    "Draft restored · check prior task before resending"
                } else {
                    "Queued request restored to draft"
                },
            );
        }
    }

    fn dispatch_follow_up(state: &Rc<RefCell<Self>>, app: &App) {
        let text = {
            let mut chat = state.borrow_mut();
            if chat.running.is_some() || !chat.host.follow_ups.is_ready() {
                return;
            }
            let route = chat.host.route.clone();
            let text = chat.host.follow_ups.begin_dispatch(route.as_ref());
            chat.refresh_follow_up(app);
            text
        };
        let Some(text) = text else {
            return;
        };
        if !Self::start(state, app, text, false) {
            let mut chat = state.borrow_mut();
            chat.host
                .follow_ups
                .end_unacknowledged(LaunchOutcome::RejectedBeforeAdmission);
            chat.refresh_follow_up(app);
        }
    }

    fn open_command(&mut self, app: &App, command: Command) {
        if command == Command::NewChat {
            if self.running.is_some() {
                self.notice(app, "Finish the current task before starting a new chat");
                return;
            }
            self.slash.close(app);
            self.shell.draft.set_text("");
            self.begin_new_chat(app);
            return;
        }
        if command == Command::Reasoning {
            if self.request_reasoning(app, None) {
                self.slash.close(app);
                self.shell.draft.set_text("");
            }
            return;
        }
        if command == Command::Sessions {
            self.refresh_sessions(app);
        }
        if self.menu.open_command(
            app,
            command,
            self.follow_up,
            FollowUpCapabilities::default(),
            self.running.is_some(),
        ) {
            self.slash.close(app);
            self.shell.draft.set_text("");
        } else {
            self.notice(app, "Command unavailable while working");
        }
    }

    fn submit(state: &Rc<RefCell<Self>>, app: &App) {
        let mut chat = state.borrow_mut();
        let goal = chat.shell.draft.text();
        if goal.trim().is_empty() {
            return;
        }
        if let Some(command) = Command::parse(&goal) {
            chat.open_command(app, command);
            return;
        }
        chat.slash.close(app);
        if chat.running.is_some() {
            chat.queue_draft(app);
            return;
        }
        drop(chat);
        Self::start(state, app, goal, true);
    }

    fn start(state: &Rc<RefCell<Self>>, app: &App, goal: String, clear_draft: bool) -> bool {
        let mut chat = state.borrow_mut();
        if chat.running.is_some() {
            return false;
        }
        let Some(route) = chat.host.route.clone() else {
            chat.idle_footer();
            return false;
        };
        if goal.trim().is_empty() || goal.len() > 4096 || safe_text(&goal) != goal {
            chat.notice(app, "Enter a nonempty, bounded message");
            return false;
        }
        let workspace = chat.host.workspace.clone();
        let access = chat.mode.snapshot();
        let confirmation = if access.effective_permission() == TuiWorkspacePermission::FullAccess {
            let Ok(proof) = chat
                .full_access_session
                .prepare_turn(&workspace, &route, &goal, access)
            else {
                chat.notice(
                    app,
                    "Select Full in Permissions for this session · draft retained",
                );
                return false;
            };
            Some(proof)
        } else {
            None
        };
        let worker_chat = match chat.host.active_chat.clone() {
            Some(active) => active,
            None => match chat.host.workspace.new_chat() {
                Ok(session) => Arc::new(Mutex::new(session)),
                Err(_) => {
                    chat.notice(app, "Could not create a saved chat in this workspace");
                    return false;
                }
            },
        };
        let (session_id, committed_view) = match worker_chat.try_lock() {
            Ok(session) => (
                session.session().id().to_string(),
                session.session().committed_history_view(),
            ),
            Err(_) => {
                chat.notice(app, "Chat session is unavailable");
                return false;
            }
        };
        let reasoning = chat.reasoning.snapshot(&route);
        let (tx, rx) = mpsc::sync_channel(CHANNEL_CAPACITY);
        let cancellation = LocalReadCancellation::default();
        let worker_control = cancellation.clone();
        let worker_workspace = workspace.clone();
        let worker_thread_chat = worker_chat.clone();
        let worker_goal = goal.clone();
        let worker_route = route.clone();
        let worker = thread::Builder::new()
            .name("opentui-host".into())
            .spawn(move || {
                let approve: &mut rejentt::cli::TuiBuildApproval<'_> =
                    &mut |task_id, turn_id, action| {
                        let Some(preview) = workspace_approval_preview(action) else {
                            return Ok(false);
                        };
                        if worker_control.requested() {
                            return Ok(false);
                        }
                        let (response, reply) = mpsc::sync_channel(1);
                        let expires_at = Instant::now() + Duration::from_secs(60);
                        tx.send(Update::Approval {
                            task_id: task_id.to_string(),
                            turn_id: turn_id.to_string(),
                            preview,
                            expires_at,
                            response,
                        })
                        .map_err(|_| ())?;
                        loop {
                            if worker_control.requested() || Instant::now() >= expires_at {
                                return Ok(false);
                            }
                            match reply.recv_timeout(TICK) {
                                Ok(approved) => {
                                    return Ok(approved
                                        && !worker_control.requested()
                                        && Instant::now() < expires_at)
                                }
                                Err(RecvTimeoutError::Timeout) => {}
                                Err(RecvTimeoutError::Disconnected) => return Err(()),
                            }
                        }
                    };
                let ask_user: &mut TuiAgentQuestionPrompt<'_> = &mut |task_id, turn_id, request| {
                    if worker_control.requested() {
                        return AgentQuestionResponse::Cancelled;
                    }
                    let (response, reply) = mpsc::sync_channel(1);
                    if tx
                        .send(Update::Question {
                            task_id: task_id.to_string(),
                            turn_id: turn_id.to_string(),
                            request: request.clone(),
                            response,
                        })
                        .is_err()
                    {
                        return AgentQuestionResponse::Cancelled;
                    }
                    loop {
                        if worker_control.requested() {
                            return AgentQuestionResponse::Cancelled;
                        }
                        match reply.recv_timeout(TICK) {
                            Ok(answer) => return answer,
                            Err(RecvTimeoutError::Timeout) => {}
                            Err(RecvTimeoutError::Disconnected) => {
                                return AgentQuestionResponse::Cancelled
                            }
                        }
                    }
                };
                let result = worker_thread_chat
                    .lock()
                    .map_err(|_| io::Error::other("chat session lock unavailable"))
                    .and_then(|mut session| {
                        run_retained_tui_streaming_message_events_with_question(
                            &worker_workspace,
                            &mut session,
                            &worker_route,
                            &worker_goal,
                            access,
                            reasoning,
                            &worker_control,
                            Some(approve),
                            Some(ask_user),
                            confirmation,
                            &mut |event| {
                                tx.send(Update::event(event, Instant::now()))
                                    .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
                            },
                        )
                        .map(|turn| TuiTurnResult {
                            turn: turn.turn,
                            save_failed: turn.save_error.is_some(),
                        })
                    });
                let _ = tx.send(Update::Finished(result));
            });
        let Ok(worker) = worker else {
            chat.notice(app, "Could not start task worker");
            return false;
        };
        chat.host.active_chat = Some(worker_chat);
        chat.return_to_tail();
        chat.archive = Some(ActiveArchive::new(committed_view));
        let time = chat.shell.message_clock.capture(app);
        let prompt = crate::RejenttDark::submitted_prompt(app, &goal, time.as_ref());
        // Keep the submitted text visible in history even if setup fails.
        if let Some(home) = chat.home.take() {
            home.dismiss();
        }
        chat.shell.transcript.add(&prompt);
        if clear_draft {
            chat.shell.draft.set_text("");
        }
        chat.title.set(app, TitleMode::Working);
        chat.shell.set_tokens(None);
        chat.shell.status.start_loading(app);
        chat.shell.resize(app.size().0, app.size().1);
        chat.running = Some(Running {
            route,
            rx,
            cancellation,
            worker,
            pending_finish: None,
            prompt,
            prompt_time: time,
            submitted: Some(goal),
            projection: Projection {
                session: Some(session_id),
                ..Default::default()
            },
            assistant: None,
            activity_slot: None,
            activity_slot_index: None,
            assistant_visible: false,
            assistant_blocked: false,
            assistant_decision: None,
            started: None,
            elapsed_success: None,
        });
        let tick = state.clone();
        chat.timer = Some(app.set_interval(TICK, move |cx| {
            tick.borrow_mut().drain(cx.app());
            Self::dispatch_follow_up(&tick, cx.app());
        }));
        true
    }

    fn cancel(&mut self, app: &App) {
        self.host.follow_ups.hold();
        self.refresh_follow_up(app);
        let before_start = if let Some(running) = &self.running {
            if running.projection.terminal.is_some() || running.pending_finish.is_some() {
                return;
            }
            running.cancellation.request();
            running.started.is_none()
        } else {
            return;
        };
        if self.question.is_some() {
            self.complete_question(app, AgentQuestionResponse::Cancelled);
        }
        self.shell.status.start(app);
        self.shell.status.update(app, "Cancelling", false);
        let prefix = if before_start {
            "Cancellation requested… · "
        } else {
            ""
        };
        self.shell.status.notice(
            app,
            crate::RejenttDark::shortcut(prefix, "Ctrl+C", " to exit"),
        );
        self.shell.resize(app.size().0, app.size().1);
    }

    fn drain(&mut self, app: &App) {
        if self
            .approval
            .as_ref()
            .is_some_and(|(deadline, _)| Instant::now() >= *deadline)
        {
            self.close_menu(app);
        }
        for _ in 0..EVENTS_PER_TICK {
            let Some(running) = &mut self.running else {
                return;
            };
            // Reserve space for one wire frame before receiving it. A full
            // native paint queue backpressures the sync channel instead of
            // losing an accepted delta or marking the rest of the answer bad.
            if running.pending_finish.is_some()
                || running
                    .assistant
                    .as_ref()
                    .is_some_and(|m| !m.can_buffer(rejentt::streaming::MAX_FRONTEND_DELTA_BYTES))
            {
                break;
            }
            match running.rx.try_recv() {
                Ok(Update::Event(envelope, received_at)) => {
                    if !matches!(envelope.version, 1 | 2)
                        || envelope.sequence <= running.projection.last_sequence
                    {
                        continue;
                    }
                    running.projection.last_sequence = envelope.sequence;
                    if let StreamEvent::TurnStarted { task_id, turn_id } = &envelope.event {
                        let continues_task = running.projection.terminal.is_none()
                            && running.projection.task.as_ref() == Some(task_id)
                            && running
                                .projection
                                .turn
                                .as_ref()
                                .is_some_and(|previous| previous != turn_id);
                        if continues_task {
                            if let Some(mut prior) = running.assistant.take() {
                                let _ = prior.interrupt();
                            }
                            let calls =
                                running
                                    .activity_slot
                                    .as_ref()
                                    .map_or_else(Vec::new, |slot| {
                                        mount_presentations(
                                            app,
                                            slot,
                                            &mut running.projection,
                                            &mut self.history,
                                        )
                                    });
                            if !calls.is_empty() {
                                retain_tool_details(app, &mut self.tool_calls, calls);
                                set_idle_footer(
                                    &self.shell,
                                    &self.host,
                                    self.shown_reasoning,
                                    self.tool_calls
                                        .iter()
                                        .any(crate::tool_call::ToolCall::has_details),
                                    false,
                                );
                                self.shell.resize(app.size().0, app.size().1);
                            }
                        }
                    }
                    if !running.projection.accept(&envelope.event) {
                        continue;
                    }
                    ensure_activity_slot(
                        app,
                        &self.shell.transcript,
                        &mut running.activity_slot,
                        running.activity_slot_index,
                        &running.projection,
                    );
                    if matches!(
                        envelope.event,
                        StreamEvent::TaskToolProgress { .. }
                            | StreamEvent::TaskToolOutput { .. }
                            | StreamEvent::TaskToolDetailPart { .. }
                            | StreamEvent::PublicReasoningSummaryDelta { .. }
                    ) {
                        if running.activity_slot.is_none()
                            && !live_rows::can_mount_first(&envelope.event)
                        {
                            continue;
                        }
                        let slot = running.activity_slot.get_or_insert_with(|| {
                            mount_activity_slot(
                                app,
                                &self.shell.transcript,
                                running
                                    .activity_slot_index
                                    .unwrap_or_else(|| self.shell.transcript.children().len()),
                            )
                        });
                        running
                            .projection
                            .live
                            .apply_at(app, slot, &envelope.event, received_at);
                        if !running.projection.details_advertised
                            && running.projection.live.has_details()
                        {
                            running.projection.details_advertised = true;
                            set_idle_footer(
                                &self.shell,
                                &self.host,
                                self.shown_reasoning,
                                true,
                                false,
                            );
                        }
                        continue;
                    }
                    match envelope.event {
                        StreamEvent::TurnStarted { .. } => {
                            if let Some(mut prior) = running.assistant.take() {
                                let _ = prior.interrupt();
                            }
                            running.assistant_visible = false;
                            running.assistant_blocked = false;
                            running.assistant_decision = None;
                            running.activity_slot = None;
                            running.activity_slot_index =
                                Some(self.shell.transcript.children().len());
                            running.submitted.take();
                            self.host.follow_ups.acknowledge_start();
                            let follow_up = self.host.follow_ups.preview();
                            if follow_up.is_none() {
                                self.shell.follow_up.set_text("");
                            }
                            self.shell.set_tokens(None);
                            running.started.get_or_insert(received_at);
                            running.elapsed_success = None;
                            self.shell.status.start(app);
                            if running.cancellation.requested() {
                                self.shell.status.update(app, "Cancelling", false);
                                self.shell.status.notice(
                                    app,
                                    crate::RejenttDark::shortcut("", "Ctrl+C", " to exit"),
                                );
                            } else {
                                self.notice(app, "Usage unavailable");
                            }
                            self.shell.resize(app.size().0, app.size().1);
                        }
                        StreamEvent::TaskPhaseChanged {
                            phase, decision, ..
                        } => {
                            if running.cancellation.requested() {
                                continue;
                            }
                            self.shell
                                .set_tokens(running.projection.token_label.as_deref());
                            // A subsequent decision is not a continuation of an
                            // earlier completion preview. Preserve its prefix as
                            // interrupted history, not as the canonical reply.
                            if matches!(&phase, TaskPhase::SelectingAction)
                                && running
                                    .assistant_decision
                                    .is_some_and(|prior| prior < decision)
                            {
                                if let Some(mut prior) = running.assistant.take() {
                                    let _ = prior.interrupt();
                                }
                                running.assistant_decision = None;
                                running.assistant_visible = false;
                                running.assistant_blocked = false;
                                self.shell.status.start(app);
                                self.shell.resize(app.size().0, app.size().1);
                            }
                            if !running.assistant_visible {
                                self.shell.status.update(app, phase_label(&phase), true);
                            }
                        }
                        StreamEvent::AssistantTextDelta { text, decision, .. } => {
                            if running.cancellation.requested() || running.assistant_blocked {
                                continue;
                            }
                            if text.len() > rejentt::streaming::MAX_FRONTEND_DELTA_BYTES
                                || safe_text(&text) != text
                                || running
                                    .assistant_decision
                                    .is_some_and(|prior| prior != decision)
                            {
                                // Preserve only the contiguous accepted prefix; an
                                // authoritative final reply may still replace it.
                                running.assistant_blocked = true;
                                continue;
                            }
                            running.assistant_decision = Some(decision);
                            let message = running.assistant.get_or_insert_with(|| {
                                let time = self.shell.message_clock.capture(app);
                                AssistantMessage::mount_timed(
                                    app,
                                    &self.shell.transcript,
                                    MAX_REPLY_BYTES,
                                    time.as_ref(),
                                )
                            });
                            // The receive loop reserves one frame before consuming it.
                            running.assistant_blocked = message.append(&text).is_err();
                        }
                        StreamEvent::TaskActivityRecorded { .. } => {}
                        StreamEvent::TaskProcessSettled { ref run_id, .. } => {
                            if let Some((summary, true)) =
                                running.projection.process_settlements.last()
                            {
                                running.projection.live.settle(app, run_id, *summary);
                            }
                        }
                        StreamEvent::TaskOutcome {
                            turn_id, outcome, ..
                        } => {
                            if let Some(slot) = running.activity_slot.as_ref() {
                                retain_tool_details(
                                    app,
                                    &mut self.tool_calls,
                                    mount_presentations(
                                        app,
                                        slot,
                                        &mut running.projection,
                                        &mut self.history,
                                    ),
                                );
                            }
                            self.shell
                                .set_tokens(running.projection.token_label.as_deref());
                            if outcome == TaskInvocationOutcome::Succeeded
                                && running.projection.turn.as_ref() == Some(&turn_id)
                            {
                                running.elapsed_success = running
                                    .started
                                    .and_then(|start| received_at.checked_duration_since(start));
                            }
                            self.idle_footer();
                            self.shell.status.stop(app);
                            self.shell.resize(app.size().0, app.size().1);
                        }
                        StreamEvent::TaskUsageProgress { .. }
                        | StreamEvent::TaskUsageSnapshot { .. } => {
                            self.shell
                                .set_tokens(running.projection.token_label.as_deref());
                            if !running.cancellation.requested() {
                                let notice =
                                    running.projection.usage.clone().unwrap_or_else(|| {
                                        if running.projection.token_label.is_none() {
                                            "Usage unavailable".into()
                                        } else {
                                            String::new()
                                        }
                                    });
                                self.notice(app, notice);
                            }
                        }
                        _ => {
                            self.shell
                                .set_tokens(running.projection.token_label.as_deref());
                            if !running.cancellation.requested() {
                                let usage = if running.projection.token_label.is_some() {
                                    ""
                                } else {
                                    "Usage unavailable"
                                };
                                self.notice(app, usage);
                            }
                        }
                    }
                }
                Ok(Update::Approval {
                    task_id,
                    turn_id,
                    preview,
                    expires_at,
                    response,
                }) => {
                    let valid = running.projection.task.as_ref() == Some(&task_id)
                        && running.projection.turn.as_ref() == Some(&turn_id)
                        && !running.cancellation.requested()
                        && Instant::now() < expires_at
                        && self.approval.is_none()
                        && !self.menu.is_open();
                    if valid && self.menu.open_build_approval(app, &preview) {
                        self.slash.close(app);
                        self.approval = Some((expires_at, response));
                    } else {
                        let _ = response.try_send(false);
                    }
                }
                Ok(Update::Question {
                    task_id,
                    turn_id,
                    request,
                    response,
                }) => {
                    let valid = running.projection.task.as_ref() == Some(&task_id)
                        && running.projection.turn.as_ref() == Some(&turn_id)
                        && !running.cancellation.requested()
                        && self.question.is_none()
                        && self.approval.is_none();
                    if valid && self.menu.open_question(app, &request) {
                        self.slash.close(app);
                        self.question = Some(response);
                    } else {
                        let result = if running.cancellation.requested() {
                            AgentQuestionResponse::Cancelled
                        } else {
                            AgentQuestionResponse::Unavailable
                        };
                        let _ = response.try_send(result);
                    }
                }
                Ok(Update::Finished(result)) => {
                    // Keep an already accepted burst on the same native
                    // pacing path instead of jumping immediately to the final
                    // response when the transport finishes in one UI tick.
                    running.pending_finish = Some(result);
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.finish(app, None);
                    return;
                }
            }
        }
        if let Some(running) = self.running.as_mut() {
            if !running.cancellation.requested() && running.projection.terminal.is_none() {
                running.projection.live.refresh_elapsed(app, Instant::now());
            }
            if let Some(message) = running.assistant.as_mut() {
                if message.has_pending()
                    && message.paint_tick() == Ok(true)
                    && !running.assistant_visible
                {
                    running.assistant_visible = true;
                    if !running.cancellation.requested() {
                        // Keep the indicator until transcript output actually paints.
                        self.shell.status.stop(app);
                        self.shell.resize(app.size().0, app.size().1);
                    }
                }
            }
        }
        let finished = self.running.as_mut().and_then(|running| {
            if running.assistant_blocked
                || running
                    .assistant
                    .as_ref()
                    .is_none_or(|message| !message.has_pending())
            {
                running.pending_finish.take()
            } else {
                None
            }
        });
        if let Some(result) = finished {
            self.finish(app, Some(result));
        }
    }

    fn finish(&mut self, app: &App, result: Option<io::Result<TuiTurnResult>>) {
        if self.question.is_some() {
            self.complete_question(app, AgentQuestionResponse::Cancelled);
        }
        if self.approval.is_some() {
            self.close_menu(app);
        }
        let Some(running) = self.running.take() else {
            return;
        };
        if let Some(timer) = self.timer.take() {
            app.cancel_timer(timer);
        }
        self.shell.status.stop(app);
        self.shell.resize(app.size().0, app.size().1);
        let cancelled = running.cancellation.requested();
        let was_bound = running.cancellation.task_was_bound();
        let launched_follow_up = self.host.follow_ups.is_launching();
        self.menu.refresh_commands(app, false);
        if self.slash.is_open() {
            self.slash.refresh(app, &self.shell.draft.text(), false);
        }
        let mut assistant = running.assistant;
        let mut projection = running.projection;
        // An interrupted owner stream does not imply a tool result. Preserve
        // the last observed state and retain details within the usual bound.
        self.history.remember(&projection);
        retain_tool_details(app, &mut self.tool_calls, projection.live.take_calls(app));
        let prompt_id = running.prompt.id();
        let submitted = running.submitted;
        drop(running.rx);
        let joined = running.worker.join().is_ok();
        self.refresh_sessions(app);
        let reported_turn = result
            .as_ref()
            .and_then(|result| result.as_ref().ok())
            .map(|result| &result.turn);
        let delivery_incomplete =
            reported_turn.is_some_and(|turn| turn.event_delivery_error.is_some());
        // A missing UI event alone is not evidence of rejection, nor is a lost worker.
        let rejected_before_start = joined
            && result.is_some()
            && !delivery_incomplete
            && reported_turn.is_none_or(|turn| turn.final_message.is_none())
            && projection.task.is_none()
            && !was_bound;
        let mut label = "Task result unavailable";
        let mut paused = false;
        let mut verified_reply = false;
        let connection_changed = joined
            && result.as_ref().is_some_and(|result| {
                result
                    .as_ref()
                    .err()
                    .and_then(io::Error::get_ref)
                    .is_some_and(|error| {
                        error.is::<rejentt::frontend::session_model::SessionConnectionChanged>()
                    })
            });
        if connection_changed {
            self.close_archive();
            self.history.revoke_details();
        }
        let cleanup_pending = joined
            && result.as_ref().is_some_and(|result| {
                result
                    .as_ref()
                    .err()
                    .and_then(io::Error::get_ref)
                    .is_some_and(|error| error.is::<ChatProcessCleanupPending>())
            });
        let save_failed = result
            .as_ref()
            .and_then(|result| result.as_ref().ok())
            .is_some_and(|result| result.save_failed);
        if let (true, Some(Ok(result))) = (joined, result) {
            let outcome = terminal_outcome(&projection, &result.turn);
            match (outcome, result.turn.exit_code) {
                (Some(TaskInvocationOutcome::Succeeded), 0) => {
                    if let Some(reply) = result.turn.final_message.filter(|reply| {
                        reply_matches(&projection, reply, delivery_incomplete)
                            && !reply.text.trim().is_empty()
                    }) {
                        if projection.turn.as_deref() != Some(reply.turn_id.to_string().as_str()) {
                            if let Some(mut prior) = assistant.take() {
                                let _ = prior.interrupt();
                            }
                        }
                        let time = self.shell.message_clock.capture(app);
                        let message = assistant.get_or_insert_with(|| {
                            AssistantMessage::mount_timed(
                                app,
                                &self.shell.transcript,
                                MAX_REPLY_BYTES,
                                time.as_ref(),
                            )
                        });
                        label = if message.complete(&reply.text).is_ok() {
                            assistant.take();
                            verified_reply = projection.turn.as_deref()
                                == Some(reply.turn_id.to_string().as_str());
                            if !delivery_incomplete {
                                if let Some(elapsed) = running.elapsed_success {
                                    add_worked_line(app, &self.shell.transcript, elapsed);
                                }
                            }
                            if reply.truncated {
                                "Completed · Reply truncated at host delivery limit"
                            } else {
                                ""
                            }
                        } else {
                            "Reply could not be displayed"
                        };
                    } else {
                        label = "Completed without a displayable reply";
                    }
                }
                (Some(TaskInvocationOutcome::Cancelled), 130) => label = "Cancelled",
                (Some(TaskInvocationOutcome::Paused), 0) => {
                    paused = true;
                    label = "Paused";
                }
                (Some(TaskInvocationOutcome::Failed), _) => label = "Failed",
                _ => {}
            }
        }
        if let Some(mut partial) = assistant {
            let _ = partial.interrupt();
        }
        if launched_follow_up {
            self.host
                .follow_ups
                .end_unacknowledged(if rejected_before_start {
                    LaunchOutcome::RejectedBeforeAdmission
                } else {
                    LaunchOutcome::AdmissionUnknown
                });
        } else {
            self.host
                .follow_ups
                .finish_parent(verified_reply && !cancelled && !delivery_incomplete);
        }
        self.refresh_follow_up(app);
        if rejected_before_start {
            if let Some(goal) = submitted {
                if let Some(time) = running.prompt_time {
                    time.detach();
                }
                if launched_follow_up {
                    // The queue owns recovery for this text; do not leave a
                    // duplicate in history or overwrite the current draft.
                    running.prompt.detach();
                    label = if connection_changed {
                        "Connection changed · reselect in /model"
                    } else if cleanup_pending {
                        "Queued request not started · process cleanup unresolved"
                    } else {
                        "Queued request not started · check model connection"
                    };
                } else if self.shell.draft.text().is_empty() {
                    running.prompt.detach();
                    self.shell.draft.set_text(&goal);
                    label = if connection_changed {
                        "Connection changed · reselect in /model · draft restored"
                    } else if cleanup_pending {
                        "Task not started · process cleanup unresolved · draft restored"
                    } else {
                        "Task not started · check model connection · draft restored"
                    };
                } else {
                    // Preserve recovery without allowing repeated rejections
                    // to bypass the history bound using provisional widgets.
                    if let Some(previous) = self.last_unstarted_prompt.replace(running.prompt) {
                        previous.detach();
                    }
                    label = if connection_changed {
                        "Connection changed · reselect in /model · submitted text in history"
                    } else if cleanup_pending {
                        "Task not started · process cleanup unresolved · submitted text in history"
                    } else {
                        "Task not started · check model connection · submitted text in history"
                    };
                }
            }
        }
        let mut archive_valid = !self.shell.archive_selected.get();
        if let Some(session) = self
            .host
            .active_chat
            .as_ref()
            .and_then(|chat| chat.try_lock().ok())
        {
            if !rejected_before_start {
                self.history
                    .settle(app, &self.shell.transcript, prompt_id, session.session());
                self.tool_calls
                    .retain(|call| call.belongs_to(&self.shell.transcript));
            }
            if self.shell.archive_selected.get() {
                archive_valid = self.archive.as_mut().is_some_and(|archive| {
                    archive.settle(session.session().committed_history_view(), &self.history)
                });
            }
        }
        if !archive_valid {
            self.close_archive();
            self.history.revoke_details();
        }
        if !self.shell.archive_selected.get() {
            self.archive = None;
        }
        self.idle_footer();
        let mut summary = label.to_owned();
        if save_failed {
            if summary.is_empty() {
                summary.push_str("Completed · chat history save failed");
            } else {
                summary.push_str(" · chat history save failed");
            }
        }
        if delivery_incomplete {
            if !summary.is_empty() {
                summary.push_str(" · ");
            }
            summary.push_str("Live updates interrupted");
        }
        self.title.set(
            app,
            if paused {
                TitleMode::Paused
            } else {
                TitleMode::Idle
            },
        );
        self.notice(app, summary);
    }

    // App::run consumes the handle and tears down all native widgets,
    // timers and callbacks before returning. Only clean up the host here;
    // never access the closed native scene after terminal restoration.
    pub(crate) fn shutdown(&mut self) {
        self.timer.take();
        self.reasoning_pending.take();
        let worker_settled = if let Some(running) = self.running.take() {
            running.cancellation.request();
            // Release blocked sends, then bound the wait on exit. A stalled
            // network request may remain in flight until process exit; the
            // task flag prevents dispatch of a late model action. Never claim
            // that it already stopped.
            drop(running.rx);
            finish_worker_on_exit(running.worker)
        } else {
            true
        };
        if worker_settled {
            if let Some(active) = self.host.active_chat.as_ref() {
                if let Ok(mut active) = active.try_lock() {
                    let _ = active.recover_after_host_failure();
                }
            }
        }
    }
}

fn cleanup_pending_after_close(
    settled: impl IntoIterator<Item = (bool, bool)>,
    core_marker_pending: bool,
) -> bool {
    core_marker_pending
        || settled
            .into_iter()
            .any(|(cleanup_confirmed, recovery_hold)| !cleanup_confirmed || recovery_hold)
}

fn new_chat_status(settled: usize, cleanup_pending: bool) -> &'static str {
    if cleanup_pending {
        "New chat · previous process cleanup is unresolved"
    } else if settled == 0 {
        "New chat · send a message to begin"
    } else {
        "New chat · background activity settled before switching"
    }
}

fn resumed_chat_status(settled: usize, cleanup_pending: bool) -> &'static str {
    if cleanup_pending {
        "Resumed saved chat · process cleanup remains unresolved"
    } else if settled == 0 {
        "Resumed saved chat"
    } else {
        "Resumed chat · background activity settled before switching"
    }
}

fn resume_cleanup_pending(target_chat_pending: bool, previous_chat_pending: bool) -> bool {
    target_chat_pending || previous_chat_pending
}

#[cfg(test)]
mod cleanup_pending_after_close_tests {
    use super::{
        cleanup_pending_after_close, new_chat_status, resume_cleanup_pending, resumed_chat_status,
    };

    #[test]
    fn close_reports_unconfirmed_cleanup_from_results_or_core_marker() {
        assert!(!cleanup_pending_after_close([], false));
        assert!(!cleanup_pending_after_close([(true, false)], false));
        assert!(cleanup_pending_after_close([(false, false)], false));
        assert!(cleanup_pending_after_close([(true, true)], false));
        assert!(cleanup_pending_after_close(
            [(true, false), (false, false)],
            false
        ));
        assert!(cleanup_pending_after_close([], true));
    }

    #[test]
    fn unresolved_cleanup_takes_precedence_over_a_settled_process_count() {
        assert_eq!(
            new_chat_status(2, true),
            "New chat · previous process cleanup is unresolved"
        );
        assert_eq!(
            resumed_chat_status(2, true),
            "Resumed saved chat · process cleanup remains unresolved"
        );
        assert_eq!(resumed_chat_status(0, false), "Resumed saved chat");
        assert!(resume_cleanup_pending(true, false));
        assert!(resume_cleanup_pending(false, true));
        assert!(!resume_cleanup_pending(false, false));
    }
}

fn finish_worker_on_exit(worker: JoinHandle<()>) -> bool {
    let deadline = Instant::now() + SHUTDOWN_GRACE;
    while !worker.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    if worker.is_finished() {
        let _ = worker.join();
        true
    } else {
        // Dropping the handle detaches the stalled worker only while the
        // executable exits. No further invocation can be started here.
        false
    }
}

fn add_worked_line(app: &App, transcript: &ScrollBox, elapsed: Duration) {
    let note = Text::new(app, format!("Worked for {:.1}s", elapsed.as_secs_f64()))
        .fg(crate::RejenttDark::SECONDARY)
        .height(1)
        .truncate(true)
        .shrink(0.0)
        .margin_edge(Edge::Top, 1);
    crate::transcript_layout::align_message(app, &note);
    transcript.add(&note);
}

fn has_interrupted_work(session: &TaskSession) -> bool {
    session.list_tasks().last().is_some_and(|task| {
        task.state() == TaskState::Running
            || task
                .turns()
                .iter()
                .any(|turn| matches!(turn.state(), TurnState::Pending | TurnState::Running))
    })
}

fn add_history_note(app: &App, transcript: &ScrollBox, text: &str) {
    let note = Text::new(app, text)
        .fg(app.theme().muted)
        .height(1)
        .truncate(true)
        .shrink(0.0)
        .margin_edge(Edge::Top, 1);
    crate::transcript_layout::align_message(app, &note);
    transcript.add(&note);
}

// The same in-process invocation returns a canonical reply independently of
// notifications. A known delivery failure can explain a missing terminal
// event, but never overrides a contradictory observed terminal outcome.
fn terminal_outcome(
    projection: &Projection,
    result: &TuiMessageTurn,
) -> Option<TaskInvocationOutcome> {
    if let Some((_, outcome)) = &projection.terminal {
        return Some(*outcome);
    }
    result.event_delivery_error.as_ref()?;
    match result.exit_code {
        0 if result.final_message.is_some() => Some(TaskInvocationOutcome::Succeeded),
        130 => Some(TaskInvocationOutcome::Cancelled),
        1 => Some(TaskInvocationOutcome::Failed),
        _ => None,
    }
}

fn reply_matches(
    projection: &Projection,
    reply: &rejentt::cli::TuiFinalMessage,
    delivery_incomplete: bool,
) -> bool {
    let task = reply.task_id.to_string();
    let turn = reply.turn_id.to_string();
    if projection
        .task
        .as_ref()
        .is_some_and(|observed| observed != &task)
    {
        return false;
    }
    match &projection.terminal {
        Some((observed, _)) => projection.task.is_some() && observed == &turn,
        // The host may have continued into a turn whose start was not
        // delivered. The invocation result remains the authoritative reply.
        None => delivery_incomplete,
    }
}

fn displayable_char(ch: char) -> bool {
    (!ch.is_control() || matches!(ch, '\n' | '\t'))
        && !matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn safe_text(text: &str) -> String {
    text.chars().filter(|ch| displayable_char(*ch)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentui::testing::TestApp;

    #[test]
    fn projection_rejects_stale_mismatched_and_duplicate_activity_events() {
        use rejentt::task_lifecycle::TaskActivityKind;

        let mut projection = Projection::default();
        assert!(projection.accept(&StreamEvent::TurnStarted {
            task_id: "task".into(),
            turn_id: "turn".into(),
        }));
        let activity = |turn_id: &str, activity_position: u64| StreamEvent::TaskActivityRecorded {
            task_id: "task".into(),
            turn_id: turn_id.into(),
            activity_position,
            kind: TaskActivityKind::FileRead,
            invocation_id: None,
            tool_call_id: None,
        };
        assert!(!projection.accept(&activity("old-turn", 1)));
        assert!(projection.accept(&activity("turn", 1)));
        assert!(!projection.accept(&activity("turn", 1)));
        assert!(!projection.accept(&StreamEvent::TaskProcessSettled {
            task_id: "task".into(),
            turn_id: "turn".into(),
            run_id: "not-a-run-id".into(),
            profile: rejentt::ProcessExecutionProfile::OfflineReadOnlyExecV1,
            outcome: rejentt::ProcessOutcome::Exited(0),
            cleanup_confirmed: true,
            recovery_hold: false,
            retained_output_bytes: 0,
            truncated: false,
        }));

        let process = StreamEvent::TaskProcessSettled {
            task_id: "task".into(),
            turn_id: "turn".into(),
            run_id: "00000000-0000-4000-8000-000000000001".into(),
            profile: rejentt::ProcessExecutionProfile::OfflineReadOnlyExecV1,
            outcome: rejentt::ProcessOutcome::Exited(0),
            cleanup_confirmed: true,
            recovery_hold: false,
            retained_output_bytes: 0,
            truncated: false,
        };
        assert!(projection.accept(&process));
        assert!(!projection.accept(&process));
        assert_eq!(projection.process_settlements.len(), 1);
    }

    #[test]
    fn settlement_pairing_suppresses_only_its_profile_specific_activity_categories() {
        use rejentt::task_lifecycle::TaskActivityKind;

        let mut projection = Projection::default();
        assert!(projection.accept(&StreamEvent::TurnStarted {
            task_id: "task".into(),
            turn_id: "turn".into(),
        }));
        assert!(projection.accept(&StreamEvent::TaskProcessSettled {
            task_id: "task".into(),
            turn_id: "turn".into(),
            run_id: "00000000-0000-4000-8000-000000000001".into(),
            profile: rejentt::ProcessExecutionProfile::OfflineCargoTest,
            outcome: rejentt::ProcessOutcome::Exited(0),
            cleanup_confirmed: true,
            recovery_hold: false,
            retained_output_bytes: 0,
            truncated: false,
        }));
        for (activity_position, kind) in [
            (1, TaskActivityKind::ProcessFinished),
            (2, TaskActivityKind::ProcessFinished),
            (3, TaskActivityKind::OfflineCargoTestFinished),
        ] {
            assert!(projection.accept(&StreamEvent::TaskActivityRecorded {
                task_id: "task".into(),
                turn_id: "turn".into(),
                activity_position,
                kind,
                invocation_id: None,
                tool_call_id: None,
            }));
        }

        let (activities, processes) = projection.take_presentations();
        assert_eq!(activities, vec![TaskActivityKind::ProcessFinished]);
        assert_eq!(processes.len(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn windows_runtime_workspace_uses_captured_identity() {
        let workspace = tempfile::tempdir().unwrap();
        LocalReadWorkspace::capture(workspace.path()).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn test_chat(rows: u16) -> (TestApp, Rc<RefCell<Chat>>) {
        let app = TestApp::new(80, rows);
        let workspace = std::env::current_dir().unwrap();
        let shell = Shell::mount(&app, &workspace, None);
        let chat = Chat::install(
            &app,
            shell.clone(),
            Host {
                workspace: LocalReadWorkspace::capture(&workspace).unwrap(),
                route: None,
                follow_ups: SessionFollowUpQueue::default(),
                active_chat: None,
                recent_sessions: Vec::new(),
                session_list_available: true,
                skipped_sessions: 0,
            },
        );
        if let Some(home) = chat.borrow_mut().home.take() {
            home.dismiss();
        }
        let resize_chat = chat.clone();
        app.on_resize(move |cx, cols, rows| {
            shell.resize(cols, rows);
            resize_chat.borrow().resize_menu(cx.app(), cols, rows);
        });
        app.render();
        (app, chat)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn restored_history_renders_core_messages_and_hides_failure_diagnostics() {
        let workspace = tempfile::tempdir().unwrap();
        let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
        let successful = session.create_task("Summarize the workspace").id();
        let successful_task = session.get_task_mut(successful).unwrap();
        successful_task.transition(TaskState::Running).unwrap();
        let successful_turn = successful_task.create_turn().unwrap();
        successful_task
            .transition_turn(successful_turn, TurnState::Running)
            .unwrap();
        session
            .complete_turn(
                successful,
                successful_turn,
                TurnOutcome::Success {
                    result: "The workspace contains two modules.".into(),
                },
            )
            .unwrap();
        session
            .get_task_mut(successful)
            .unwrap()
            .transition(TaskState::Succeeded)
            .unwrap();

        let failed = session.create_task("Check the config").id();
        let failed_task = session.get_task_mut(failed).unwrap();
        failed_task.transition(TaskState::Running).unwrap();
        let failed_turn = failed_task.create_turn().unwrap();
        failed_task
            .transition_turn(failed_turn, TurnState::Running)
            .unwrap();
        session
            .complete_turn(
                failed,
                failed_turn,
                TurnOutcome::Failure {
                    detail: "private /home/path diagnostic".into(),
                },
            )
            .unwrap();

        let app = TestApp::new(72, 20);
        let shell = Shell::mount(&app, workspace.path(), None);
        let mut tool_calls = VecDeque::new();
        HistoryWindow::restore(&app, &shell.transcript, &mut tool_calls, &session);
        let frame = app.render().text();
        assert!(frame.contains("Summarize the workspace"), "{frame}");
        assert!(
            frame.contains("The workspace contains two modules."),
            "{frame}"
        );
        assert!(frame.contains("Check the config"), "{frame}");
        assert!(frame.contains("Turn failed"), "{frame}");
        assert!(!frame.contains("private /home/path diagnostic"), "{frame}");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn keyboard_pages_restored_workspace_chat_and_keeps_composer_draft() {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        // Run the actual host/session open path without changing the process
        // environment under another parallel test or touching personal chats.
        if std::env::var_os("REJENTT_TEST_NATIVE_HISTORY_HOME").is_none() {
            let tmp = tempfile::tempdir().unwrap();
            let workspace = tmp.path().join("work");
            let home = tmp.path().join("home");
            std::fs::create_dir(&workspace).unwrap();
            std::fs::create_dir(&home).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "runtime_chat::tests::keyboard_pages_restored_workspace_chat_and_keeps_composer_draft", "--nocapture"])
                .current_dir(workspace)
                .env("REJENTT_TEST_NATIVE_HISTORY_HOME", &home)
                .env("HOME", &home)
                .env("XDG_CONFIG_HOME", home.join(".config"))
                .status().unwrap();
            assert!(status.success());
            return;
        }
        let workspace = std::env::current_dir().unwrap();
        // Host creates its private directory with normal ownership/permissions.
        drop(ChatSession::new(&workspace).unwrap());
        let mut session = TaskSession::new_in_workspace(&workspace).unwrap();
        for i in 0..72 {
            let task = session.create_task(format!("history-message-{i:02}"));
            task.transition(TaskState::Running).unwrap();
            let turn = task.create_turn().unwrap();
            task.transition_turn(turn, TurnState::Running).unwrap();
            task.complete_turn(
                turn,
                TurnOutcome::Success {
                    result: format!("answer-{i:02}"),
                },
            )
            .unwrap();
            task.transition(TaskState::Succeeded).unwrap();
        }
        let id = session.id().to_string();
        let path = std::path::PathBuf::from(std::env::var_os("XDG_CONFIG_HOME").unwrap())
            .join("rejentt/sessions")
            .join(format!("{id}.json"));
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .write_all(&session.export_checkpoint().unwrap())
            .unwrap();
        let (app, chat) = test_chat(20);
        chat.borrow_mut().resume_session(&app, &id);
        app.type_text("unfinished draft");
        let transcript = chat.borrow().shell.transcript.clone();
        transcript.scroll_to_bottom();
        let tail = app.render().text();
        assert!(tail.contains("answer-71"), "{tail}");
        for _ in 0..5 {
            app.press("ctrl+pageup");
            app.render();
        }
        transcript.scroll_to(0.0, 0.0);
        let oldest = app.render().text();
        assert!(oldest.contains("history-message-00"), "{oldest}");
        assert!(oldest.contains("unfinished draft"), "{oldest}");
        app.resize(72, 24);
        for _ in 0..7 {
            app.press("ctrl+pagedown");
            app.render();
        }
        transcript.scroll_to_bottom();
        let latest = app.render().text();
        assert!(
            latest.contains("answer-71") && !latest.contains("history-message-00"),
            "{latest}"
        );
        assert_eq!(chat.borrow().shell.draft.text(), "unfinished draft");
        // Normal scroll keys traverse adjacent native windows without a
        // manual page switch. Long histories stay bounded at three tiles.
        for _ in 0..100 {
            app.press("pageup");
            app.render();
        }
        let oldest = app.render().text();
        assert!(oldest.contains("history-message-00"), "{oldest}");
        assert!(chat.borrow().history.tile_count() <= 3);
        app.resize(64, 18);
        for _ in 0..160 {
            app.press("pagedown");
            app.render();
        }
        let tail = app.render().text();
        assert!(tail.contains("answer-71"), "{tail}");
        assert!(chat.borrow().history.tile_count() <= 3);
        assert_eq!(chat.borrow().shell.draft.text(), "unfinished draft");

        // The normal host worker exclusively owns ChatSession. A delayed
        // invocation must not block archive reads or reparent live widgets.
        let (release, blocked) = mpsc::channel::<()>();
        let (ready, acquired) = mpsc::channel::<()>();
        let live_prompt = crate::RejenttDark::submitted_prompt(&app, "delayed live prompt", None);
        {
            let mut chat = chat.borrow_mut();
            chat.return_to_tail();
            let active = chat.host.active_chat.clone().unwrap();
            let committed = active.lock().unwrap().session().committed_history_view();
            chat.archive = Some(ActiveArchive::new(committed));
            idle_worker(&app, &mut chat);
            chat.shell.transcript.add(&live_prompt);
            let running = chat.running.as_mut().unwrap();
            running.prompt = live_prompt.clone();
            running.worker = thread::spawn(move || {
                let _guard = active.lock().unwrap();
                ready.send(()).unwrap();
                let _ = blocked.recv_timeout(Duration::from_secs(30));
            });
        }
        acquired.recv_timeout(Duration::from_secs(2)).unwrap();
        for _ in 0..160 {
            app.press("pageup");
            app.render();
        }
        let oldest = app.render().text();
        assert!(oldest.contains("history-message-00"), "{oldest}");
        assert!(chat.borrow().shell.archive_selected.get());
        assert!(chat
            .borrow()
            .shell
            .transcript
            .children()
            .iter()
            .any(|row| row.id() == live_prompt.id()));
        assert!(chat
            .borrow()
            .host
            .active_chat
            .as_ref()
            .unwrap()
            .try_lock()
            .is_err());
        let live_tail = Text::new(&app, "live-output-while-archived");
        chat.borrow().shell.transcript.add(&live_tail);
        app.resize(80, 22);
        assert!(!app.render().text().contains("live-output-while-archived"));
        assert!(chat.borrow().shell.archive.is_visible());
        assert!(!chat.borrow().shell.transcript.is_visible());
        let geometry = || {
            let chat = chat.borrow();
            let live = &chat.shell.transcript;
            let archive = &chat.shell.archive;
            format!(
                "archive_selected={} live_top_pending={} live_y={:.1}/{}x{} archive_y={:.1}/{}x{} live_rows={} archive_rows={} live=[{}] archive=[{}]",
                chat.shell.archive_selected.get(),
                chat.live_top_pending,
                live.scroll_position().1,
                live.rect().height,
                live.content_view().rect().height,
                archive.scroll_position().1,
                archive.rect().height,
                archive.content_view().rect().height,
                live.children().len(),
                archive.children().len(),
                chat.history.seam_diagnostics(),
                chat.archive.as_ref().map(ActiveArchive::seam_diagnostics).unwrap_or_default()
            )
        };
        eprintln!("history seam before settlement: {}", geometry());
        release.send(()).unwrap();
        chat.borrow_mut().finish(&app, None);
        eprintln!("history seam after settlement: {}", geometry());
        assert!(chat.borrow().shell.archive_selected.get());
        assert!(app.render().text().contains("history-message-00"));
        let mut visited = [false; 72];
        let mut previous_geometry = String::new();
        let mut wheel_burst_verified = false;
        for step in 0..180 {
            // Collect frames before and after the native layout correction.
            // Every settled answer must be reachable across the archive/live seam.
            for frame in [app.render().text(), {
                let wheel_target = {
                    let chat = chat.borrow();
                    let archive = &chat.shell.archive;
                    let height = f64::from(archive.rect().height);
                    let remaining = f64::from(archive.content_view().rect().height)
                        - height
                        - archive.scroll_position().1;
                    (!wheel_burst_verified
                        && chat.shell.archive_selected.get()
                        && remaining <= height
                        && chat
                            .archive
                            .as_ref()
                            .is_some_and(ActiveArchive::has_newer_page))
                    .then(|| {
                        (
                            (archive.rect().screen_x + 1.0) as u16,
                            (archive.rect().screen_y + 1.0) as u16,
                        )
                    })
                };
                if let Some((x, y)) = wheel_target {
                    use opentui::input::MouseEventKind;
                    app.mouse(MouseEventKind::ScrollDown, x, y);
                    let archive = chat.borrow().shell.archive.clone();
                    let offset = archive.scroll_position();
                    assert!(
                        chat.borrow()
                            .archive
                            .as_ref()
                            .is_some_and(ActiveArchive::layout_pending),
                        "first wheel event must mount the adjacent tile"
                    );
                    for _ in 0..4 {
                        app.mouse(MouseEventKind::ScrollDown, x, y);
                    }
                    assert_eq!(
                        archive.scroll_position(),
                        offset,
                        "wheel burst must not scroll against a stale extent"
                    );
                    wheel_burst_verified = true;
                } else {
                    app.press("pagedown");
                }
                app.render().text()
            }] {
                let visible: Vec<_> = (0..72)
                    .filter(|i| frame.contains(&format!("answer-{i:02}")))
                    .collect();
                let current_geometry = format!("{:?} {}", visible, geometry());
                if current_geometry != previous_geometry && step < 100 {
                    eprintln!("history seam step {step}: {current_geometry}");
                    previous_geometry = current_geometry;
                }
                for i in visible {
                    visited[i] = true;
                }
            }
        }
        assert!(
            visited.iter().all(|seen| *seen),
            "history seam skipped answers: {:?}",
            visited
                .iter()
                .enumerate()
                .filter_map(|(i, seen)| (!seen).then_some(i))
                .collect::<Vec<_>>()
        );
        assert!(
            wheel_burst_verified,
            "must exercise actual native wheel at a rolling seam"
        );
        let latest = app.render().text();
        assert!(!chat.borrow().shell.archive_selected.get());
        assert!(latest.contains("live-output-while-archived"), "{latest}");
        assert_eq!(chat.borrow().shell.draft.text(), "unfinished draft");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn idle_worker(app: &App, chat: &mut Chat) -> LocalReadCancellation {
        let (_, rx) = mpsc::sync_channel(1);
        let cancellation = LocalReadCancellation::default();
        chat.running = Some(Running {
            route: SessionModelRoute {
                provider: "ollama".into(),
                model: "fixture".into(),
                connection_binding: None,
            },
            rx,
            cancellation: cancellation.clone(),
            worker: thread::spawn(|| {}),
            prompt: crate::RejenttDark::submitted_prompt(app, "", None),
            prompt_time: None,
            submitted: None,
            projection: Projection::default(),
            started: None,
            elapsed_success: None,
            assistant: None,
            activity_slot: None,
            activity_slot_index: None,
            assistant_visible: false,
            assistant_blocked: false,
            assistant_decision: None,
            pending_finish: None,
        });
        cancellation
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn select_audio_only_fixture(chat: &mut Chat) {
        chat.host.route = Some(SessionModelRoute {
            provider: "gemini".into(),
            model: "gemini-3.1-flash-tts-preview".into(),
            connection_binding: None,
        });
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn drain_until_idle(app: &App, chat: &Rc<RefCell<Chat>>) {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while chat.borrow().running.is_some() {
            assert!(
                std::time::Instant::now() < deadline,
                "fixture worker did not finish"
            );
            chat.borrow_mut().drain(app);
            thread::yield_now();
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn prestart_rejection_restores_draft_without_duplicate_prompt() {
        let (app, chat) = test_chat(24);
        select_audio_only_fixture(&mut chat.borrow_mut());
        let baseline = chat.borrow().shell.transcript.children().len();
        app.type_text("retained goal");
        app.press("enter");
        drain_until_idle(&app, &chat);
        assert_eq!(chat.borrow().shell.draft.text(), "retained goal");
        assert_eq!(chat.borrow().shell.transcript.children().len(), baseline);

        // A replacement that did reach admission must not restore the old draft.
        let mut chat = chat.borrow_mut();
        idle_worker(&app, &mut chat);
        let running = chat.running.as_mut().unwrap();
        running.submitted = Some("retained goal".into());
        let start = StreamEvent::TurnStarted {
            task_id: "task".into(),
            turn_id: "turn".into(),
        };
        assert!(running.projection.accept(&start));
        assert!(!running.projection.accept(&start));
        chat.finish(
            &app,
            Some(Err(io::Error::other("worker failed after start"))),
        );
        assert_eq!(chat.shell.draft.text(), "retained goal");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn rejected_queued_launch_preserves_current_draft() {
        let (app, chat) = test_chat(24);
        {
            let mut chat = chat.borrow_mut();
            select_audio_only_fixture(&mut chat);
            let route = chat.host.route.clone().unwrap();
            chat.host.follow_ups.enqueue(&route, "queued goal").unwrap();
            chat.host.follow_ups.finish_parent(true);
        }
        let baseline = chat.borrow().shell.transcript.children().len();
        app.type_text("newer draft");
        Chat::dispatch_follow_up(&chat, &app);
        drain_until_idle(&app, &chat);

        let chat = chat.borrow();
        assert_eq!(chat.shell.draft.text(), "newer draft");
        assert_eq!(chat.shell.transcript.children().len(), baseline);
        assert!(chat.host.follow_ups.can_recover());
        assert_eq!(chat.host.follow_ups.preview().unwrap().0, "queued goal");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn failed_event_delivery_or_missing_worker_result_does_not_resubmit() {
        let (app, chat) = test_chat(24);
        let mut chat = chat.borrow_mut();
        for result in [
            None,
            Some(Ok(TuiTurnResult {
                turn: TuiMessageTurn {
                    exit_code: 1,
                    final_message: None,
                    event_delivery_error: Some(io::Error::from(io::ErrorKind::BrokenPipe)),
                },
                save_failed: false,
            })),
        ] {
            idle_worker(&app, &mut chat);
            chat.running.as_mut().unwrap().submitted = Some("already sent".into());
            chat.finish(&app, result);
            assert!(chat.shell.draft.text().is_empty());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn successful_reply_reports_when_chat_history_save_failed() {
        let (app, chat) = test_chat(24);
        let mut chat = chat.borrow_mut();
        idle_worker(&app, &mut chat);

        let reply = rejentt::cli::TuiFinalMessage {
            session_id: "00000000-0000-4000-8000-000000000001".parse().unwrap(),
            task_id: "00000000-0000-4000-8000-000000000002".parse().unwrap(),
            turn_id: "00000000-0000-4000-8000-000000000003".parse().unwrap(),
            text: "The request completed successfully.".into(),
            truncated: false,
        };
        let task = reply.task_id.to_string();
        let turn = reply.turn_id.to_string();
        let running = chat.running.as_mut().unwrap();
        running.submitted = Some("show the saved outcome".into());
        running.projection.task = Some(task);
        running.projection.turn = Some(turn.clone());
        running.projection.terminal = Some((turn, TaskInvocationOutcome::Succeeded));

        chat.finish(
            &app,
            Some(Ok(TuiTurnResult {
                turn: TuiMessageTurn {
                    exit_code: 0,
                    final_message: Some(reply),
                    event_delivery_error: None,
                },
                save_failed: true,
            })),
        );

        let frame = app.render().text();
        assert!(
            frame.contains("The request completed successfully."),
            "{frame}"
        );
        assert!(
            frame.contains("Completed · chat history save failed"),
            "{frame}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn repeat_rejection_does_not_accumulate_provisional_rows_with_a_newer_draft() {
        let (app, chat) = test_chat(24);
        select_audio_only_fixture(&mut chat.borrow_mut());
        let baseline = chat.borrow().shell.transcript.children().len();
        app.type_text("first goal");
        for _ in 0..3 {
            app.press("enter");
            // Submit clears the old draft, then the user begins another.
            app.type_text("newer draft");
            drain_until_idle(&app, &chat);
            assert_eq!(chat.borrow().shell.draft.text(), "newer draft");
            assert_eq!(
                chat.borrow().shell.transcript.children().len(),
                baseline + 1
            );
            let chat = chat.borrow();
            let echo = chat.last_unstarted_prompt.as_ref().unwrap();
            assert_eq!(
                echo.children().len(),
                1,
                "unadmitted draft echo has no time"
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn modal_traps_tab_and_backtab_and_preserves_draft_on_escape() {
        let (app, chat) = test_chat(24);
        app.type_text("retained");
        app.press("ctrl+p");
        app.press("tab");
        app.press("shift+tab");
        app.type_text("x");
        assert!(chat.borrow().menu.is_open());
        assert_eq!(chat.borrow().shell.draft.text(), "retained");
        assert!(!chat.borrow().shell.draft.is_focused());
        app.press("esc");
        assert!(chat.borrow().shell.draft.is_focused());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn terminal_bytes_after_dialog_escape_keep_composer_caret_at_grapheme_end() {
        let (app, chat) = test_chat(24);
        app.type_text("draft");
        app.press("ctrl+p");
        app.type_text("no-such-command-zq");
        app.press("enter");
        app.type_text("x");
        app.press("esc");
        assert!(!chat.borrow().menu.is_open());
        assert!(chat.borrow().shell.draft.is_focused());

        app.feed(b"Y");
        app.feed("ก".as_bytes());
        app.feed("้".as_bytes());
        assert_eq!(chat.borrow().shell.draft.text(), "draftYก้");
        assert_eq!(chat.borrow().shell.draft.cursor_offset(), 7);
        app.feed(b"\x7f");

        let chat = chat.borrow();
        assert_eq!(chat.shell.draft.text(), "draftY");
        assert_eq!(chat.shell.draft.cursor_offset(), 6);
        assert!(app.render().text().contains("draftY"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn agent_question_stacks_over_an_open_menu_and_restores_it_after_answer() {
        let (app, chat) = test_chat(24);
        let _cancellation = idle_worker(&app, &mut chat.borrow_mut());
        let (updates, receiver) = mpsc::sync_channel(4);
        {
            let mut chat = chat.borrow_mut();
            let running = chat.running.as_mut().unwrap();
            running.rx = receiver;
            running.projection.task = Some("task".into());
            running.projection.turn = Some("turn".into());
            chat.shell.draft.set_text("keep this draft");
            chat.menu.open_commands(
                &app,
                FollowUpBehavior::default(),
                FollowUpCapabilities::default(),
                false,
            );
        }
        app.render();
        assert!(chat.borrow().menu.input_has_focus());

        let (response, answer) = mpsc::sync_channel(1);
        updates
            .send(Update::Question {
                task_id: "task".into(),
                turn_id: "turn".into(),
                request: AgentQuestionRequest {
                    question: "Which label?".into(),
                    options: vec!["Short name".into(), "Detailed name".into()],
                },
                response,
            })
            .unwrap();
        chat.borrow_mut().drain(&app);
        app.render();

        assert!(chat.borrow().menu.question_is_open());
        assert!(chat.borrow().menu.question_input_has_focus());
        app.type_text("A custom label");
        app.press("enter");

        assert_eq!(
            answer.recv().unwrap(),
            AgentQuestionResponse::Answered("A custom label".into())
        );
        assert!(!chat.borrow().menu.question_is_open());
        assert!(chat.borrow().menu.is_open());
        assert!(chat.borrow().menu.input_has_focus());
        assert_eq!(chat.borrow().shell.draft.text(), "keep this draft");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn busy_inline_slash_escape_only_dismisses_until_the_composer() {
        let (app, chat) = test_chat(24);
        let cancellation = idle_worker(&app, &mut chat.borrow_mut());
        app.type_text("/");
        app.render();
        assert!(chat.borrow().slash.is_visible(&app));
        app.press("esc");
        assert!(!cancellation.requested());
        assert!(!chat.borrow().slash.is_open());
        assert_eq!(chat.borrow().shell.draft.text(), "/");
        app.press("esc");
        assert!(cancellation.requested());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn busy_modal_ctrl_c_clears_search_then_closes_without_cancelling() {
        let (app, chat) = test_chat(24);
        let cancellation = idle_worker(&app, &mut chat.borrow_mut());
        let (events_tx, events_rx) = mpsc::sync_channel(8);
        chat.borrow_mut().running.as_mut().unwrap().rx = events_rx;
        app.type_text("retained draft");
        app.press("ctrl+p");
        app.type_text("xxxx");
        events_tx
            .send(Update::event(
                StreamEnvelope {
                    version: 1,
                    sequence: 1,
                    event: StreamEvent::TurnStarted {
                        task_id: "task".into(),
                        turn_id: "turn".into(),
                    },
                },
                Instant::now(),
            ))
            .unwrap();
        events_tx
            .send(Update::event(
                StreamEnvelope {
                    version: 1,
                    sequence: 2,
                    event: StreamEvent::TaskPhaseChanged {
                        task_id: "task".into(),
                        turn_id: "turn".into(),
                        decision: 1,
                        phase: TaskPhase::ContextCompacted,
                    },
                },
                Instant::now(),
            ))
            .unwrap();
        chat.borrow_mut().drain(&app);
        app.render();
        assert!(app.text().contains("xxxx"));
        assert!(app.text().contains("Observation context compacted"));
        app.press("ctrl+c");
        app.render();
        assert!(chat.borrow().menu.is_open());
        assert!(!app.text().contains("xxxx"));
        assert!(!cancellation.requested());
        app.press("ctrl+c");
        assert!(!chat.borrow().menu.is_open());
        assert!(chat.borrow().shell.draft.is_focused());
        assert_eq!(chat.borrow().shell.draft.text(), "retained draft");
        assert!(!cancellation.requested());
        app.press("esc");
        assert!(cancellation.requested());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn busy_modal_escape_backs_out_without_interrupting_until_the_composer() {
        let (app, chat) = test_chat(24);
        let cancellation = idle_worker(&app, &mut chat.borrow_mut());
        app.type_text("retained draft");
        app.press("ctrl+p");
        app.press("enter");
        app.press("enter");
        app.press("esc");
        assert!(chat.borrow().menu.is_open());
        assert!(!cancellation.requested());
        app.press("esc");
        assert!(chat.borrow().menu.is_open());
        assert!(!cancellation.requested());
        app.press("esc");
        assert!(!chat.borrow().menu.is_open());
        assert!(chat.borrow().shell.draft.is_focused());
        assert_eq!(chat.borrow().shell.draft.text(), "retained draft");
        assert!(!cancellation.requested());
        app.press("esc");
        assert!(cancellation.requested());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn zero_option_rows_do_not_move_or_activate_retained_selection() {
        let (app, chat) = test_chat(24);
        app.press("ctrl+p");
        app.press("down");
        app.press("down");
        app.resize(80, 1);
        app.render();
        app.press("down");
        app.press("enter");
        app.resize(80, 24);
        app.render();
        assert!(app.text().contains("Open settings"));
        app.press("enter");
        assert!(app.text().contains("Follow-up behavior"));
        assert!(chat.borrow().menu.is_open());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn unmatched_slash_submits_tab_only_completes_and_hidden_popup_does_not_navigate() {
        let (app, chat) = test_chat(24);
        app.type_text("/README");
        app.render();
        assert!(chat.borrow().slash.is_visible(&app));
        app.press("enter");
        assert!(chat
            .borrow()
            .shell
            .footer
            .text()
            .contains("Manual model required"));
        assert_eq!(chat.borrow().shell.draft.text(), "/README");
        chat.borrow().shell.draft.set_text("");
        app.type_text("/set");
        app.render();
        app.press("tab");
        assert_eq!(chat.borrow().shell.draft.text(), "/settings");
        assert!(!chat.borrow().menu.is_open());
        for _ in 0..5 {
            app.press("backspace");
        }
        assert_eq!(chat.borrow().shell.draft.text(), "/set");
        app.resize(80, 1);
        app.render();
        assert!(chat.borrow().slash.is_open());
        assert!(!chat.borrow().slash.is_visible(&app));
        app.press("tab");
        assert!(!chat.borrow().menu.is_open());
        assert_eq!(chat.borrow().shell.draft.text(), "/set");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_slash_inside_the_draft_is_literal_even_after_a_newline_or_whitespace() {
        for (prefix, literal) in [
            ("อ่านไฟล์ ", "/"),
            ("note\n", "/settings"),
            (" ", "/settings"),
        ] {
            let (app, chat) = test_chat(24);
            app.paste(prefix);
            app.paste(literal);
            app.render();
            assert_eq!(
                chat.borrow().shell.draft.text(),
                format!("{prefix}{literal}")
            );
            assert!(!chat.borrow().slash.is_visible(&app));
            app.press("enter");
            assert!(!chat.borrow().menu.is_open());
            assert_eq!(
                chat.borrow().shell.draft.text(),
                format!("{prefix}{literal}")
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn initial_slash_suggestions_still_activate_on_enter() {
        let (app, chat) = test_chat(24);
        app.type_text("/set");
        app.render();
        assert!(chat.borrow().slash.is_visible(&app));
        assert_eq!(chat.borrow().slash.selected(), Some(Command::Settings));
        app.press("enter");
        assert!(chat.borrow().menu.is_open());
        assert!(chat.borrow().shell.draft.text().is_empty());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn resize_keeps_active_command_row_in_view() {
        let (app, chat) = test_chat(24);
        app.press("ctrl+p");
        app.render();
        app.press("down");
        app.press("down");
        app.resize(80, 6);
        app.render();
        assert!(app.text().contains("Open settings"), "{}", app.text());
        app.press("enter");
        assert!(chat.borrow().menu.is_open());
        assert!(app.text().contains("Follow-up behavior"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn active_command_lists_refresh_without_losing_the_query() {
        let (app, chat) = test_chat(24);
        idle_worker(&app, &mut chat.borrow_mut());
        app.type_text("/model");
        app.render();
        assert_eq!(chat.borrow().slash.selected(), None);
        chat.borrow_mut().finish(&app, None);
        assert_eq!(chat.borrow().slash.selected(), Some(Command::Models));

        idle_worker(&app, &mut chat.borrow_mut());
        app.press("ctrl+p");
        app.type_text("switch");
        assert!(!app.text().contains("Switch model"));
        chat.borrow_mut().finish(&app, None);
        assert!(app.text().contains("Switch model"));
    }

    #[test]
    fn assistant_deltas_require_active_turn_and_decision() {
        let mut p = Projection::default();
        let delta = |turn: &str, decision, text: &str| StreamEvent::AssistantTextDelta {
            task_id: "task".into(),
            turn_id: turn.into(),
            decision,
            text: text.into(),
        };
        assert!(!p.accept(&delta("turn", 1, "before")));
        assert!(p.accept(&StreamEvent::TurnStarted {
            task_id: "task".into(),
            turn_id: "turn".into(),
        }));
        assert!(!p.accept(&delta("turn", 1, "before decision")));
        assert!(p.accept(&StreamEvent::TaskPhaseChanged {
            task_id: "task".into(),
            turn_id: "turn".into(),
            decision: 1,
            phase: TaskPhase::SelectingAction,
        }));
        assert!(!p.accept(&delta("other", 1, "wrong turn")));
        assert!(!p.accept(&delta("turn", 2, "wrong decision")));
        assert!(p.accept(&delta("turn", 1, "one")));
        assert!(p.accept(&delta("turn", 1, "two")));
        assert!(p.accept(&StreamEvent::TaskOutcome {
            task_id: "task".into(),
            turn_id: "turn".into(),
            outcome: TaskInvocationOutcome::Cancelled,
        }));
        assert!(!p.accept(&delta("turn", 1, "late")));
    }

    #[test]
    fn late_activity_is_inserted_before_the_streamed_answer() {
        use rejentt::task_lifecycle::TaskActivityKind;

        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let prompt = crate::RejenttDark::submitted_prompt(&app, "Inspect the workspace", None);
        shell.transcript.add(&prompt);

        let mut projection = Projection::default();
        assert!(projection.accept(&StreamEvent::TurnStarted {
            task_id: "task".into(),
            turn_id: "turn".into(),
        }));
        let activity_slot_index = Some(shell.transcript.children().len());
        let mut activity_slot = None;
        assert!(projection.accept(&StreamEvent::TaskPhaseChanged {
            task_id: "task".into(),
            turn_id: "turn".into(),
            decision: 1,
            phase: TaskPhase::SelectingAction,
        }));
        let answer_text = "The workspace contains one file.";
        assert!(projection.accept(&StreamEvent::AssistantTextDelta {
            task_id: "task".into(),
            turn_id: "turn".into(),
            decision: 1,
            text: answer_text.into(),
        }));
        let mut answer = AssistantMessage::mount(&app, &shell.transcript, MAX_REPLY_BYTES);
        answer.append(answer_text).unwrap();
        answer.paint_tick().unwrap();
        assert!(projection.accept(&StreamEvent::TaskActivityRecorded {
            task_id: "task".into(),
            turn_id: "turn".into(),
            activity_position: 1,
            kind: TaskActivityKind::FileRead,
            invocation_id: None,
            tool_call_id: None,
        }));
        ensure_activity_slot(
            &app,
            &shell.transcript,
            &mut activity_slot,
            activity_slot_index,
            &projection,
        );
        assert!(projection.accept(&StreamEvent::TaskOutcome {
            task_id: "task".into(),
            turn_id: "turn".into(),
            outcome: TaskInvocationOutcome::Succeeded,
        }));

        let mut retained = VecDeque::new();
        retain_tool_details(
            &app,
            &mut retained,
            mount_presentations(
                &app,
                activity_slot
                    .as_ref()
                    .expect("activity slot mounted on first event"),
                &mut projection,
                &mut HistoryWindow::default(),
            ),
        );
        let frame = app.render().text();
        let activity_position = frame.find("File read").expect("rendered activity row");
        let answer_position = frame
            .find("The workspace")
            .expect("rendered streamed answer");
        assert!(activity_position < answer_position, "{frame}");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn responses_fixture_streams_and_settles_one_open_native_summary() {
        use rejentt::streaming::JsonlEventReader;
        use std::num::NonZeroUsize;
        // These exact sanitized envelope fields are checked against a real
        // loopback Responses SSE run in provider_loopback_tests.
        let trace = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/cli/public-summary.jsonl"
        ));
        let mut trace = JsonlEventReader::new(&trace[..], NonZeroUsize::new(4096).unwrap());
        let (app, chat) = test_chat(24);
        let (tx, rx) = mpsc::sync_channel(8);
        {
            let mut state = chat.borrow_mut();
            idle_worker(&app, &mut state);
            state.running.as_mut().unwrap().rx = rx;
        }
        let send = |event| tx.send(Update::event(event, Instant::now())).unwrap();
        send(trace.next_event().unwrap().unwrap()); // turn started
        send(trace.next_event().unwrap().unwrap()); // selecting a decision
        send(trace.next_event().unwrap().unwrap());
        chat.borrow_mut().drain(&app);
        let collapsed = app.render().text();
        assert!(
            collapsed.contains("Thinking summary") && !collapsed.contains("Public progress"),
            "{collapsed}"
        );
        app.press("ctrl+shift+d");
        let first = app.render().text();
        assert!(
            first.contains("Public progress:") && !first.contains("Public progress: ready"),
            "{first}"
        );
        send(trace.next_event().unwrap().unwrap());
        assert!(trace.next_event().unwrap().is_none());
        chat.borrow_mut().drain(&app);
        let second = app.render().text();
        assert!(
            second.contains("Public progress: ready") && !second.contains("private-reasoning"),
            "{second}"
        );
        assert_eq!(second.matches("Thinking summary").count(), 1);
        send(StreamEnvelope {
            version: 1,
            sequence: 5,
            event: StreamEvent::TaskOutcome {
                task_id: "task".into(),
                turn_id: "turn".into(),
                outcome: TaskInvocationOutcome::Succeeded,
            },
        });
        chat.borrow_mut().drain(&app);
        app.press("ctrl+shift+d");
        assert!(!app.render().text().contains("Public progress: ready"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn rejected_progress_and_orphaned_output_do_not_mount_empty_slots() {
        use rejentt::streaming::{ProcessOutputStream, ToolProgressPhase as Phase};
        let (app, chat) = test_chat(24);
        let mut chat = chat.borrow_mut();
        idle_worker(&app, &mut chat);
        let (tx, rx) = mpsc::sync_channel(8);
        let running = chat.running.as_mut().unwrap();
        running.rx = rx;
        running.projection.session = Some("owner".into());
        let send = |sequence, event| {
            tx.send(Update::event(
                StreamEnvelope {
                    version: 1,
                    sequence,
                    event,
                },
                Instant::now(),
            ))
            .unwrap()
        };
        let phase = |id: &str, p| StreamEvent::TaskToolProgress {
            session_id: "owner".into(),
            task_id: "task".into(),
            turn_id: "turn".into(),
            invocation_id: id.into(),
            tool_call_id: None,
            operation: "fixture".into(),
            phase: p,
            elapsed_ms: 0,
            run_id: None,
            detail: None,
        };
        send(
            1,
            StreamEvent::TurnStarted {
                task_id: "task".into(),
                turn_id: "turn".into(),
            },
        );
        send(2, phase("orphan", Phase::Completed));
        send(3, phase("", Phase::Admitted));
        send(
            4,
            StreamEvent::TaskToolOutput {
                session_id: "owner".into(),
                task_id: "task".into(),
                turn_id: "turn".into(),
                invocation_id: "orphan".into(),
                run_id: "run".into(),
                output_sequence: 1,
                output_part: 0,
                stream: ProcessOutputStream::Stdout,
                text: "unowned".into(),
                truncated: false,
            },
        );
        chat.drain(&app);
        assert!(chat.running.as_ref().unwrap().activity_slot.is_none());
        let before = chat.shell.transcript.children().len();
        send(5, phase("verified", Phase::Admitted));
        send(5, phase("duplicate", Phase::Admitted));
        chat.drain(&app);
        assert_eq!(chat.shell.transcript.children().len(), before + 1);
        assert_eq!(
            chat.running
                .as_ref()
                .unwrap()
                .activity_slot
                .as_ref()
                .unwrap()
                .children()
                .len(),
            1
        );
        assert!(!app.render().text().contains("unowned"));
    }

    #[test]
    fn continued_turns_without_activity_do_not_accumulate_transcript_slots() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let baseline = shell.transcript.children().len();
        let mut projection = Projection::default();
        let mut activity_slot = None;

        for index in 0..128 {
            assert!(projection.accept(&StreamEvent::TurnStarted {
                task_id: "task".into(),
                turn_id: format!("turn-{index}"),
            }));
            let slot_index = Some(shell.transcript.children().len());
            ensure_activity_slot(
                &app,
                &shell.transcript,
                &mut activity_slot,
                slot_index,
                &projection,
            );
        }

        assert!(activity_slot.is_none());
        assert_eq!(shell.transcript.children().len(), baseline);
        assert!(!app.render().text().contains("Process"));
    }

    #[test]
    fn stale_turn_outcome_cannot_end_current_answer_stream() {
        let mut projection = Projection::default();
        for turn_id in ["prior", "current"] {
            assert!(projection.accept(&StreamEvent::TurnStarted {
                task_id: "task".into(),
                turn_id: turn_id.into(),
            }));
        }
        let outcome = |turn_id: &str| StreamEvent::TaskOutcome {
            task_id: "task".into(),
            turn_id: turn_id.into(),
            outcome: TaskInvocationOutcome::Succeeded,
        };
        assert!(!projection.accept(&outcome("prior")));
        assert!(projection.terminal.is_none());
        assert!(projection.accept(&StreamEvent::TaskPhaseChanged {
            task_id: "task".into(),
            turn_id: "current".into(),
            decision: 1,
            phase: TaskPhase::SelectingAction,
        }));
        assert!(projection.accept(&StreamEvent::AssistantTextDelta {
            task_id: "task".into(),
            turn_id: "current".into(),
            decision: 1,
            text: "answer".into(),
        }));
        assert!(projection.accept(&outcome("current")));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn worked_duration_keeps_the_first_accepted_start_across_continued_turns() {
        let (app, chat) = test_chat(24);
        let (tx, rx) = mpsc::sync_channel(4);
        let mut chat = chat.borrow_mut();
        idle_worker(&app, &mut chat);
        chat.running.as_mut().unwrap().rx = rx;
        let first = Instant::now();
        for (sequence, seconds, event) in [
            (
                1,
                0,
                StreamEvent::TurnStarted {
                    task_id: "task".into(),
                    turn_id: "first".into(),
                },
            ),
            (
                2,
                8,
                StreamEvent::TurnStarted {
                    task_id: "task".into(),
                    turn_id: "continued".into(),
                },
            ),
            (
                3,
                12,
                StreamEvent::TaskOutcome {
                    task_id: "task".into(),
                    turn_id: "continued".into(),
                    outcome: TaskInvocationOutcome::Succeeded,
                },
            ),
        ] {
            tx.send(Update::event(
                StreamEnvelope {
                    version: 1,
                    sequence,
                    event,
                },
                first + Duration::from_secs(seconds),
            ))
            .unwrap();
        }
        chat.drain(&app);
        let running = chat.running.as_ref().unwrap();
        assert_eq!(running.elapsed_success, Some(Duration::from_secs(12)));
        assert_eq!(running.started, Some(first));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn worked_line_has_one_blank_row_and_preserves_transcript_inset() {
        let (app, chat) = test_chat(24);
        let chat = chat.borrow();
        let mut answer = AssistantMessage::mount(&app, &chat.shell.transcript, 4096);
        answer.append("Response body").unwrap();
        answer.paint_tick().unwrap();
        let row = |text: &str, body: &str| {
            text.lines()
                .position(|line| line.starts_with(body))
                .unwrap()
        };
        let preview = app.render().text();
        let y = row(&preview, "     Response body");
        answer.complete("Response body").unwrap();
        add_worked_line(&app, &chat.shell.transcript, Duration::from_millis(550));
        let final_frame = app.render().text();
        assert_eq!(row(&final_frame, "     Response body"), y);
        assert_eq!(row(&final_frame, "     Worked for 0.6s"), y + 2);
        assert_eq!(final_frame.matches("Worked for").count(), 1);
    }

    #[test]
    fn compact_counts_follow_reference_ranges_without_changing_scope() {
        for (count, expected) in [
            (999, "999"),
            (1_000, "1.00k"),
            (1_234, "1.23k"),
            (12_345, "12.3k"),
            (128_900, "128k"),
            (1_234_567, "1.23m"),
            (12_345_678, "12.3m"),
        ] {
            assert_eq!(compact_token_count(count), expected);
        }
        assert_eq!(
            provider_token_label(None, Some(12_345), Some(999)).as_deref(),
            Some("12.3k in · 999 out · last decision")
        );
        assert_eq!(
            provider_token_label(Some(128_900), Some(12_345), None).as_deref(),
            Some("128k tokens · last decision")
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn token_labels_use_only_reported_counts_in_workspace_header() {
        assert_eq!(provider_token_label(None, None, None), None);
        assert_eq!(
            provider_token_label(Some(95), Some(91), Some(4)).as_deref(),
            Some("95 tokens · last decision")
        );
        let split = provider_token_label(None, Some(91), Some(4)).unwrap();
        assert_eq!(split, "91 in · 4 out · last decision");
        let (app, chat) = test_chat(24);
        let chat = chat.borrow();
        chat.shell.set_tokens(Some(&split));
        chat.notice(&app, "Reply truncated");
        let frame = app.render().text();
        let row = frame.lines().find(|line| line.contains(&split)).unwrap();
        assert!(!row.contains("Reply truncated"));
        assert!(row.trim_end().ends_with(&split), "{row}");
        assert!(row.find(&split).unwrap() > 40);
        assert!(!row.contains('%'));
        chat.notice(&app, "");
        assert!(app.render().text().contains(&split));
        chat.shell.resize(47, 16);
        assert!(!chat.shell.status.widget().is_visible());
        chat.shell.resize(80, 24);
        let widened = app.render().text();
        assert_eq!(widened.matches(&split).count(), 1);
        chat.shell.set_tokens(None);
        assert!(!app.render().text().contains(&split));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn token_header_uses_outer_edge_and_status_keeps_composer_inner_edge() {
        let (app, chat) = test_chat(24);
        let chat = chat.borrow();
        chat.shell.set_tokens(Some("95 tokens · last decision"));
        chat.notice(&app, "Reply truncated");
        let frame = app.render().text();
        let status = frame
            .lines()
            .find(|line| line.contains("Reply truncated"))
            .unwrap();
        let prompt = frame
            .lines()
            .find(|line| line.contains("Write a draft"))
            .unwrap();
        let border = frame.lines().find(|line| line.contains('╭')).unwrap();
        assert_eq!(
            status.find("Reply truncated"),
            prompt.chars().position(|ch| ch == '❯')
        );
        assert_eq!(
            frame
                .lines()
                .find(|line| line.contains("95 tokens"))
                .unwrap()
                .trim_end()
                .chars()
                .count(),
            border.trim_end().chars().count()
        );
        app.resize(47, 16);
        let compact = app.render().text();
        let status = compact
            .lines()
            .find(|line| line.contains("Reply truncated"))
            .unwrap();
        let prompt = compact
            .lines()
            .find(|line| line.contains("Write a draft"))
            .unwrap();
        assert_eq!(
            status.find("Reply truncated"),
            prompt.chars().position(|ch| ch == '❯')
        );
        assert!(!compact.contains("95 tokens"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn enter_on_blank_drafts_is_a_noop_with_a_configured_model() {
        for rows in [7, 24] {
            let (app, chat) = test_chat(rows);
            select_audio_only_fixture(&mut chat.borrow_mut());
            for draft in ["", "   \n\t"] {
                chat.borrow().shell.draft.set_text(draft);
                let before = app.render().text();
                let history_rows = chat.borrow().shell.transcript.children().len();
                app.press("enter");
                assert_eq!(app.render().text(), before);
                let current = chat.borrow();
                assert_eq!(current.shell.draft.text(), draft);
                assert_eq!(current.shell.transcript.children().len(), history_rows);
                assert!(current.running.is_none());
                assert!(!current.shell.status.widget().is_visible());
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn route_footer_reflects_permission_changes_without_replacing_reasoning() {
        use rejentt::cli::{TuiWorkMode, TuiWorkspacePermission};
        let (app, chat) = test_chat(24);
        let mut chat = chat.borrow_mut();
        chat.host.route = Some(SessionModelRoute {
            provider: "ollama".into(),
            model: "qwen3:0.6b".into(),
            connection_binding: None,
        });
        chat.shell
            .set_work_mode(Some("Build"), Some(TuiWorkspacePermission::Ask));
        chat.shown_reasoning = Some(TuiReasoning::Thinking);
        chat.mode.select(TuiWorkMode::Build, true).unwrap();
        for choice in [TuiWorkspacePermission::Ask, TuiWorkspacePermission::Auto] {
            chat.mode.select_build_permission(choice, true).unwrap();
            chat.refresh_access_display();
            assert_eq!(chat.shell.footer.text(), "Ctrl+P commands");
            assert!(app
                .render()
                .text()
                .contains(&format!("{} • Build", choice.label())));
            let frame = app.render();
            assert!(!frame.text().contains("Build · Thinking"));
            assert!(frame.text().contains("qwen3:0.6b · Thinking"));
            assert!(!frame.text().contains("ollama · qwen3:0.6b"));
            let model = chat.shell.model_footer.rect();
            let row = frame.row(model.screen_y as u32);
            let thinking = row.find("Thinking").unwrap();
            let thinking = row[..thinking].chars().count() as u32;
            let cell = frame.cell(thinking, model.screen_y as u32).unwrap();
            assert_eq!(cell.fg, Color::hex(0xffffff));
            assert!(cell.attributes.contains(Attributes::BOLD));
            let shell = chat.shell.composer.rect();
            assert_eq!(
                model.screen_x + f64::from(model.width),
                shell.screen_x + f64::from(shell.width)
            );
        }
        chat.mode.select(TuiWorkMode::Plan, true).unwrap();
        chat.refresh_access_display();
        assert!(app.render().text().contains("Read • Plan"));
        chat.mode.select(TuiWorkMode::Build, true).unwrap();
        chat.refresh_access_display();
        assert!(app.render().text().contains("Auto • Build"));
        assert!(!chat.shell.footer.text().contains("Read-only"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn above_composer_notice_does_not_replace_route_footer_or_menu_hint() {
        let (app, chat) = test_chat(24);
        let chat = chat.borrow();
        let old_footer = chat.shell.footer.text();
        assert!(old_footer.contains("Ctrl+P commands"));
        chat.notice(&app, "Reply could not be displayed");
        let warning = app.render().text();
        assert!(warning.contains("Reply could not be displayed"));
        assert!(warning.contains(&old_footer));
        let status = chat.shell.status.widget().rect();
        assert_eq!(status.screen_y + 1.0, chat.shell.composer.rect().screen_y);
        app.resize(80, 7);
        chat.shell.resize(80, 7);
        let compact = app.render().text();
        assert_eq!(compact.matches("Reply could not be displayed").count(), 1);
        assert!(compact.contains(&old_footer));
        let status = chat.shell.status.widget().rect();
        assert_eq!(status.screen_y + 1.0, chat.shell.composer.rect().screen_y);
        app.resize(80, 24);
        chat.shell.resize(80, 24);
        app.render();
        assert!(chat.shell.status.widget().is_visible());
        chat.notice(&app, "");
        assert!(!chat.shell.status.widget().is_visible());
        assert_eq!(chat.shell.footer.text(), old_footer);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn activity_categories_render_in_transcript_without_replacing_work_status() {
        let (app, chat) = test_chat(24);
        let chat_state = chat.clone();
        let (tx, rx) = mpsc::sync_channel(8);
        let mut chat = chat.borrow_mut();
        idle_worker(&app, &mut chat);
        chat.running.as_mut().unwrap().rx = rx;
        let baseline = chat.shell.transcript.children().len();
        let send = |sequence, event| {
            tx.send(Update::event(
                StreamEnvelope {
                    version: 1,
                    sequence,
                    event,
                },
                Instant::now(),
            ))
            .unwrap();
        };
        send(
            1,
            StreamEvent::TurnStarted {
                task_id: "task".into(),
                turn_id: "turn".into(),
            },
        );
        send(
            2,
            StreamEvent::TaskPhaseChanged {
                task_id: "task".into(),
                turn_id: "turn".into(),
                decision: 1,
                phase: TaskPhase::ContextCompacted,
            },
        );
        send(
            3,
            StreamEvent::TaskActivityRecorded {
                task_id: "task".into(),
                turn_id: "turn".into(),
                activity_position: 1,
                kind: rejentt::task_lifecycle::TaskActivityKind::FileRead,
                invocation_id: None,
                tool_call_id: None,
            },
        );
        chat.drain(&app);
        assert_eq!(chat.shell.transcript.children().len(), baseline + 1);
        let frame = app.render().text();
        assert!(frame.contains("Observation context compacted"), "{frame}");
        assert!(!frame.contains("File read"), "{frame}");
        assert!(!chat.shell.footer.text().contains("Ctrl+Shift+D details"));
        drop(chat);
        let mut chat = chat_state.borrow_mut();
        chat.cancel(&app);
        assert!(app.render().text().contains("Cancelling"));
        send(
            4,
            StreamEvent::TaskOutcome {
                task_id: "task".into(),
                turn_id: "turn".into(),
                outcome: TaskInvocationOutcome::Cancelled,
            },
        );
        chat.drain(&app);
        assert!(!app.render().text().contains("Cancelling"));
        assert!(app.render().text().contains("File read"));
        assert_eq!(chat.shell.transcript.children().len(), baseline + 1);
        assert!(chat.running.as_ref().unwrap().elapsed_success.is_none());
        assert!(!app.render().text().contains("Worked for"));
        drop(tx);
        chat.drain(&app);
        assert!(chat.running.is_none());
        assert_eq!(chat.shell.transcript.children().len(), baseline + 1);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn settled_process_is_rendered_once_with_authoritative_safe_details() {
        let (app, chat) = test_chat(24);
        let (tx, rx) = mpsc::sync_channel(8);
        let mut chat = chat.borrow_mut();
        idle_worker(&app, &mut chat);
        chat.running.as_mut().unwrap().rx = rx;
        let baseline = chat.shell.transcript.children().len();
        let send = |sequence, event| {
            tx.send(Update::event(
                StreamEnvelope {
                    version: 1,
                    sequence,
                    event,
                },
                Instant::now(),
            ))
            .unwrap();
        };
        send(
            1,
            StreamEvent::TurnStarted {
                task_id: "task".into(),
                turn_id: "turn".into(),
            },
        );
        send(
            2,
            StreamEvent::TaskProcessSettled {
                task_id: "task".into(),
                turn_id: "turn".into(),
                run_id: "00000000-0000-4000-8000-000000000001".into(),
                profile: rejentt::ProcessExecutionProfile::OfflineReadOnlyExecV1,
                outcome: rejentt::ProcessOutcome::Exited(0),
                cleanup_confirmed: true,
                recovery_hold: false,
                retained_output_bytes: 12,
                truncated: false,
            },
        );
        send(
            3,
            StreamEvent::TaskActivityRecorded {
                task_id: "task".into(),
                turn_id: "turn".into(),
                activity_position: 1,
                kind: rejentt::task_lifecycle::TaskActivityKind::OfflineReadOnlyExecFinished,
                invocation_id: None,
                tool_call_id: None,
            },
        );
        send(
            4,
            StreamEvent::TaskActivityRecorded {
                task_id: "task".into(),
                turn_id: "turn".into(),
                activity_position: 2,
                kind: rejentt::task_lifecycle::TaskActivityKind::ActionFailed,
                invocation_id: None,
                tool_call_id: None,
            },
        );
        send(
            5,
            StreamEvent::TaskActivityRecorded {
                task_id: "task".into(),
                turn_id: "turn".into(),
                activity_position: 3,
                kind: rejentt::task_lifecycle::TaskActivityKind::OfflineReadOnlyExecFinished,
                invocation_id: None,
                tool_call_id: None,
            },
        );
        send(
            6,
            StreamEvent::TaskOutcome {
                task_id: "task".into(),
                turn_id: "turn".into(),
                outcome: TaskInvocationOutcome::Failed,
            },
        );
        chat.drain(&app);
        assert_eq!(chat.shell.transcript.children().len(), baseline + 1);
        let frame = app.render();
        assert_eq!(
            frame.text().matches("? Read-only command").count(),
            1,
            "{}",
            frame.text()
        );
        assert!(
            frame.text().contains("Workspace action"),
            "{}",
            frame.text()
        );
        assert!(!frame.text().contains("Cleanup: confirmed"));
        drop(chat);
        app.press("ctrl+shift+d");
        let frame = app.render();
        assert!(frame.text().contains("Offline/read-only command"));
        assert!(frame.text().contains("Retained output: 12 bytes"));
        assert!(frame.text().contains("Cleanup: confirmed"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn continued_turn_keeps_prior_activity_and_settled_process_rows() {
        let (app, chat) = test_chat(24);
        let (tx, rx) = mpsc::sync_channel(8);
        let mut chat = chat.borrow_mut();
        idle_worker(&app, &mut chat);
        chat.running.as_mut().unwrap().rx = rx;
        let baseline = chat.shell.transcript.children().len();
        let send = |sequence, event| {
            tx.send(Update::event(
                StreamEnvelope {
                    version: 1,
                    sequence,
                    event,
                },
                Instant::now(),
            ))
            .unwrap();
        };
        send(
            1,
            StreamEvent::TurnStarted {
                task_id: "task".into(),
                turn_id: "first-turn".into(),
            },
        );
        send(
            2,
            StreamEvent::TaskProcessSettled {
                task_id: "task".into(),
                turn_id: "first-turn".into(),
                run_id: "00000000-0000-4000-8000-000000000001".into(),
                profile: rejentt::ProcessExecutionProfile::OfflineReadOnlyExecV1,
                outcome: rejentt::ProcessOutcome::Exited(0),
                cleanup_confirmed: true,
                recovery_hold: false,
                retained_output_bytes: 12,
                truncated: false,
            },
        );
        send(
            3,
            StreamEvent::TaskActivityRecorded {
                task_id: "task".into(),
                turn_id: "first-turn".into(),
                activity_position: 1,
                kind: rejentt::task_lifecycle::TaskActivityKind::OfflineReadOnlyExecFinished,
                invocation_id: None,
                tool_call_id: None,
            },
        );
        send(
            4,
            StreamEvent::TurnStarted {
                task_id: "task".into(),
                turn_id: "second-turn".into(),
            },
        );
        send(
            5,
            StreamEvent::TaskActivityRecorded {
                task_id: "task".into(),
                turn_id: "second-turn".into(),
                activity_position: 2,
                kind: rejentt::task_lifecycle::TaskActivityKind::FileRead,
                invocation_id: None,
                tool_call_id: None,
            },
        );
        send(
            6,
            StreamEvent::TaskOutcome {
                task_id: "task".into(),
                turn_id: "second-turn".into(),
                outcome: TaskInvocationOutcome::Failed,
            },
        );
        chat.drain(&app);
        let frame = app.render();
        assert_eq!(chat.shell.transcript.children().len(), baseline + 2);
        assert!(frame.text().contains("File read"), "{}", frame.text());
        assert!(chat.shell.footer.text().contains("Ctrl+Shift+D details"));
        drop(chat);
        app.press("ctrl+shift+d");
        let frame = app.render();
        assert!(frame.text().contains("Retained output: 12 bytes"));
        assert!(frame.text().contains("Cleanup: confirmed"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn all_settled_process_details_can_be_opened_and_collapsed() {
        let (app, chat) = test_chat(24);
        let (tx, rx) = mpsc::sync_channel(8);
        let mut chat = chat.borrow_mut();
        idle_worker(&app, &mut chat);
        chat.running.as_mut().unwrap().rx = rx;
        let baseline = chat.shell.transcript.children().len();
        let send = |sequence, event| {
            tx.send(Update::event(
                StreamEnvelope {
                    version: 1,
                    sequence,
                    event,
                },
                Instant::now(),
            ))
            .unwrap();
        };
        send(
            1,
            StreamEvent::TurnStarted {
                task_id: "task".into(),
                turn_id: "turn".into(),
            },
        );
        for (sequence, run_id, retained_output_bytes, cleanup_confirmed, recovery_hold) in [
            (2, "00000000-0000-4000-8000-000000000001", 12, true, false),
            (3, "00000000-0000-4000-8000-000000000002", 34, false, true),
        ] {
            send(
                sequence,
                StreamEvent::TaskProcessSettled {
                    task_id: "task".into(),
                    turn_id: "turn".into(),
                    run_id: run_id.into(),
                    profile: rejentt::ProcessExecutionProfile::OfflineReadOnlyExecV1,
                    outcome: rejentt::ProcessOutcome::Exited(0),
                    cleanup_confirmed,
                    recovery_hold,
                    retained_output_bytes,
                    truncated: recovery_hold,
                },
            );
        }
        for (sequence, activity_position) in [(4, 1), (5, 2)] {
            send(
                sequence,
                StreamEvent::TaskActivityRecorded {
                    task_id: "task".into(),
                    turn_id: "turn".into(),
                    activity_position,
                    kind: rejentt::task_lifecycle::TaskActivityKind::OfflineReadOnlyExecFinished,
                    invocation_id: None,
                    tool_call_id: None,
                },
            );
        }
        send(
            6,
            StreamEvent::TaskOutcome {
                task_id: "task".into(),
                turn_id: "turn".into(),
                outcome: TaskInvocationOutcome::Succeeded,
            },
        );
        chat.drain(&app);
        assert_eq!(chat.shell.transcript.children().len(), baseline + 1);
        assert_eq!(chat.tool_calls.len(), 2);
        assert!(chat.shell.footer.text().contains("Ctrl+Shift+D details"));
        drop(chat);
        app.press("ctrl+shift+d");
        let expanded = app.render().text();
        assert!(expanded.contains("Retained output: 12 bytes"), "{expanded}");
        assert!(expanded.contains("Retained output: 34 bytes"), "{expanded}");
        assert!(expanded.contains("Cleanup: confirmed"), "{expanded}");
        assert!(expanded.contains("Recovery hold: active"), "{expanded}");
        app.press("ctrl+shift+d");
        let collapsed = app.render().text();
        assert!(
            !collapsed.contains("Retained output: 12 bytes"),
            "{collapsed}"
        );
        assert!(
            !collapsed.contains("Retained output: 34 bytes"),
            "{collapsed}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn retained_process_details_are_bounded_and_recent_entries_still_toggle() {
        let (app, chat_rc) = test_chat(24);
        let window_entries = history::Budget::for_screen(app.size()).entries;
        let settlement_count = window_entries + 2;
        let (tx, rx) = mpsc::sync_channel(settlement_count * 2 + 4);
        let mut chat = chat_rc.borrow_mut();
        idle_worker(&app, &mut chat);
        chat.running.as_mut().unwrap().rx = rx;
        let baseline = chat.shell.transcript.children().len();
        let mut sequence = 1;
        let send = |sequence, event| {
            tx.send(Update::event(
                StreamEnvelope {
                    version: 1,
                    sequence,
                    event,
                },
                Instant::now(),
            ))
            .unwrap();
        };
        send(
            sequence,
            StreamEvent::TurnStarted {
                task_id: "task".into(),
                turn_id: "turn".into(),
            },
        );
        sequence += 1;
        for retained_output_bytes in 1..=settlement_count {
            send(
                sequence,
                StreamEvent::TaskProcessSettled {
                    task_id: "task".into(),
                    turn_id: "turn".into(),
                    run_id: format!("00000000-0000-4000-8000-{retained_output_bytes:012}"),
                    profile: rejentt::ProcessExecutionProfile::OfflineReadOnlyExecV1,
                    outcome: rejentt::ProcessOutcome::Exited(0),
                    cleanup_confirmed: true,
                    recovery_hold: false,
                    retained_output_bytes,
                    truncated: false,
                },
            );
            sequence += 1;
        }
        for _ in 0..settlement_count {
            send(
                sequence,
                StreamEvent::TaskActivityRecorded {
                    task_id: "task".into(),
                    turn_id: "turn".into(),
                    activity_position: sequence,
                    kind: rejentt::task_lifecycle::TaskActivityKind::OfflineReadOnlyExecFinished,
                    invocation_id: None,
                    tool_call_id: None,
                },
            );
            sequence += 1;
        }
        send(
            sequence,
            StreamEvent::TaskOutcome {
                task_id: "task".into(),
                turn_id: "turn".into(),
                outcome: TaskInvocationOutcome::Succeeded,
            },
        );
        for _ in 0..=settlement_count {
            chat.drain(&app);
        }
        assert_eq!(chat.shell.transcript.children().len(), baseline + 1);
        assert_eq!(chat.tool_calls.len(), window_entries);
        assert!(chat.tool_calls.iter().all(|call| call.has_details()));
        assert!(chat.shell.footer.text().contains("Ctrl+Shift+D details"));
        drop(chat);

        app.press("ctrl+shift+d");
        let expanded = app.render().text();
        assert!(
            expanded.contains(&format!("Retained output: {settlement_count} bytes")),
            "{expanded}"
        );
        app.press("ctrl+shift+d");
        let collapsed = app.render().text();
        assert!(
            !collapsed.contains(&format!("Retained output: {settlement_count} bytes")),
            "{collapsed}"
        );
    }

    #[test]
    fn projection_rejects_preview_foreign_and_stale_usage_and_stops_on_outcome() {
        let mut projection = Projection::default();
        assert!(!projection.accept(&StreamEvent::TextDelta {
            item_id: "decision".into(),
            text: "not an assistant reply".into(),
        }));
        assert!(projection.accept(&StreamEvent::TurnStarted {
            task_id: "task".into(),
            turn_id: "turn".into(),
        }));
        let report = |task: &str, decision| StreamEvent::TaskModelUsageFinal {
            task_id: task.into(),
            turn_id: "turn".into(),
            decision,
            attempt: 1,
            provider: "fixture".into(),
            model: "fixture".into(),
            prompt_tokens: Some(0),
            completion_tokens: None,
            total_tokens: None,
            cached_prompt_tokens: None,
            reasoning_completion_tokens: None,
        };
        assert!(!projection.accept(&report("other", 9)));
        assert!(projection.accept(&report("task", 2)));
        assert_eq!(
            projection.usage.as_deref(),
            Some("Reported decision 2: in 0 · out ? · total ?")
        );
        assert!(!projection.accept(&report("task", 1)));
        assert!(!projection.accept(&StreamEvent::TurnStarted {
            task_id: "task".into(),
            turn_id: "turn".into(),
        }));
        assert!(projection.usage.is_some());
        assert!(projection.accept(&StreamEvent::TurnStarted {
            task_id: "task".into(),
            turn_id: "next".into(),
        }));
        assert!(projection.usage.is_none());
        assert!(projection.accept(&StreamEvent::TaskOutcome {
            task_id: "task".into(),
            turn_id: "next".into(),
            outcome: TaskInvocationOutcome::Cancelled,
        }));
        assert!(!projection.accept(&report("task", 3)));
    }

    #[test]
    fn measured_usage_projection_ignores_foreign_and_replayed_snapshots() {
        use rejentt::core::usage::{DecisionUsage, ReportedTokens, RequestContextUsage};
        let mut p = Projection {
            session: Some("owner".into()),
            ..Projection::default()
        };
        assert!(p.accept(&StreamEvent::TurnStarted {
            task_id: "task".into(),
            turn_id: "turn".into()
        }));
        let tokens = ReportedTokens {
            input: Some(7),
            output: Some(2),
            total: Some(9),
        };
        let usage = DecisionUsage {
            decisions: 1,
            reported: tokens,
        };
        let event = |session_id: &str, decision| StreamEvent::TaskUsageSnapshot {
            session_id: session_id.into(),
            task_id: "task".into(),
            turn_id: "turn".into(),
            decision,
            last: tokens,
            turn: usage,
            session: usage,
            untracked_prior_turns: 1,
            context: RequestContextUsage {
                reported_input_tokens: Some(7),
                declared_window_tokens: Some(10),
                estimated_remaining_tokens: Some(3),
                projected_with_summary: true,
            },
        };
        assert!(!p.accept(&event("owner", 1)));
        assert!(p.accept(&StreamEvent::TaskPhaseChanged {
            task_id: "task".into(),
            turn_id: "turn".into(),
            decision: 1,
            phase: TaskPhase::SelectingAction
        }));
        let sample = |owner: &str, decision| StreamEvent::TaskUsageProgress {
            session_id: owner.into(),
            task_id: "task".into(),
            turn_id: "turn".into(),
            decision,
            reported: rejentt::core::usage::ReportedTokens {
                input: Some(7),
                output: None,
                total: None,
            },
            estimated_remaining_tokens: None,
        };
        assert!(!p.accept(&sample("other", 1)));
        assert!(!p.accept(&sample("owner", 2)));
        assert!(p.accept(&sample("owner", 1)));
        assert_eq!(
            p.token_label.as_deref(),
            Some("7 input tokens · current decision")
        );
        assert!(!p.accept(&event("other", 1)));
        assert!(p.accept(&event("owner", 1)));
        assert!(!p.accept(&sample("owner", 1)));
        assert!(!p.accept(&event("owner", 1)));
        assert_eq!(p.token_label.as_deref(), Some("9 tokens · last decision"));
        assert_eq!(
            p.usage.as_deref(),
            Some("Turn 9 · tracked 9 · Last input 7 · ~3 left · Compacted")
        );
        let settled = (p.token_label.clone(), p.usage.clone());
        for decision in [2, 3] {
            assert!(p.accept(&StreamEvent::TaskPhaseChanged {
                task_id: "task".into(),
                turn_id: "turn".into(),
                decision,
                phase: TaskPhase::SelectingAction,
            }));
            assert_eq!((&p.token_label, &p.usage), (&settled.0, &settled.1));
            assert!(p.accept(&sample("owner", decision)));
        }
        assert!(p.accept(&StreamEvent::TaskOutcome {
            task_id: "task".into(),
            turn_id: "turn".into(),
            outcome: TaskInvocationOutcome::Failed,
        }));
        assert_eq!((p.token_label.clone(), p.usage.clone()), settled);
        assert!(!p.accept(&sample("owner", 3)));
    }

    #[test]
    fn phases_require_active_identity_and_monotonic_decision_stage() {
        let mut projection = Projection::default();
        let phase = |task: &str, turn: &str, decision, phase| StreamEvent::TaskPhaseChanged {
            task_id: task.into(),
            turn_id: turn.into(),
            decision,
            phase,
        };
        assert!(!projection.accept(&phase("task", "turn", 1, TaskPhase::SelectingAction)));
        assert!(projection.accept(&StreamEvent::TurnStarted {
            task_id: "task".into(),
            turn_id: "turn".into(),
        }));
        assert!(!projection.accept(&phase("other", "turn", 1, TaskPhase::SelectingAction)));
        assert!(!projection.accept(&phase("task", "other", 1, TaskPhase::SelectingAction)));
        assert!(projection.accept(&phase("task", "turn", 1, TaskPhase::SelectingAction)));
        assert!(projection.accept(&phase("task", "turn", 1, TaskPhase::ContextCompacted)));
        let selected = TaskPhase::ActionSelected {
            operation: "search_text".into(),
        };
        assert_eq!(phase_label(&selected), "Preparing search");
        assert!(projection.accept(&phase("task", "turn", 1, selected.clone())));
        assert!(!projection.accept(&phase("task", "turn", 1, selected)));
        assert!(!projection.accept(&phase("task", "turn", 1, TaskPhase::SelectingAction)));
        assert!(projection.accept(&phase("task", "turn", 2, TaskPhase::SelectingAction)));
        assert!(projection.accept(&StreamEvent::TaskOutcome {
            task_id: "task".into(),
            turn_id: "turn".into(),
            outcome: TaskInvocationOutcome::Cancelled,
        }));
        assert!(!projection.accept(&phase("task", "turn", 3, TaskPhase::SelectingAction)));
    }

    #[test]
    fn incomplete_delivery_can_reconcile_only_the_host_result() {
        let reply = rejentt::cli::TuiFinalMessage {
            session_id: "00000000-0000-4000-8000-000000000001".parse().unwrap(),
            task_id: "00000000-0000-4000-8000-000000000002".parse().unwrap(),
            turn_id: "00000000-0000-4000-8000-000000000003".parse().unwrap(),
            text: "canonical answer".into(),
            truncated: false,
        };
        let mut result = TuiMessageTurn {
            exit_code: 0,
            final_message: Some(reply.clone()),
            event_delivery_error: None,
        };
        let mut projection = Projection::default();
        assert_eq!(terminal_outcome(&projection, &result), None);
        assert!(!reply_matches(&projection, &reply, false));
        result.event_delivery_error = Some(io::ErrorKind::BrokenPipe.into());
        assert_eq!(
            terminal_outcome(&projection, &result),
            Some(TaskInvocationOutcome::Succeeded)
        );
        assert!(reply_matches(&projection, &reply, true));
        projection.task = Some("foreign task".into());
        assert!(!reply_matches(&projection, &reply, true));
        projection.task = Some(reply.task_id.to_string());
        projection.terminal = Some(("foreign turn".into(), TaskInvocationOutcome::Cancelled));
        assert!(!reply_matches(&projection, &reply, true));
        assert_eq!(
            terminal_outcome(&projection, &result),
            Some(TaskInvocationOutcome::Cancelled)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn queued_draft_is_visible_and_recovery_preserves_newer_draft() {
        let app = opentui::testing::TestApp::new(80, 24);
        let path = std::env::current_dir().unwrap();
        let shell = Shell::mount(&app, &path, None);
        let route = SessionModelRoute {
            provider: "ollama".into(),
            model: "fixture".into(),
            connection_binding: None,
        };
        let host = Host {
            workspace: LocalReadWorkspace::capture(&path).unwrap(),
            route: Some(route.clone()),
            follow_ups: SessionFollowUpQueue::default(),
            active_chat: None,
            recent_sessions: Vec::new(),
            session_list_available: true,
            skipped_sessions: 0,
        };
        let chat = Chat::install(&app, shell, host);
        let (_send, rx) = mpsc::channel();
        let mut state = chat.borrow_mut();
        state.running = Some(Running {
            route,
            rx,
            cancellation: LocalReadCancellation::default(),
            worker: thread::spawn(|| {}),
            prompt: View::new(&app),
            prompt_time: None,
            started: None,
            elapsed_success: None,
            submitted: None,
            projection: Projection::default(),
            pending_finish: None,
            assistant: None,
            activity_slot: None,
            activity_slot_index: None,
            assistant_visible: false,
            assistant_blocked: false,
            assistant_decision: None,
        });
        state.shell.draft.set_text("queued draft");
        state.queue_draft(&app);
        assert_eq!(state.shell.draft.text(), "");
        assert!(state
            .shell
            .follow_up
            .text()
            .contains("Queued next request: queued draft"));
        state.shell.draft.set_text("newer draft");
        state.cancel(&app);
        state.recover_follow_up(&app);
        assert_eq!(state.shell.draft.text(), "newer draft");
        assert!(state.shell.follow_up.text().contains("Held request"));
        state.shell.draft.set_text("");
        state.recover_follow_up(&app);
        assert_eq!(state.shell.draft.text(), "queued draft");
        assert_eq!(state.shell.follow_up.text(), "");
    }

    #[test]
    fn stalled_worker_does_not_block_terminal_exit() {
        let (release, blocked) = mpsc::channel::<()>();
        let (done, finished) = mpsc::channel::<()>();
        let worker = thread::spawn(move || {
            let _ = blocked.recv();
            let _ = done.send(());
        });
        let start = Instant::now();
        finish_worker_on_exit(worker);
        assert!(start.elapsed() < Duration::from_secs(2));
        release.send(()).unwrap();
        finished.recv_timeout(Duration::from_secs(2)).unwrap();
    }

    #[test]
    fn terminal_text_is_filtered_without_changing_normal_unicode() {
        assert_eq!(safe_text("ภาษาไทย\nok"), "ภาษาไทย\nok");
        assert_eq!(safe_text("bad\x1b[0m\u{202e}"), "bad[0m");
    }
}
