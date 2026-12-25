//! Opt-in local chat pilot. All task effects stay in the existing authorized
//! host; the UI receives its typed metadata and correlated canonical answer.
//! Retained conversation and task effects are owned by the shared host.

use crate::motion::title::{TitleMode, TitleStatus};
use crate::{
    provider_menu::{
        Command, FollowUpBehavior, FollowUpCapabilities, MenuAction, ProviderMenu, SlashMenu,
    },
    streaming_presentation::AssistantMessage,
    Shell,
};
use opentui::prelude::*;
#[cfg(not(all(target_os = "linux", feature = "managed-network-runtime")))]
use rejentt::cli::run_retained_tui_streaming_message_events;
use rejentt::cli::{
    session_model_default, tui_full_access_supported, tui_reasoning_options, ChatSession,
    LocalReadCancellation, LocalReadWorkspace, TuiFullAccessSession, TuiMessageTurn, TuiReasoning,
    TuiReasoningState, TuiSandboxScope, TuiWorkModeState,
};
use rejentt::frontend::session_model::{SessionModelDefault, SessionModelRoute};
use rejentt::frontend::turn_control::{LaunchOutcome, SessionFollowUpQueue};
use rejentt::streaming::{StreamEnvelope, StreamEvent, TaskInvocationOutcome, TaskPhase};
use std::cell::RefCell;
use std::collections::BTreeSet;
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
const MAX_INVOCATIONS: usize = 32;
const MAX_REPLY_BYTES: usize = 16 * 1024;
const SHUTDOWN_GRACE: Duration = Duration::from_millis(250);

pub(crate) struct Host {
    workspace: LocalReadWorkspace,
    retained: Arc<Mutex<Option<ChatSession>>>,
    route: Option<SessionModelRoute>,
    follow_ups: SessionFollowUpQueue,
}

impl Host {
    pub(crate) fn capture(workspace: &Path) -> io::Result<Self> {
        let route = match session_model_default()? {
            SessionModelDefault::Manual(route) => Some(route),
            SessionModelDefault::Unconfigured | SessionModelDefault::Automatic => None,
        };
        Ok(Self {
            workspace: LocalReadWorkspace::capture_session(workspace)?,
            retained: Arc::default(),
            route,
            follow_ups: SessionFollowUpQueue::default(),
        })
    }
}

enum Update {
    Event(StreamEnvelope, Instant),
    Finished(io::Result<TuiMessageTurn>),
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    QualifiedNetworkSession(uuid::Uuid),
    CheckpointWarning,
    BackgroundSettlements(Vec<BackgroundSettlementPresentation>),
    Approval {
        task_id: String,
        turn_id: String,
        preview: String,
        expires_at: Instant,
        response: SyncSender<bool>,
    },
    #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
    QualifiedNetworkApproval(crate::qualified_network_approval::PendingNetworkApproval),
}

#[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
fn relay_qualified_network_owner(
    tx: &SyncSender<Update>,
    pending: crate::qualified_network_approval::PendingNetworkApproval,
    cancelled: &std::sync::atomic::AtomicBool,
    host_cancelled: &LocalReadCancellation,
) -> io::Result<()> {
    if cancelled.load(std::sync::atomic::Ordering::SeqCst)
        || host_cancelled.requested()
        || !pending.is_live()
    {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "network owner inactive",
        ));
    }
    tx.try_send(Update::QualifiedNetworkApproval(pending))
        .map_err(|_| io::Error::other("typed owner queue is full or disconnected"))
}

enum PendingApproval {
    Action(Instant, SyncSender<bool>),
    #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
    QualifiedNetwork(crate::qualified_network_approval::PendingNetworkApproval),
}

impl PendingApproval {
    fn deny(self) {
        match self {
            Self::Action(_, response) => {
                let _ = response.try_send(false);
            }
            #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
            Self::QualifiedNetwork(pending) => {
                let identity = pending.view().identity;
                let _ = pending.respond(identity, false);
            }
        }
    }
}

#[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
fn qualified_network_current(
    running: &Running,
    pending: &crate::qualified_network_approval::PendingNetworkApproval,
) -> bool {
    let identity = pending.view().identity;
    // The independently trusted host scope is bound separately from the held
    // request; linked qualification obtains it directly from the Core probe.
    running.projection.qualified_network_session == Some(identity.session_id)
        && running.projection.task.as_deref() == Some(identity.current_task.to_string().as_str())
        && running.projection.turn.as_deref() == Some(identity.current_turn.to_string().as_str())
        && running.projection.terminal.is_none()
        && running.pending_finish.is_none()
        && !running.cancellation.requested()
        && pending.is_live()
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
    assistant_visible: bool,
    assistant_blocked: bool,
    assistant_decision: Option<u64>,
    pending_finish: Option<io::Result<TuiMessageTurn>>,
    checkpoint_warning: bool,
}

#[derive(Default)]
struct Projection {
    task: Option<String>,
    turn: Option<String>,
    #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
    qualified_network_session: Option<uuid::Uuid>,
    terminal: Option<(String, TaskInvocationOutcome)>,
    last_decision: Option<u64>,
    progress: Option<(u64, u8)>,
    usage: Option<String>,
    token_label: Option<String>,
    settled_runs: BTreeSet<String>,
}

impl Projection {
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
                self.progress = None;
                self.usage = None;
                self.token_label = None;
                self.settled_runs.clear();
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
            StreamEvent::TaskProcessSettled {
                task_id,
                turn_id,
                run_id,
                ..
            } if self.task.as_ref() == Some(task_id) && self.turn.as_ref() == Some(turn_id) => {
                event.is_valid_process_settlement()
                    && self.settled_runs.len() < 64
                    && self.settled_runs.insert(run_id.clone())
            }
            StreamEvent::TaskActivityRecorded { task_id, .. }
                if self.task.as_ref() == Some(task_id) =>
            {
                true
            }
            StreamEvent::TaskOutcome {
                task_id,
                turn_id,
                outcome,
            } if self.task.as_ref() == Some(task_id) && self.turn.as_ref() == Some(turn_id) => {
                self.terminal = Some((turn_id.clone(), *outcome));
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
    Some(format!("{count} · last decision"))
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
// command, path or content and ask the user to approve an unseen change.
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
        WorkspaceAction::ExecCommand { request } => request.approval_summary(),
        WorkspaceAction::WriteStdin {
            session_id, chars, ..
        } => format!("Input to retained process #{session_id}: {chars:?}"),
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

#[cfg(test)]
mod background_output_tests {
    use super::*;
    #[test]
    fn background_output_is_bounded_and_escapes_controls() {
        let visible = escape_background_output("tail\n\x1b[31munsafe\u{202e}direction\r");
        assert!(visible.contains("tail\n"));
        assert!(visible.contains(r"\u{1b}[31munsafe\u{202e}direction\u{d}"));
        assert!(!visible.contains('\x1b'));
        let bounded = escape_background_output(&"a\n".repeat(10_000));
        assert!(bounded.ends_with("[additional captured output omitted from this display]"));
        assert!(bounded.lines().count() <= 258);
    }
}

#[cfg(test)]
mod approval_preview_tests {
    use super::workspace_approval_preview;
    use rejentt::agent_loop::WorkspaceAction;
    use rejentt::HostProcessRequest;

    #[test]
    fn process_approval_shows_the_complete_command_or_declines_unrenderable_intent() {
        let request = HostProcessRequest::new_shell(
            "printf 'hello world'".into(),
            Some("workspace/subdir".into()),
            Some("/bin/sh".into()),
            Some(false),
        )
        .unwrap();
        let preview = workspace_approval_preview(&WorkspaceAction::ExecCommand { request })
            .expect("bounded command intent should be shown");
        assert!(preview.contains("printf 'hello world'"));
        assert!(preview.contains("workspace/subdir"));
        assert!(preview.contains("login: false"));

        let oversized = HostProcessRequest::new_shell(
            format!("printf '{}'", "x".repeat(128)),
            None,
            None,
            Some(true),
        )
        .unwrap();
        assert!(
            workspace_approval_preview(&WorkspaceAction::ExecCommand { request: oversized })
                .is_none()
        );
    }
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
    approval: Option<PendingApproval>,
    full_access_session: TuiFullAccessSession,
    running: Option<Running>,
    timer: Option<TimerId>,
    title: TitleStatus,
    invocations: usize,
    last_unstarted_prompt: Option<View>,
}

impl Chat {
    pub(crate) fn install(app: &App, shell: Shell, host: Host) -> Rc<RefCell<Self>> {
        let mut menu = ProviderMenu::mount(app, &shell);
        menu.set_active_model(host.route.clone());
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
            full_access_session: TuiFullAccessSession::default(),
            running: None,
            timer: None,
            title: TitleStatus::new(app),
            invocations: 0,
            last_unstarted_prompt: None,
        }));
        {
            let mut chat = state.borrow_mut();
            chat.weak_self = Rc::downgrade(&state);
            let mode = chat.mode.selected();
            chat.menu.set_mode(mode);
            let approval = chat.mode.build_approval();
            let sandbox = chat.mode.build_sandbox();
            let network = chat.mode.build_network();
            chat.menu.set_build_approval(approval);
            chat.menu.set_build_sandbox(sandbox);
            chat.menu.set_build_network(network);
            chat.refresh_full_access_availability();
            chat.refresh_access_display();
        }
        let weak = Rc::downgrade(&state);
        state.borrow().menu.on_activate(move |app| {
            if let Some(state) = weak.upgrade() {
                let mut chat = state.borrow_mut();
                if chat.menu.is_open() {
                    chat.activate_menu(app);
                }
            }
        });
        let weak = Rc::downgrade(&state);
        state.borrow().menu.on_dismiss(move |app| {
            if let Some(state) = weak.upgrade() {
                let mut chat = state.borrow_mut();
                if chat.menu.is_open() {
                    chat.close_menu(app);
                }
            }
        });
        let weak = Rc::downgrade(&state);
        state.borrow().menu.on_escape(move |app| {
            if let Some(state) = weak.upgrade() {
                state.borrow_mut().back_or_close_menu(app);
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
                if key.matches("ctrl+c") {
                    cx.prevent_default();
                    cx.stop_propagation();
                    if !chat.menu.clear_filter_or_input(cx.app()) {
                        chat.back_or_close_menu(cx.app());
                    }
                } else if key.matches("esc") {
                    cx.prevent_default();
                    cx.stop_propagation();
                    chat.back_or_close_menu(cx.app());
                } else if key.matches("tab") || key.matches("shift+tab") || key.matches("backtab") {
                    cx.prevent_default();
                    cx.stop_propagation();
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
                } else if key.matches("enter") {
                    cx.prevent_default();
                    cx.stop_propagation();
                    chat.activate_menu(cx.app());
                }
                return;
            }
            if key.matches("ctrl+p") {
                cx.prevent_default();
                cx.stop_propagation();
                let mut chat = keys.borrow_mut();
                chat.slash.close(cx.app());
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
            if key.matches("enter") && keys.borrow().shell.draft.is_focused() {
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
            } else if cfg!(windows) && key.matches("esc") {
                // Preserve the native Windows session's idle Escape exit.
                cx.prevent_default();
                cx.stop_propagation();
                keys.borrow_mut().title.set(cx.app(), TitleMode::Idle);
                cx.app().quit();
            }
        });
        state
    }

    pub(crate) fn resize_menu(&self, app: &App, cols: u16, rows: u16) {
        self.menu.resize_with_app(app, cols, rows);
    }

    fn show_background(&mut self, app: &App) -> bool {
        if self.running.is_some() {
            self.notice(app, "Background controls unavailable while working");
            return false;
        }
        let result = (|| -> io::Result<_> {
            let retained = self
                .host
                .retained
                .try_lock()
                .map_err(|_| io::Error::other("chat host busy"))?;
            match retained.as_ref() {
                Some(chat) => chat.background_processes(),
                None => Ok(Vec::new()),
            }
        })();
        match result {
            Ok(processes) => {
                self.menu.show_background(app, &processes);
                true
            }
            Err(_) => {
                self.notice(app, "Background process state unavailable");
                false
            }
        }
    }

    fn close_background(&mut self, app: &App, id: Option<i32>) -> bool {
        let result = (|| -> io::Result<_> {
            let mut retained = self
                .host
                .retained
                .try_lock()
                .map_err(|_| io::Error::other("chat host busy"))?;
            let Some(chat) = retained.as_mut() else {
                return Ok((Vec::new(), true, true));
            };
            let closed = chat.close_background_processes(id)?;
            let mut results = chat.take_background_settlements();
            results.extend(closed);
            let healthy = !chat.background_cleanup_pending();
            // Save/clear the durable marker only after actual cleanup. A save
            // failure must not erase the observed process result.
            let saved = chat.save().is_ok();
            Ok((results, healthy, saved))
        })();
        match result {
            Ok((results, healthy, saved)) => {
                let matched = !results.is_empty();
                for settlement in results {
                    if let Some(presentation) = background_settlement_presentation(&settlement) {
                        add_background_settlement(app, &self.shell.transcript, presentation);
                    }
                }
                self.shell.resize(app.size().0, app.size().1);
                if !healthy {
                    self.notice(app, "Background cleanup unconfirmed · transition blocked");
                    false
                } else if !saved {
                    self.notice(
                        app,
                        "Background cleanup checkpoint unavailable · transition blocked",
                    );
                    false
                } else {
                    if id.is_some() && !matched {
                        self.notice(app, "Selected process is no longer retained");
                    }
                    true
                }
            }
            Err(_) => {
                self.notice(app, "Background cleanup unavailable · transition blocked");
                false
            }
        }
    }

    fn activate_menu(&mut self, app: &App) {
        match self.menu.activate(app) {
            MenuAction::Stay => {}
            MenuAction::Close => self.close_menu(app),
            MenuAction::Select(route) => {
                if self.running.is_none() {
                    if self.host.route.as_ref() != Some(&route) {
                        let same_verified_connection =
                            self.host.route.as_ref().is_some_and(|old| {
                                old.provider == route.provider
                                    && old.connection_binding.is_some()
                                    && old.connection_binding == route.connection_binding
                            });
                        if (!same_verified_connection
                            || self.mode.build_sandbox() == TuiSandboxScope::DangerFullAccess)
                            && !self.close_background(app, None)
                        {
                            return;
                        }
                        self.full_access_session.revoke();
                        if self.mode.build_sandbox() == TuiSandboxScope::DangerFullAccess {
                            self.mode
                                .select_build_sandbox(TuiSandboxScope::Workspace)
                                .expect("workspace scope permits the current network policy");
                            self.menu.set_build_sandbox(self.mode.build_sandbox());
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
                    if self.mode.selected() != mode && !self.close_background(app, None) {
                        return;
                    }
                    if let Ok(selected) = self.mode.select(mode, true) {
                        self.menu.set_mode(selected);
                        self.close_menu(app);
                        self.refresh_access_display();
                    }
                }
            }
            MenuAction::SetApprovalMode(approval) => {
                if self.running.is_some()
                    || (self.mode.build_approval() != approval && !self.close_background(app, None))
                    || self.mode.select_build_approval(approval, true).is_err()
                {
                    return;
                }
                self.menu.set_build_approval(approval);
                self.close_menu(app);
                self.refresh_access_display();
            }
            MenuAction::SetSandboxScope(scope) => {
                if self.running.is_some()
                    || (scope == TuiSandboxScope::DangerFullAccess && !self.full_access_available())
                {
                    return;
                }
                let previous_sandbox = self.mode.build_sandbox();
                if previous_sandbox != scope && !self.close_background(app, None) {
                    return;
                }
                if let Err(error) = self.mode.select_build_sandbox(scope) {
                    self.notice(app, error.to_string());
                    return;
                }
                if scope == TuiSandboxScope::DangerFullAccess {
                    let granted = self.host.route.as_ref().is_some_and(|route| {
                        self.full_access_session
                            .authorize_selection(&self.host.workspace, route, self.mode.snapshot())
                            .is_ok()
                    });
                    if !granted {
                        self.mode
                            .select_build_sandbox(previous_sandbox)
                            .expect("restoring the previous sandbox scope is valid");
                        self.notice(
                            app,
                            "danger-full-access could not be granted for this session",
                        );
                        return;
                    }
                } else if previous_sandbox == TuiSandboxScope::DangerFullAccess {
                    self.full_access_session.revoke();
                }
                self.menu.set_build_sandbox(scope);
                self.close_menu(app);
                self.refresh_access_display();
            }
            MenuAction::SetNetworkScope(network) => {
                if self.running.is_some() {
                    return;
                }
                if self.mode.build_network() != network && !self.close_background(app, None) {
                    return;
                }
                if let Err(error) = self.mode.select_build_network(network) {
                    self.notice(app, error.to_string());
                    return;
                }
                self.menu.set_build_network(network);
                self.close_menu(app);
                self.refresh_access_display();
            }
            MenuAction::OpenBackground => {
                self.show_background(app);
            }
            MenuAction::CloseBackground(id) => {
                if self.running.is_none() && self.close_background(app, Some(id)) {
                    self.show_background(app);
                }
            }
            MenuAction::OpenReasoning => {
                self.request_reasoning(app, None);
            }
            MenuAction::SetReasoning(choice) => {
                self.request_reasoning(app, Some(choice));
            }
            MenuAction::ApproveBuild(allowed) => {
                if let Some(approval) = self.approval.take() {
                    match approval {
                        PendingApproval::Action(deadline, response) => {
                            let active = self
                                .running
                                .as_ref()
                                .is_some_and(|run| !run.cancellation.requested());
                            let _ =
                                response.try_send(allowed && active && Instant::now() < deadline);
                        }
                        #[cfg(any(
                            test,
                            all(target_os = "linux", feature = "managed-network-runtime")
                        ))]
                        other => other.deny(),
                    }
                }
                self.close_menu(app);
            }
            #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
            MenuAction::ApproveQualifiedNetwork(allowed) => {
                if let Some(approval) = self.approval.take() {
                    match approval {
                        PendingApproval::QualifiedNetwork(pending) => {
                            let active = self
                                .running
                                .as_ref()
                                .is_some_and(|run| qualified_network_current(run, &pending));
                            let identity = pending.view().identity;
                            let _ = pending.respond(identity, allowed && active);
                        }
                        other => other.deny(),
                    }
                }
                self.close_menu(app);
            }
            MenuAction::SetFollowUp(behavior) => {
                self.follow_up = behavior;
                self.close_menu(app);
            }
        }
    }

    fn back_or_close_menu(&mut self, app: &App) {
        if self.menu.is_open() && !self.menu.back(app) {
            self.close_menu(app);
        }
    }

    fn close_menu(&mut self, app: &App) {
        // Dismissal alone must not erase a completed or failed task status.
        self.menu.close(app);
        if let Some(approval) = self.approval.take() {
            approval.deny();
        }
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
        if !available && self.mode.build_sandbox() == TuiSandboxScope::DangerFullAccess {
            self.mode
                .select_build_sandbox(TuiSandboxScope::Workspace)
                .expect("workspace scope permits the current network policy");
            self.full_access_session.revoke();
            self.menu.set_build_sandbox(self.mode.build_sandbox());
        }
    }

    fn refresh_access_display(&self) {
        let mode = self.mode.selected();
        let sandbox = self.mode.snapshot().effective_sandbox();
        self.shell.set_work_mode(Some(mode.label()), Some(sandbox));
        self.idle_footer();
    }

    fn idle_footer(&self) {
        let mut model = Vec::new();
        let hint = if let Some(route) = &self.host.route {
            model.push(Span::raw(safe_text(&route.model)));
            if let Some(reasoning) = self.shown_reasoning {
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
        self.shell.set_footer_model(model);
        self.shell
            .footer
            .set_text(crate::RejenttDark::shortcut(hint, "Ctrl+P", " commands"));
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
        if owner.cancellation.requested() || self.invocations >= MAX_INVOCATIONS {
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
        if command == Command::Background {
            if self.show_background(app) {
                self.slash.close(app);
                self.shell.draft.set_text("");
            }
            return;
        }
        if command == Command::Reasoning {
            if self.request_reasoning(app, None) {
                self.slash.close(app);
                self.shell.draft.set_text("");
            }
            return;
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
        if chat.invocations >= MAX_INVOCATIONS {
            chat.notice(app, "Pilot history limit · restart to continue");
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
        let retained = Arc::clone(&chat.host.retained);
        let access = chat.mode.snapshot();
        let authorization =
            if access.effective_sandbox() == rejentt::cli::TuiSandboxScope::DangerFullAccess {
                let Ok(proof) = chat
                    .full_access_session
                    .prepare_turn(&workspace, &route, &goal, access)
                else {
                    if !chat.close_background(app, None) {
                        return false;
                    }
                    chat.notice(
                        app,
                        "Select Danger Full Access in Sandbox for this session · draft retained",
                    );
                    return false;
                };
                Some(proof)
            } else {
                None
            };
        let reasoning = chat.reasoning.snapshot(&route);
        let (tx, rx) = mpsc::sync_channel(CHANNEL_CAPACITY);
        let cancellation = LocalReadCancellation::default();
        let worker_control = cancellation.clone();
        let worker_goal = goal.clone();
        let worker_route = route.clone();
        let worker = thread::Builder::new()
            .name("opentui-host".into())
            .spawn(move || {
                let approve: &mut rejentt::cli::TuiActionApproval<'_> =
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
                let result = (|| {
                    // One shared TaskSession is owned by this worker for each
                    // submission, never by renderer widgets. An uncertain
                    // worker panic poisons the host instead of replaying work.
                    let mut retained = retained
                        .lock()
                        .map_err(|_| io::Error::other("retained chat worker failed"))?;
                    if retained.is_none() {
                        *retained = Some(workspace.new_chat()?);
                    }
                    let session = retained.as_mut().expect("initialized retained chat");
                    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
                    tx.try_send(Update::QualifiedNetworkSession(session.thread_id()))
                        .map_err(|_| io::Error::other("typed host context unavailable"))?;
                    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
                    let outcome = {
                        let mut network_owner =
                            |pending, cancelled: &std::sync::atomic::AtomicBool| {
                                relay_qualified_network_owner(
                                    &tx,
                                    pending,
                                    cancelled,
                                    &worker_control,
                                )
                            };
                        rejentt::cli::run_retained_tui_with_network_owner(
                            &workspace,
                            session,
                            &worker_route,
                            &worker_goal,
                            access,
                            reasoning,
                            &worker_control,
                            Some(approve),
                            authorization,
                            &mut |event| {
                                tx.send(Update::Event(event, Instant::now()))
                                    .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
                            },
                            &mut network_owner,
                        )
                    };
                    #[cfg(not(all(target_os = "linux", feature = "managed-network-runtime")))]
                    let outcome = run_retained_tui_streaming_message_events(
                        &workspace,
                        session,
                        &worker_route,
                        &worker_goal,
                        access,
                        reasoning,
                        &worker_control,
                        Some(approve),
                        authorization,
                        &mut |event| {
                            tx.send(Update::Event(event, Instant::now()))
                                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
                        },
                    );
                    let settled: Vec<_> = session
                        .take_background_settlements()
                        .iter()
                        .filter_map(background_settlement_presentation)
                        .collect();
                    if !settled.is_empty() {
                        tx.send(Update::BackgroundSettlements(settled))
                            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                    }
                    let outcome = outcome?;
                    // Checkpoint failure is separate from live terminal outcome:
                    // never obscure completed actions or automatically retry.
                    if outcome.save_error.is_some() {
                        tx.send(Update::CheckpointWarning)
                            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                    }
                    Ok(outcome.turn)
                })();
                let _ = tx.send(Update::Finished(result));
            });
        let Ok(worker) = worker else {
            chat.notice(app, "Could not start task worker");
            return false;
        };
        chat.invocations += 1;
        let time = chat.shell.message_clock.capture(app);
        let prompt = crate::RejenttDark::submitted_prompt(app, &goal, time.as_ref());
        // Keep the submitted text visible in history even if setup fails.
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
            checkpoint_warning: false,
            prompt,
            prompt_time: time,
            submitted: Some(goal),
            projection: Projection::default(),
            assistant: None,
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
        if let Some(running) = &self.running {
            if running.projection.terminal.is_some() || running.pending_finish.is_some() {
                return;
            }
            running.cancellation.request();
            self.shell.status.start(app);
            self.shell.status.update(app, "Cancelling", false);
            let prefix = if running.started.is_none() {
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
    }

    fn drain(&mut self, app: &App) {
        if self
            .approval
            .as_ref()
            .is_some_and(|approval| match approval {
                PendingApproval::Action(deadline, _) => Instant::now() >= *deadline,
                #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
                PendingApproval::QualifiedNetwork(pending) => {
                    Instant::now() >= pending.view().deadline
                        || self
                            .running
                            .as_ref()
                            .is_none_or(|running| !qualified_network_current(running, pending))
                }
            })
        {
            self.close_menu(app);
        }
        for _ in 0..EVENTS_PER_TICK {
            let Some(running) = &mut self.running else {
                return;
            };
            if running.pending_finish.is_some() {
                break;
            }
            match running.rx.try_recv() {
                Ok(Update::Event(envelope, received_at)) => {
                    if !running.projection.accept(&envelope.event) {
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
                            if text.len() > MAX_REPLY_BYTES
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
                            // The 16-KiB total limit is below the 32-KiB paint queue.
                            // The sync_channel provides bounded host backpressure.
                            running.assistant_blocked = message.append(&text).is_err();
                        }
                        event @ StreamEvent::TaskProcessSettled { .. } => {
                            if let Some(label) = process_settlement_label(&event) {
                                add_process_settlement_line(app, &self.shell.transcript, label);
                                self.shell.resize(app.size().0, app.size().1);
                            }
                        }
                        // The history event remains authoritative, but only
                        // phase/outcome signals drive live presentation.
                        StreamEvent::TaskActivityRecorded { .. } => {}
                        StreamEvent::TaskOutcome {
                            turn_id, outcome, ..
                        } => {
                            if outcome == TaskInvocationOutcome::Succeeded
                                && running.projection.turn.as_ref() == Some(&turn_id)
                            {
                                running.elapsed_success = running
                                    .started
                                    .and_then(|start| received_at.checked_duration_since(start));
                            }
                            self.shell.status.stop(app);
                            self.shell.resize(app.size().0, app.size().1);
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
                #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
                Ok(Update::QualifiedNetworkSession(session_id)) => {
                    // Trusted worker binds the retained session before any
                    // TurnStarted; queued network requests cannot mint context.
                    if running.projection.qualified_network_session.is_none()
                        && running.projection.task.is_none()
                    {
                        running.projection.qualified_network_session = Some(session_id);
                    } else if running.projection.qualified_network_session != Some(session_id) {
                        running.cancellation.request();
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
                        self.approval = Some(PendingApproval::Action(expires_at, response));
                    } else {
                        let _ = response.try_send(false);
                    }
                }
                #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
                Ok(Update::QualifiedNetworkApproval(pending)) => {
                    let valid = qualified_network_current(running, &pending)
                        && self.approval.is_none()
                        && !self.menu.is_open();
                    if valid
                        && self
                            .menu
                            .open_qualified_network_approval(app, pending.view())
                    {
                        self.slash.close(app);
                        self.approval = Some(PendingApproval::QualifiedNetwork(pending));
                    } else {
                        PendingApproval::QualifiedNetwork(pending).deny();
                    }
                }
                Ok(Update::BackgroundSettlements(presentations)) => {
                    for presentation in presentations {
                        add_background_settlement(app, &self.shell.transcript, presentation);
                    }
                    self.shell.resize(app.size().0, app.size().1);
                }
                Ok(Update::CheckpointWarning) => {
                    running.checkpoint_warning = true;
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

    fn finish(&mut self, app: &App, result: Option<io::Result<TuiMessageTurn>>) {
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
        let projection = running.projection;
        let submitted = running.submitted;
        drop(running.rx);
        let joined = running.worker.join().is_ok();
        let reported_turn = result.as_ref().and_then(|result| result.as_ref().ok());
        let delivery_incomplete =
            reported_turn.is_some_and(|turn| turn.event_delivery_error.is_some());
        // The budget reservation belongs to an admitted task. A missing UI
        // event alone is not evidence of rejection, nor is a lost worker.
        let rejected_before_start = joined
            && result.is_some()
            && !delivery_incomplete
            && reported_turn.is_none_or(|turn| turn.final_message.is_none())
            && projection.task.is_none()
            && !was_bound;
        let mut label = "Task result unavailable";
        let mut paused = false;
        let mut verified_reply = false;
        let process_cleanup_pending = joined
            && result
                .as_ref()
                .and_then(|result| result.as_ref().err())
                .and_then(io::Error::get_ref)
                .is_some_and(|error| error.is::<rejentt::cli::ChatProcessCleanupPending>());
        let history_connection_refused = joined
            && result
                .as_ref()
                .and_then(|result| result.as_ref().err())
                .and_then(io::Error::get_ref)
                .is_some_and(|error| error.is::<rejentt::cli::ChatConnectionRefused>());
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
        if let (true, Some(Ok(result))) = (joined, result) {
            let outcome = terminal_outcome(&projection, &result);
            match (outcome, result.exit_code) {
                (Some(TaskInvocationOutcome::Succeeded), 0) => {
                    if let Some(reply) = result.final_message.filter(|reply| {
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
                                "Completed · Reply truncated (4096 characters)"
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
                self.invocations = self.invocations.saturating_sub(1);
                if let Some(time) = running.prompt_time {
                    time.detach();
                }
                if launched_follow_up {
                    // The queue owns recovery for this text; do not leave a
                    // duplicate in history or overwrite the current draft.
                    running.prompt.detach();
                    label = if process_cleanup_pending {
                        "Unconfirmed process cleanup · recover before new request"
                    } else if history_connection_refused {
                        "History connection mismatch · select original connection or restart"
                    } else if connection_changed {
                        "Connection changed · reselect in /model"
                    } else {
                        "Queued request not started · check model connection"
                    };
                } else if self.shell.draft.text().is_empty() {
                    running.prompt.detach();
                    self.shell.draft.set_text(&goal);
                    label = if process_cleanup_pending {
                        "Unconfirmed process cleanup · draft restored"
                    } else if history_connection_refused {
                        "History connection mismatch · select original connection or restart · draft restored"
                    } else if connection_changed {
                        "Connection changed · reselect in /model · draft restored"
                    } else {
                        "Task not started · check model connection · draft restored"
                    };
                } else {
                    // Preserve recovery without allowing repeated rejections
                    // to bypass the history bound using provisional widgets.
                    if let Some(previous) = self.last_unstarted_prompt.replace(running.prompt) {
                        previous.detach();
                    }
                    label = if process_cleanup_pending {
                        "Unconfirmed process cleanup · submitted text in history"
                    } else if history_connection_refused {
                        "History connection mismatch · select original connection or restart · submitted text in history"
                    } else if connection_changed {
                        "Connection changed · reselect in /model · submitted text in history"
                    } else {
                        "Task not started · check model connection · submitted text in history"
                    };
                }
            }
        }
        let mut summary = label.to_owned();
        if running.checkpoint_warning {
            if !summary.is_empty() {
                summary.push_str(" · ");
            }
            summary.push_str("Chat checkpoint could not be saved");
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
        if let Some(running) = self.running.as_ref() {
            running.cancellation.request();
        }
        // Resolve the held response before waiting for its worker. The
        // native scene has already closed; do not try to dismiss UI here.
        if let Some(approval) = self.approval.take() {
            approval.deny();
        }
        if let Some(running) = self.running.take() {
            // This executable owns a read-only host worker, not an external
            // process or a persistent agent. Release blocked sends, then
            // bound the wait on exit. A stalled network request may remain
            // in flight until process exit; the task flag prevents dispatch
            // of a late model action. Never claim that it already stopped.
            drop(running.rx);
            finish_worker_on_exit(running.worker);
        }
        match self.host.retained.try_lock() {
            Ok(mut retained) => {
                if let Some(chat) = retained.as_mut() {
                    match chat.close_background_processes(None) {
                        Ok(results) => {
                            for result in results {
                                if let Some(label) = background_settlement_label(&result) {
                                    eprintln!("{label}");
                                }
                            }
                            if chat.background_cleanup_pending() || chat.save().is_err() {
                                eprintln!("Background process lifetime remains pending; cleanup was not verified durably.");
                            }
                        }
                        Err(_) => eprintln!(
                            "Background process lifetime remains pending; cleanup unavailable."
                        ),
                    }
                }
            }
            Err(_) => {
                eprintln!("Background process lifetime remains pending; host worker not settled.")
            }
        }
    }
}

fn finish_worker_on_exit(worker: JoinHandle<()>) {
    let deadline = Instant::now() + SHUTDOWN_GRACE;
    while !worker.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    if worker.is_finished() {
        let _ = worker.join();
    }
    // Dropping the handle detaches the stalled worker only while the
    // executable exits. No further invocation can be started here.
}

fn process_settlement_label(event: &StreamEvent) -> Option<String> {
    let StreamEvent::TaskProcessSettled {
        profile,
        outcome,
        cleanup_confirmed,
        recovery_hold,
        retained_output_bytes,
        truncated,
        ..
    } = event
    else {
        return None;
    };
    format_settlement_label(
        *profile,
        outcome,
        *cleanup_confirmed,
        *recovery_hold,
        *retained_output_bytes,
        *truncated,
    )
}

struct BackgroundSettlementPresentation {
    label: String,
    output: Option<String>,
}

fn background_settlement_presentation(
    result: &rejentt::ProcessResult,
) -> Option<BackgroundSettlementPresentation> {
    Some(BackgroundSettlementPresentation {
        label: background_settlement_label(result)?,
        output: local_background_output(result),
    })
}

// Actual retained process bytes stay local to the user-facing transcript.
// Escape terminal/control/bidi sequences, preserve ordinary newlines,
// and bound independent rendering work even for a very long line or many
// short lines. No raw content is placed in stream events or checkpoints.
fn local_background_output(result: &rejentt::ProcessResult) -> Option<String> {
    match result.combined_output.as_deref() {
        Some(output) if !output.is_empty() => Some(escape_background_output(output)),
        _ if result.stdout.is_empty() && result.stderr.is_empty() => None,
        _ => Some(escape_background_chars(
            "stdout:\n"
                .chars()
                .chain(result.stdout.chars())
                .chain("\nstderr:\n".chars())
                .chain(result.stderr.chars()),
        )),
    }
}

fn escape_background_output(source: &str) -> String {
    escape_background_chars(source.chars())
}

fn escape_background_chars(characters: impl Iterator<Item = char>) -> String {
    const MAX_BYTES: usize = 16 * 1024;
    const MAX_NEWLINES: usize = 256;
    let mut display = String::from("Process output (local):\n");
    let mut newlines = 1;
    let mut omitted = false;
    for character in characters {
        if character == '\n' {
            if newlines >= MAX_NEWLINES || display.len() >= MAX_BYTES {
                omitted = true;
                break;
            }
            display.push('\n');
            newlines += 1;
        } else if character.is_control()
            || matches!(character, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            let escaped: String = character.escape_unicode().collect();
            if display.len() + escaped.len() > MAX_BYTES {
                omitted = true;
                break;
            }
            display.push_str(&escaped);
        } else {
            if display.len() + character.len_utf8() > MAX_BYTES {
                omitted = true;
                break;
            }
            display.push(character);
        }
    }
    if omitted {
        display.push_str("\n[additional captured output omitted from this display]");
    }
    display
}

fn add_background_settlement(
    app: &App,
    transcript: &ScrollBox,
    presentation: BackgroundSettlementPresentation,
) {
    add_process_settlement_line(app, transcript, presentation.label);
    if let Some(output) = presentation.output {
        let text = Text::new(app, output)
            .fg(app.theme().foreground)
            .wrap(WrapMode::Word)
            .shrink(0.0);
        crate::transcript_layout::align_message(app, &text);
        transcript.add(&text);
    }
}

fn background_settlement_label(result: &rejentt::ProcessResult) -> Option<String> {
    format_settlement_label(
        result.profile,
        &result.outcome,
        result.cleanup_confirmed,
        result.recovery_hold,
        result.output_bytes,
        result.truncated,
    )
}

fn format_settlement_label(
    profile: rejentt::ProcessExecutionProfile,
    outcome: &rejentt::ProcessOutcome,
    cleanup_confirmed: bool,
    recovery_hold: bool,
    retained_output_bytes: usize,
    truncated: bool,
) -> Option<String> {
    let outcome_label = match outcome {
        rejentt::ProcessOutcome::Exited(code) => format!("Process exited ({code})"),
        rejentt::ProcessOutcome::Cancelled => "Process stopped".to_owned(),
        rejentt::ProcessOutcome::TimedOut => "Process timed out".to_owned(),
        rejentt::ProcessOutcome::OutcomeUnknown => "Process outcome unknown".to_owned(),
        rejentt::ProcessOutcome::Running => return None,
        outcome => format!("Process ended ({outcome:?})"),
    };
    let cleanup = if !cleanup_confirmed {
        "cleanup unconfirmed"
    } else if profile == rejentt::ProcessExecutionProfile::DangerFullAccessExecCommandV1 {
        "process group cleanup verified"
    } else {
        "cleanup verified"
    };
    let recovery = if recovery_hold {
        " · recovery required"
    } else {
        ""
    };
    let truncation = if truncated { " (truncated)" } else { "" };
    Some(format!(
        "{outcome_label} · {cleanup} · {retained_output_bytes} B captured{truncation}{recovery}"
    ))
}

fn add_process_settlement_line(app: &App, transcript: &ScrollBox, label: String) {
    let note = Text::new(app, label)
        .fg(crate::RejenttDark::SECONDARY)
        .height(1)
        .truncate(true)
        .shrink(0.0);
    crate::transcript_layout::align_message(app, &note);
    transcript.add(&note);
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

fn safe_text(text: &str) -> String {
    text.chars()
        .filter(|ch| {
            (!ch.is_control() || matches!(*ch, '\n' | '\t'))
                && !matches!(*ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Headless presentation tests can use the real session workspace capture
    // on all supported hosts without enabling platform-specific local reads.
    use opentui::testing::TestApp;

    #[cfg(windows)]
    #[test]
    fn windows_runtime_workspace_capture_does_not_enable_local_read() {
        let workspace = tempfile::tempdir().unwrap();
        assert!(LocalReadWorkspace::capture_session(workspace.path()).is_ok());
        let err = LocalReadWorkspace::capture(workspace.path())
            .err()
            .expect("Windows must not silently substitute a workspace backend");
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
    }

    fn test_chat(rows: u16) -> (TestApp, Rc<RefCell<Chat>>) {
        let app = TestApp::new(80, rows);
        let workspace = std::env::current_dir().unwrap();
        let shell = Shell::mount(&app, &workspace, None);
        let chat = Chat::install(
            &app,
            shell.clone(),
            Host {
                workspace: LocalReadWorkspace::capture_session(&workspace).unwrap(),
                retained: Arc::default(),
                route: None,
                follow_ups: SessionFollowUpQueue::default(),
            },
        );
        let resize_chat = chat.clone();
        app.on_resize(move |cx, cols, rows| {
            shell.resize(cols, rows);
            resize_chat.borrow().resize_menu(cx.app(), cols, rows);
        });
        app.render();
        (app, chat)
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
            assistant_visible: false,
            assistant_blocked: false,
            assistant_decision: None,
            pending_finish: None,
            checkpoint_warning: false,
        });
        cancellation
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[cfg(any(
        not(all(target_os = "linux", feature = "managed-network-runtime")),
        feature = "linked-approval-fixture"
    ))]
    fn qualification_host(
        app: &App,
        chat: &Rc<RefCell<Chat>>,
        context: (uuid::Uuid, uuid::Uuid, uuid::Uuid),
    ) -> (SyncSender<Update>, LocalReadCancellation) {
        let mut chat = chat.borrow_mut();
        let cancellation = idle_worker(app, &mut chat);
        let (tx, rx) = mpsc::sync_channel(4);
        let running = chat.running.as_mut().unwrap();
        running.rx = rx;
        // Independently bound host scope, not copied from an incoming
        // request event. The linked test gets this from the actual Core.
        #[cfg(not(all(target_os = "linux", feature = "managed-network-runtime")))]
        {
            running.projection.qualified_network_session = Some(context.0);
            running.projection.task = Some(context.1.to_string());
            running.projection.turn = Some(context.2.to_string());
        }
        #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
        {
            assert!(tx
                .try_send(Update::QualifiedNetworkSession(context.0))
                .is_ok());
            assert!(tx
                .try_send(Update::Event(
                    StreamEnvelope {
                        version: 1,
                        sequence: 1,
                        event: StreamEvent::TurnStarted {
                            task_id: context.1.to_string(),
                            turn_id: context.2.to_string()
                        },
                    },
                    Instant::now()
                ))
                .is_ok());
            chat.drain(app);
            let projection = &chat.running.as_ref().unwrap().projection;
            assert_eq!(projection.qualified_network_session, Some(context.0));
            assert_eq!(
                projection.task.as_deref(),
                Some(context.1.to_string().as_str())
            );
            assert_eq!(
                projection.turn.as_deref(),
                Some(context.2.to_string().as_str())
            );
        }
        (tx, cancellation)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[cfg(any(
        not(all(target_os = "linux", feature = "managed-network-runtime")),
        feature = "linked-approval-fixture"
    ))]
    fn send_attempt(
        app: &App,
        chat: &Rc<RefCell<Chat>>,
        tx: &SyncSender<Update>,
        pending: crate::qualified_network_approval::PendingNetworkApproval,
    ) {
        assert!(
            tx.try_send(Update::QualifiedNetworkApproval(pending))
                .is_ok(),
            "controlled host queue"
        );
        chat.borrow_mut().drain(app);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[cfg(not(all(target_os = "linux", feature = "managed-network-runtime")))]
    mod qualified_network_presentation {
        use super::*;
        use crate::qualified_network_approval::{
            NetworkApprovalIdentity, NetworkApprovalProtocol, NetworkApprovalView,
            PendingNetworkApproval,
        };
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::sync::oneshot;
        use uuid::Uuid;

        fn identity() -> NetworkApprovalIdentity {
            NetworkApprovalIdentity {
                session_id: Uuid::from_u128(1),
                current_task: Uuid::from_u128(2),
                current_turn: Uuid::from_u128(3),
                origin_task: Uuid::from_u128(4),
                origin_turn: Uuid::from_u128(5),
                run_id: Uuid::from_u128(6),
                request_id: Uuid::new_v4(),
            }
        }

        fn controlled_attempt(
            identity: NetworkApprovalIdentity,
            host: &str,
            deadline: Instant,
            live: Arc<AtomicBool>,
        ) -> (PendingNetworkApproval, oneshot::Receiver<bool>) {
            controlled_attempt_with_protocol(
                identity,
                host,
                NetworkApprovalProtocol::HttpsConnect,
                deadline,
                live,
            )
        }

        fn controlled_attempt_with_protocol(
            identity: NetworkApprovalIdentity,
            host: &str,
            protocol: NetworkApprovalProtocol,
            deadline: Instant,
            live: Arc<AtomicBool>,
        ) -> (PendingNetworkApproval, oneshot::Receiver<bool>) {
            let (reply, response) = oneshot::channel();
            let pending = PendingNetworkApproval::from_trusted_attempt(
                NetworkApprovalView {
                    identity,
                    // Exact ManagedScope::from_launch format, including a
                    // real-shaped generation and the original run identity.
                    execution_id: format!(
                        "{}:{}:{}:{}",
                        identity.origin_task, identity.origin_turn, 17, identity.run_id
                    ),
                    host: host.into(),
                    protocol,
                    port: 443,
                    deadline,
                },
                reply,
                move || live.load(Ordering::SeqCst),
            );
            (pending, response)
        }

        fn deny_or_disconnected(reply: &mut oneshot::Receiver<bool>) {
            assert!(matches!(
                reply.try_recv(),
                Ok(false) | Err(oneshot::error::TryRecvError::Closed)
            ));
        }

        #[test]
        fn exact_typed_network_dialog_shows_full_scope_and_uses_existing_one_shot_interaction() {
            let (app, chat) = test_chat(24);
            let id = identity();
            let (tx, _) = qualification_host(
                &app,
                &chat,
                (id.session_id, id.current_task, id.current_turn),
            );
            let (pending, mut response) = controlled_attempt(
                id,
                "example.invalid",
                Instant::now() + Duration::from_secs(5),
                Arc::new(AtomicBool::new(true)),
            );
            send_attempt(&app, &chat, &tx, pending);
            assert!(chat.borrow().menu.is_open());
            let frame = app.render().text();
            assert!(
                frame.contains("HTTPS CONNECT example.invalid:443"),
                "{frame}"
            );
            for exact in [
                id.session_id,
                id.current_task,
                id.current_turn,
                id.origin_task,
                id.origin_turn,
                id.run_id,
                id.request_id,
            ] {
                assert!(
                    frame.contains(&exact.to_string()),
                    "unseen identity {exact}: {frame}"
                );
            }
            assert!(
                !frame.contains("Execution:"),
                "internal composite ID is not duplicated in the human prompt: {frame}"
            );
            assert!(
                frame.contains("One attempt only; policy unchanged."),
                "{frame}"
            );
            assert!(matches!(
                response.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            let competing = NetworkApprovalIdentity {
                request_id: Uuid::new_v4(),
                ..id
            };
            let (pending, mut refused) = controlled_attempt(
                competing,
                "example.invalid",
                Instant::now() + Duration::from_secs(5),
                Arc::new(AtomicBool::new(true)),
            );
            send_attempt(&app, &chat, &tx, pending);
            deny_or_disconnected(&mut refused);
            assert!(app.render().text().contains(&id.request_id.to_string()));
            app.type_text(&format!("approve {}", id.request_id));
            app.press("enter");
            assert!(matches!(response.try_recv(), Ok(true)));
            assert!(matches!(
                response.try_recv(),
                Err(oneshot::error::TryRecvError::Closed)
            ));
            assert!(!chat.borrow().menu.is_open());

            // Same destination and same host turn still require a fresh request.
            let next = NetworkApprovalIdentity {
                request_id: Uuid::new_v4(),
                ..id
            };
            let (pending, mut reply) = controlled_attempt(
                next,
                "example.invalid",
                Instant::now() + Duration::from_secs(5),
                Arc::new(AtomicBool::new(true)),
            );
            send_attempt(&app, &chat, &tx, pending);
            app.type_text(&format!("approve {}", id.request_id));
            app.press("enter");
            deny_or_disconnected(&mut reply);
            for (protocol, label) in [
                (NetworkApprovalProtocol::Http, "HTTP example.invalid:443"),
                (
                    NetworkApprovalProtocol::Socks5Tcp,
                    "SOCKS5 TCP example.invalid:443",
                ),
            ] {
                let next = NetworkApprovalIdentity {
                    request_id: Uuid::new_v4(),
                    ..id
                };
                let (pending, mut reply) = controlled_attempt_with_protocol(
                    next,
                    "example.invalid",
                    protocol,
                    Instant::now() + Duration::from_secs(5),
                    Arc::new(AtomicBool::new(true)),
                );
                send_attempt(&app, &chat, &tx, pending);
                assert!(app.render().text().contains(label));
                app.press("esc");
                deny_or_disconnected(&mut reply);
            }
            let next = NetworkApprovalIdentity {
                request_id: Uuid::new_v4(),
                ..id
            };
            let (pending, mut reply) = controlled_attempt(
                next,
                "2001:db8::1",
                Instant::now() + Duration::from_secs(5),
                Arc::new(AtomicBool::new(true)),
            );
            send_attempt(&app, &chat, &tx, pending);
            assert!(app
                .render()
                .text()
                .contains("HTTPS CONNECT [2001:db8::1]:443"));
            app.press("esc");
            deny_or_disconnected(&mut reply);
        }

        #[test]
        fn typed_network_approval_refuses_stale_scope_unseen_content_and_busy_action_slot() {
            let (app, chat) = test_chat(24);
            let id = identity();
            let (tx, _) = qualification_host(
                &app,
                &chat,
                (id.session_id, id.current_task, id.current_turn),
            );
            for wrong in [
                NetworkApprovalIdentity {
                    session_id: Uuid::new_v4(),
                    ..id
                },
                NetworkApprovalIdentity {
                    current_task: Uuid::new_v4(),
                    ..id
                },
                NetworkApprovalIdentity {
                    current_turn: Uuid::new_v4(),
                    ..id
                },
            ] {
                let (pending, mut reply) = controlled_attempt(
                    wrong,
                    "example.invalid",
                    Instant::now() + Duration::from_secs(5),
                    Arc::new(AtomicBool::new(true)),
                );
                send_attempt(&app, &chat, &tx, pending);
                deny_or_disconnected(&mut reply);
                assert!(!chat.borrow().menu.is_open());
            }
            for host in [
                "bad\u{202e}.invalid".to_owned(),
                format!("{}.invalid", "a".repeat(128)),
            ] {
                let (pending, mut reply) = controlled_attempt(
                    id,
                    &host,
                    Instant::now() + Duration::from_secs(5),
                    Arc::new(AtomicBool::new(true)),
                );
                send_attempt(&app, &chat, &tx, pending);
                deny_or_disconnected(&mut reply);
                assert!(!chat.borrow().menu.is_open());
            }
            let (reply, mut rejected) = oneshot::channel();
            let missing_execution = PendingNetworkApproval::from_trusted_attempt(
                NetworkApprovalView {
                    identity: id,
                    execution_id: String::new(),
                    host: "example.invalid".into(),
                    protocol: NetworkApprovalProtocol::HttpsConnect,
                    port: 443,
                    deadline: Instant::now() + Duration::from_secs(5),
                },
                reply,
                || true,
            );
            send_attempt(&app, &chat, &tx, missing_execution);
            deny_or_disconnected(&mut rejected);
            assert!(!chat.borrow().menu.is_open());
            let (response, ordinary_reply) = mpsc::sync_channel(1);
            assert!(tx
                .try_send(Update::Approval {
                    task_id: id.current_task.to_string(),
                    turn_id: id.current_turn.to_string(),
                    preview: "Create fixture.txt".into(),
                    expires_at: Instant::now() + Duration::from_secs(5),
                    response,
                })
                .is_ok());
            chat.borrow_mut().drain(&app);
            let (pending, mut reply) = controlled_attempt(
                id,
                "example.invalid",
                Instant::now() + Duration::from_secs(5),
                Arc::new(AtomicBool::new(true)),
            );
            send_attempt(&app, &chat, &tx, pending);
            deny_or_disconnected(&mut reply);
            assert!(app.render().text().contains("Create fixture.txt"));
            app.type_text("approve");
            app.press("enter");
            assert_eq!(ordinary_reply.try_recv(), Ok(true));
        }

        #[test]
        fn typed_network_approval_denies_cancel_expiry_revocation_dismissal_resize_and_disconnect()
        {
            #[derive(Clone, Copy)]
            enum Refusal {
                Cancel,
                Expire,
                ExpireAfterOpen,
                ChangedTurn,
                Revoke,
                Dismiss,
                Resize,
                Disconnect,
                Shutdown,
            }
            for refusal in [
                Refusal::Cancel,
                Refusal::Expire,
                Refusal::ExpireAfterOpen,
                Refusal::ChangedTurn,
                Refusal::Revoke,
                Refusal::Dismiss,
                Refusal::Resize,
                Refusal::Disconnect,
                Refusal::Shutdown,
            ] {
                let (app, chat) = test_chat(24);
                let id = identity();
                let (tx, cancellation) = qualification_host(
                    &app,
                    &chat,
                    (id.session_id, id.current_task, id.current_turn),
                );
                let live = Arc::new(AtomicBool::new(true));
                let deadline = match refusal {
                    Refusal::Expire => Instant::now() - Duration::from_millis(1),
                    Refusal::ExpireAfterOpen => Instant::now() + Duration::from_secs(1),
                    _ => Instant::now() + Duration::from_secs(5),
                };
                let (pending, mut reply) =
                    controlled_attempt(id, "example.invalid", deadline, Arc::clone(&live));
                send_attempt(&app, &chat, &tx, pending);
                match refusal {
                    Refusal::Cancel => {
                        cancellation.request();
                        app.type_text(&format!("approve {}", id.request_id));
                        app.press("enter");
                    }
                    Refusal::Expire => {}
                    Refusal::ExpireAfterOpen => {
                        assert!(chat.borrow().menu.is_open());
                        std::thread::sleep(Duration::from_millis(1100));
                        chat.borrow_mut().drain(&app);
                    }
                    Refusal::ChangedTurn => {
                        chat.borrow_mut().running.as_mut().unwrap().projection.turn =
                            Some(Uuid::new_v4().to_string());
                        app.type_text(&format!("approve {}", id.request_id));
                        app.press("enter");
                    }
                    Refusal::Revoke => {
                        live.store(false, Ordering::SeqCst);
                        chat.borrow_mut().drain(&app);
                    }
                    Refusal::Dismiss => app.press("esc"),
                    Refusal::Resize => {
                        app.resize(40, 14);
                        // Entering the correct challenge cannot approve an
                        // intent that no longer fits after screen resize.
                        app.type_text(&format!("approve {}", id.request_id));
                        app.press("enter");
                    }
                    Refusal::Disconnect => {
                        drop(tx);
                        chat.borrow_mut().drain(&app);
                        deny_or_disconnected(&mut reply);
                        assert!(!chat.borrow().menu.is_open());
                        continue;
                    }
                    Refusal::Shutdown => {
                        chat.borrow_mut().shutdown();
                        deny_or_disconnected(&mut reply);
                        assert!(chat.borrow().approval.is_none());
                        assert!(chat.borrow().running.is_none());
                        continue;
                    }
                }
                deny_or_disconnected(&mut reply);
                assert!(!chat.borrow().menu.is_open());
            }
        }
    }

    #[cfg(all(target_os = "linux", feature = "linked-approval-fixture"))]
    mod linked_network_presentation {
        use super::*;
        use rejentt::frontend::network_approval_qualification::ControlledApprovalProbe;
        use uuid::Uuid;

        #[test]
        fn linked_core_owner_relay_full_disconnect_and_cancel_all_deny() {
            use std::sync::atomic::AtomicBool;
            for mode in ["full", "disconnect", "cancel"] {
                let mut probe = ControlledApprovalProbe::start().unwrap();
                let pending = probe.take_pending().unwrap();
                let (tx, rx) = mpsc::sync_channel(1);
                let mut rx = Some(rx);
                if mode == "full" {
                    assert!(tx.try_send(Update::CheckpointWarning).is_ok());
                }
                if mode == "disconnect" {
                    rx.take();
                }
                let cancelled = AtomicBool::new(mode == "cancel");
                let host_cancelled = LocalReadCancellation::default();
                assert!(
                    relay_qualified_network_owner(&tx, pending, &cancelled, &host_cancelled)
                        .is_err(),
                    "{mode}"
                );
                assert!(!probe.finish().unwrap(), "{mode}");
            }
        }

        #[test]
        fn linked_core_request_uses_complete_native_dialog_and_exact_one_shot() {
            let mut previous_request = None;
            for approve in [true, false] {
                let (app, chat) = test_chat(24);
                let mut probe = ControlledApprovalProbe::start().unwrap();
                let (tx, _) = qualification_host(&app, &chat, probe.context());
                let pending = probe.take_pending().unwrap();
                let id = pending.view().identity;
                assert!(pending.is_live());
                send_attempt(&app, &chat, &tx, pending);
                assert!(chat.borrow().menu.is_open());
                let frame = app.render().text();
                assert!(
                    frame.contains("HTTPS CONNECT example.invalid:443"),
                    "fixed destination is not fully visible"
                );
                for (label, field) in [
                    ("session", id.session_id),
                    ("task", id.current_task),
                    ("turn", id.current_turn),
                    ("origin task", id.origin_task),
                    ("origin turn", id.origin_turn),
                    ("run", id.run_id),
                    ("request", id.request_id),
                ] {
                    assert!(
                        frame.contains(&field.to_string()),
                        "unseen {label} identity"
                    );
                }
                assert!(!frame.contains("Execution:"));
                assert!(frame.contains("One attempt only; policy unchanged."));
                let challenge = if approve {
                    id.request_id
                } else {
                    let prior = previous_request.unwrap();
                    assert_ne!(prior, id.request_id);
                    prior
                };
                app.type_text(&format!("approve {challenge}"));
                app.press("enter");
                assert!(!chat.borrow().menu.is_open());
                assert!(chat.borrow().approval.is_none());
                // Read the actual Core evaluator result, not a fabricated
                // or renderer-owned reply channel.
                assert_eq!(probe.finish().unwrap(), approve);
                previous_request = Some(id.request_id);
            }
        }

        #[test]
        fn linked_core_request_is_denied_by_stale_scope_or_terminal_disconnection() {
            #[derive(Clone, Copy, Debug)]
            enum Refusal {
                StaleSession,
                StaleTask,
                ChangedTurn,
                Cancel,
                Dismiss,
                Resize,
                Disconnect,
                Shutdown,
                CoreRevoked,
                BusyActionSlot,
            }
            for refusal in [
                Refusal::StaleSession,
                Refusal::StaleTask,
                Refusal::ChangedTurn,
                Refusal::Cancel,
                Refusal::Dismiss,
                Refusal::Resize,
                Refusal::Disconnect,
                Refusal::Shutdown,
                Refusal::CoreRevoked,
                Refusal::BusyActionSlot,
            ] {
                let (app, chat) = test_chat(24);
                let mut probe = ControlledApprovalProbe::start().unwrap();
                let mut context = probe.context();
                match refusal {
                    Refusal::StaleSession => context.0 = Uuid::new_v4(),
                    Refusal::StaleTask => context.1 = Uuid::new_v4(),
                    _ => {}
                }
                let (tx, cancellation) = qualification_host(&app, &chat, context);
                let pending = probe.take_pending().unwrap();
                let id = pending.view().identity;
                if matches!(refusal, Refusal::BusyActionSlot) {
                    let (response, ordinary_reply) = mpsc::sync_channel(1);
                    assert!(tx
                        .try_send(Update::Approval {
                            task_id: id.current_task.to_string(),
                            turn_id: id.current_turn.to_string(),
                            preview: "Create fixture.txt".into(),
                            expires_at: Instant::now() + Duration::from_secs(5),
                            response,
                        })
                        .is_ok());
                    chat.borrow_mut().drain(&app);
                    send_attempt(&app, &chat, &tx, pending);
                    assert!(app.render().text().contains("Create fixture.txt"));
                    assert!(!probe.finish().unwrap());
                    app.type_text("approve");
                    app.press("enter");
                    assert_eq!(ordinary_reply.try_recv(), Ok(true));
                    continue;
                }
                send_attempt(&app, &chat, &tx, pending);
                match refusal {
                    Refusal::StaleSession | Refusal::StaleTask => {
                        assert!(!chat.borrow().menu.is_open());
                    }
                    Refusal::CoreRevoked => {
                        assert!(chat.borrow().menu.is_open());
                        // Core Drop revokes the actual registration. A rendered
                        // handle cannot authorize after the host has gone.
                        drop(probe);
                        app.type_text(&format!("approve {}", id.request_id));
                        app.press("enter");
                        assert!(chat.borrow().approval.is_none());
                        assert!(!chat.borrow().menu.is_open());
                        continue;
                    }
                    Refusal::ChangedTurn => {
                        chat.borrow_mut().running.as_mut().unwrap().projection.turn =
                            Some(Uuid::new_v4().to_string());
                        app.type_text(&format!("approve {}", id.request_id));
                        app.press("enter");
                    }
                    Refusal::Cancel => {
                        cancellation.request();
                        app.type_text(&format!("approve {}", id.request_id));
                        app.press("enter");
                    }
                    Refusal::Dismiss => app.press("esc"),
                    Refusal::Resize => {
                        app.resize(40, 14);
                        app.type_text(&format!("approve {}", id.request_id));
                        app.press("enter");
                    }
                    Refusal::Disconnect => {
                        drop(tx);
                        chat.borrow_mut().drain(&app);
                    }
                    Refusal::Shutdown => {
                        chat.borrow_mut().shutdown();
                        // The actual scene has already closed in shutdown;
                        // assert release of the slot and worker, not a UI redraw.
                        assert!(chat.borrow().approval.is_none());
                        assert!(chat.borrow().running.is_none());
                        assert!(!probe.finish().unwrap());
                        continue;
                    }
                    Refusal::BusyActionSlot => unreachable!(),
                }
                assert!(chat.borrow().approval.is_none(), "{refusal:?}");
                assert!(!chat.borrow().menu.is_open(), "{refusal:?}");
                assert!(!probe.finish().unwrap(), "{refusal:?}");
            }
        }
    }

    // Strict headless native renderer qualification. The runner and the ordinary
    // private owner configuration are staged by the paired CI script; the model
    // fixture cannot grant managed or workspace authority.
    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    #[test]
    #[ignore = "requires a verified installed native runner and isolated local model fixture"]
    fn ordinary_managed_renderer_uses_exact_live_owner_denial() {
        use rejentt::cli::{TuiApprovalMode, TuiNetworkScope, TuiWorkMode};
        let workspace = std::env::current_dir().unwrap();
        let app = TestApp::new(100, 32);
        let shell = Shell::mount(&app, &workspace, None);
        let chat = Chat::install(&app, shell, Host::capture(&workspace).unwrap());
        {
            let mut state = chat.borrow_mut();
            state
                .mode
                .select_build_sandbox(TuiSandboxScope::Workspace)
                .unwrap();
            state
                .mode
                .select_build_network(TuiNetworkScope::Restricted)
                .unwrap();
            state
                .mode
                .select_build_approval(TuiApprovalMode::OnRequest, true)
                .unwrap();
            state.mode.select(TuiWorkMode::Build, true).unwrap();
        }
        app.render();
        app.type_text("Verify ordinary managed renderer request");
        app.press("enter");
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            chat.borrow_mut().drain(&app);
            if matches!(
                chat.borrow().approval.as_ref(),
                Some(PendingApproval::QualifiedNetwork(_))
            ) {
                break;
            }
            assert!(
                chat.borrow().running.is_some(),
                "native turn finished before typed owner request: {}",
                app.render().text()
            );
            assert!(
                Instant::now() < deadline,
                "native typed owner request failed to arrive"
            );
            thread::sleep(Duration::from_millis(5));
        }
        let id = match chat.borrow().approval.as_ref().unwrap() {
            PendingApproval::QualifiedNetwork(pending) => pending.view().identity,
            _ => unreachable!(),
        };
        let frame = app.render().text();
        assert!(
            frame.contains("HTTPS CONNECT owner-review.invalid:443"),
            "{frame}"
        );
        assert!(frame.contains(&id.request_id.to_string()), "{frame}");
        assert!(frame.contains(&id.current_turn.to_string()), "{frame}");
        app.press("esc");
        assert!(chat.borrow().approval.is_none());
        while chat.borrow().running.is_some() {
            chat.borrow_mut().drain(&app);
            assert!(
                Instant::now() < deadline,
                "native renderer turn failed to settle"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            std::fs::read_to_string(workspace.join("managed-proof.txt")).unwrap(),
            "denied"
        );
        assert!(app
            .render()
            .text()
            .contains("managed native result checked"));
        chat.borrow_mut().shutdown();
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
    fn last_history_slot_is_available_after_real_prestart_rejection() {
        let (app, chat) = test_chat(24);
        select_audio_only_fixture(&mut chat.borrow_mut());
        chat.borrow_mut().invocations = MAX_INVOCATIONS - 1;
        let baseline = chat.borrow().shell.transcript.children().len();
        app.type_text("retained goal");
        app.press("enter");
        assert_eq!(chat.borrow().invocations, MAX_INVOCATIONS);
        drain_until_idle(&app, &chat);
        assert_eq!(chat.borrow().invocations, MAX_INVOCATIONS - 1);
        assert_eq!(chat.borrow().shell.draft.text(), "retained goal");
        assert_eq!(chat.borrow().shell.transcript.children().len(), baseline);

        // Feed an accepted replacement's lifecycle without a hosted request.
        let mut chat = chat.borrow_mut();
        idle_worker(&app, &mut chat);
        chat.invocations += 1;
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
        assert_eq!(chat.invocations, MAX_INVOCATIONS);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn rejected_queued_launch_refunds_last_slot_without_replacing_current_draft() {
        let (app, chat) = test_chat(24);
        {
            let mut chat = chat.borrow_mut();
            select_audio_only_fixture(&mut chat);
            let route = chat.host.route.clone().unwrap();
            chat.host.follow_ups.enqueue(&route, "queued goal").unwrap();
            chat.host.follow_ups.finish_parent(true);
            chat.invocations = MAX_INVOCATIONS - 1;
        }
        let baseline = chat.borrow().shell.transcript.children().len();
        app.type_text("newer draft");
        Chat::dispatch_follow_up(&chat, &app);
        assert_eq!(chat.borrow().invocations, MAX_INVOCATIONS);
        drain_until_idle(&app, &chat);

        let chat = chat.borrow();
        assert_eq!(chat.invocations, MAX_INVOCATIONS - 1);
        assert_eq!(chat.shell.draft.text(), "newer draft");
        assert_eq!(chat.shell.transcript.children().len(), baseline);
        assert!(chat.host.follow_ups.can_recover());
        assert_eq!(chat.host.follow_ups.preview().unwrap().0, "queued goal");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn failed_event_delivery_or_missing_worker_result_keeps_the_slot_charged() {
        let (app, chat) = test_chat(24);
        let mut chat = chat.borrow_mut();
        for result in [
            None,
            Some(Ok(TuiMessageTurn {
                exit_code: 1,
                final_message: None,
                event_delivery_error: Some(io::Error::from(io::ErrorKind::BrokenPipe)),
            })),
        ] {
            idle_worker(&app, &mut chat);
            chat.running.as_mut().unwrap().submitted = Some("already sent".into());
            chat.invocations = 1;
            chat.finish(&app, result);
            assert_eq!(chat.invocations, 1);
            assert!(chat.shell.draft.text().is_empty());
        }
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
            assert_eq!(chat.borrow().invocations, 0);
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
        app.type_text("retained draft");
        app.press("ctrl+p");
        app.type_text("xxxx");
        app.render();
        assert!(app.text().contains("xxxx"));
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
            tx.send(Update::Event(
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
                assert_eq!(current.invocations, 0);
                assert!(current.running.is_none());
                assert!(!current.shell.status.widget().is_visible());
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn route_footer_reflects_permission_changes_without_replacing_reasoning() {
        use rejentt::cli::{TuiApprovalMode, TuiSandboxScope, TuiWorkMode};
        let (app, chat) = test_chat(24);
        let mut chat = chat.borrow_mut();
        chat.host.route = Some(SessionModelRoute {
            provider: "ollama".into(),
            model: "qwen3:0.6b".into(),
            connection_binding: None,
        });
        chat.shell
            .set_work_mode(Some("Build"), Some(TuiSandboxScope::Workspace));
        chat.shown_reasoning = Some(TuiReasoning::Thinking);
        chat.mode.select(TuiWorkMode::Build, true).unwrap();
        for choice in [
            TuiApprovalMode::Untrusted,
            TuiApprovalMode::OnRequest,
            TuiApprovalMode::Granular,
            TuiApprovalMode::Never,
        ] {
            chat.mode.select_build_approval(choice, true).unwrap();
            chat.menu.set_build_approval(choice);
            chat.refresh_access_display();
            assert_eq!(chat.shell.footer.text(), "Ctrl+P commands");
            assert!(app.render().text().contains("Write • Build"));
            assert_eq!(chat.mode.snapshot().effective_approval(), choice);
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
        assert!(app.render().text().contains("Write • Build"));
        assert!(!chat.shell.footer.text().contains("Read-only"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn network_command_updates_the_shared_turn_access() {
        use rejentt::cli::{TuiNetworkScope, TuiSandboxScope, TuiWorkMode};

        let (app, chat) = test_chat(24);
        let mut chat = chat.borrow_mut();
        assert!(chat.menu.open_command(
            &app,
            Command::Network,
            FollowUpBehavior::Queue,
            FollowUpCapabilities::default(),
            false,
        ));
        chat.menu.navigate_list(&app, "end");
        assert!(matches!(
            chat.menu.activate(&app),
            MenuAction::SetNetworkScope(TuiNetworkScope::Enabled)
        ));
        chat.activate_menu(&app);
        assert_eq!(chat.mode.build_network(), TuiNetworkScope::Enabled);
        assert_eq!(
            chat.mode.snapshot().effective_network(),
            TuiNetworkScope::Enabled
        );
        assert_eq!(
            chat.mode.snapshot().effective_sandbox(),
            TuiSandboxScope::ReadOnly
        );

        chat.mode
            .select_build_sandbox(TuiSandboxScope::DangerFullAccess)
            .unwrap();
        chat.mode
            .select_build_network(TuiNetworkScope::Restricted)
            .unwrap_err();
        assert_eq!(chat.mode.build_network(), TuiNetworkScope::Enabled);
        chat.mode.select(TuiWorkMode::Build, true).unwrap();
        assert_eq!(
            chat.mode.snapshot().effective_network(),
            TuiNetworkScope::Enabled
        );
    }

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
    fn activity_metadata_does_not_create_transcript_rows_or_interrupt_working_status() {
        let (app, chat) = test_chat(24);
        let (tx, rx) = mpsc::sync_channel(8);
        let mut chat = chat.borrow_mut();
        idle_worker(&app, &mut chat);
        chat.running.as_mut().unwrap().rx = rx;
        let baseline = chat.shell.transcript.children().len();
        let send = |sequence, event| {
            tx.send(Update::Event(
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
                kind: rejentt::task_lifecycle::TaskActivityKind::Completed,
                tool_call_id: None,
            },
        );
        chat.drain(&app);
        assert_eq!(chat.shell.transcript.children().len(), baseline);
        let frame = app.render().text();
        assert!(frame.contains("Observation context compacted"), "{frame}");
        assert!(!frame.contains("activities") && !frame.contains("Activity recorded"));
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
        assert!(chat.running.as_ref().unwrap().elapsed_success.is_none());
        assert!(!app.render().text().contains("Worked for"));
        drop(tx);
        chat.drain(&app);
        assert!(chat.running.is_none());
        assert_eq!(chat.shell.transcript.children().len(), baseline);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn retained_process_settlement_renders_once_for_the_current_turn() {
        let (app, chat) = test_chat(24);
        let (tx, rx) = mpsc::sync_channel(8);
        let mut chat = chat.borrow_mut();
        idle_worker(&app, &mut chat);
        chat.running.as_mut().unwrap().rx = rx;
        let baseline = chat.shell.transcript.children().len();
        let send = |sequence, event| {
            tx.send(Update::Event(
                StreamEnvelope {
                    version: 1,
                    sequence,
                    event,
                },
                Instant::now(),
            ))
            .unwrap()
        };
        send(
            1,
            StreamEvent::TurnStarted {
                task_id: "task".into(),
                turn_id: "turn".into(),
            },
        );
        let report =
            |task_id: &str, turn_id: &str, run_id: &str, outcome| StreamEvent::TaskProcessSettled {
                task_id: task_id.into(),
                turn_id: turn_id.into(),
                run_id: run_id.into(),
                profile: rejentt::ProcessExecutionProfile::DangerFullAccessExecCommandV1,
                outcome,
                cleanup_confirmed: true,
                recovery_hold: false,
                retained_output_bytes: 12,
                truncated: false,
            };
        let id = "550e8400-e29b-41d4-a716-446655440000";
        send(
            2,
            report("foreign", "turn", id, rejentt::ProcessOutcome::Cancelled),
        );
        send(
            3,
            report("task", "stale", id, rejentt::ProcessOutcome::Cancelled),
        );
        send(
            4,
            report(
                "task",
                "turn",
                "invalid-id",
                rejentt::ProcessOutcome::Cancelled,
            ),
        );
        send(
            5,
            report("task", "turn", id, rejentt::ProcessOutcome::Running),
        );
        send(
            6,
            report("task", "turn", id, rejentt::ProcessOutcome::Cancelled),
        );
        send(
            7,
            report("task", "turn", id, rejentt::ProcessOutcome::Cancelled),
        );
        chat.drain(&app);
        assert_eq!(chat.shell.transcript.children().len(), baseline + 1);
        let frame = app.render().text();
        assert!(frame.contains("Process stopped"), "{frame}");
        assert!(frame.contains("process group cleanup verified"), "{frame}");
        assert!(frame.contains("12 B captured"), "{frame}");
        assert!(!frame.contains(id));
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
            retained: Arc::default(),
            route: Some(route.clone()),
            follow_ups: SessionFollowUpQueue::default(),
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
            checkpoint_warning: false,
            assistant: None,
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
