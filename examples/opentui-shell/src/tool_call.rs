//! Native presentation of authoritative task activity.
//!
//! The frontend contract deliberately omits paths, arguments, content and
//! diagnostics. This component renders only its typed operation, outcome and
//! bounded counts; it never reconstructs details from assistant text.

mod details;
pub(crate) use details::ArchivedDetail;
use opentui::prelude::*;
use rejentt::streaming::TaskActivityKind;
use rejentt::task_lifecycle::{TurnActivityAction, TurnActivitySummary};
use rejentt::{ProcessExecutionProfile, ProcessOutcome};
use std::{cell::RefCell, rc::Rc};

#[derive(Clone, Copy)]
pub(super) enum Outcome {
    Complete,
    Failed,
    Notice,
    Unknown,
}

type PageActivity = Rc<dyn Fn(&App, bool) -> bool>;

#[derive(Clone)]
pub(crate) struct ToolCall {
    row: View,
    origin: opentui::widget::WeakWidget,
    header: Text,
    details: Rc<RefCell<details::Detail>>,
    activity_navigation: Option<PageActivity>,
}

#[derive(Clone, Copy)]
pub(crate) struct ProcessSummary {
    pub(crate) profile: ProcessExecutionProfile,
    pub(crate) outcome: ProcessOutcome,
    pub(crate) cleanup_confirmed: bool,
    pub(crate) recovery_hold: bool,
    pub(crate) retained_output_bytes: usize,
    pub(crate) truncated: bool,
}

pub(crate) fn settlement_activity_kinds(
    profile: ProcessExecutionProfile,
) -> &'static [TaskActivityKind] {
    use TaskActivityKind::{
        OfflineCargoTestFinished, OfflineReadOnlyExecFinished, ProcessFinished,
    };

    match profile {
        // Cargo summaries retain the generic process category and append a
        // specialized test category for the same observation.
        ProcessExecutionProfile::OfflineCargoTest => &[ProcessFinished, OfflineCargoTestFinished],
        ProcessExecutionProfile::OfflineReadOnlyExecV1
        | ProcessExecutionProfile::GitStatusV1
        | ProcessExecutionProfile::IsolatedLoopbackReadOnlyExecV1
        | ProcessExecutionProfile::RestrictedEgressReadOnlyExecV1 => &[OfflineReadOnlyExecFinished],
        ProcessExecutionProfile::OfflineBoundedWorkspaceExecV1
        | ProcessExecutionProfile::DangerFullAccessExecCommandV1
        | ProcessExecutionProfile::ExternalSandboxExecCommandV1
        | ProcessExecutionProfile::SandboxedExecCommandV1 => &[ProcessFinished],
    }
}

impl ToolCall {
    pub(crate) fn activity(
        app: &App,
        transcript: &impl Container,
        kind: TaskActivityKind,
    ) -> Option<Self> {
        let (name, outcome) = match kind {
            // These categories do not include an outcome in the public event.
            TaskActivityKind::ProcessFinished => ("Process", Outcome::Unknown),
            TaskActivityKind::OfflineCargoTestFinished => ("Cargo test", Outcome::Unknown),
            TaskActivityKind::OfflineReadOnlyExecFinished => {
                ("Read-only command", Outcome::Unknown)
            }
            TaskActivityKind::FileRead => ("File read", Outcome::Complete),
            TaskActivityKind::FileRangeRead => ("File range read", Outcome::Complete),
            TaskActivityKind::DirectoryCreated => ("Directory created", Outcome::Complete),
            TaskActivityKind::FileCreated => ("File created", Outcome::Complete),
            TaskActivityKind::TextReplaced => ("Text replaced", Outcome::Complete),
            TaskActivityKind::DirectoryListed => ("Directory listed", Outcome::Complete),
            TaskActivityKind::TextSearched => ("Text search", Outcome::Complete),
            TaskActivityKind::TreeTextSearched => ("Workspace search", Outcome::Complete),
            TaskActivityKind::AgentQuestion => ("Agent question", Outcome::Complete),
            TaskActivityKind::ActionFailed => ("Workspace action", Outcome::Failed),
            TaskActivityKind::BudgetExhausted => ("Action budget", Outcome::Notice),
            TaskActivityKind::Completed
            | TaskActivityKind::ExtensionCompleted
            | TaskActivityKind::Continued
            | TaskActivityKind::Cancelled => return None,
        };
        Some(Self::mount(app, transcript, name, outcome, String::new()))
    }

    /// Render Core's validated retained summary without reconstructing an
    /// argument, path, command line, duration, or raw result that was not saved.
    pub(crate) fn retained_activity(
        app: &App,
        transcript: &impl Container,
        summary: TurnActivitySummary,
    ) -> Option<Self> {
        let (name, outcome, detail) = match summary {
            TurnActivitySummary::ProcessFinished {
                succeeded,
                output_bytes,
            } => (
                if succeeded {
                    "Process · succeeded"
                } else {
                    "Process · outcome unconfirmed"
                },
                if succeeded {
                    Outcome::Complete
                } else {
                    Outcome::Unknown
                },
                format!("Retained output: {output_bytes} bytes"),
            ),
            TurnActivitySummary::OfflineCargoTestFinished {
                filter_hash,
                passed,
                retry_any_filter,
            } => (
                if passed {
                    "Cargo test · passed"
                } else {
                    "Cargo test · did not pass"
                },
                if passed {
                    Outcome::Complete
                } else {
                    Outcome::Notice
                },
                format!(
                    "Filter: {}\nRetry any filter: {}",
                    if filter_hash.is_some() {
                        "selected"
                    } else {
                        "full suite"
                    },
                    if retry_any_filter { "yes" } else { "no" }
                ),
            ),
            TurnActivitySummary::OfflineReadOnlyExecFinished {
                succeeded,
                output_bytes,
            } => (
                if succeeded {
                    "Read-only command · succeeded"
                } else {
                    "Read-only command · outcome unconfirmed"
                },
                if succeeded {
                    Outcome::Complete
                } else {
                    Outcome::Unknown
                },
                format!("Retained output: {output_bytes} bytes"),
            ),
            TurnActivitySummary::FileRead { bytes_read } => (
                "File read",
                Outcome::Complete,
                format!("Read {bytes_read} bytes"),
            ),
            TurnActivitySummary::FileRangeRead {
                start_line,
                end_line,
                bytes_returned,
            } => (
                "File range read",
                Outcome::Complete,
                format!("Lines {start_line}–{end_line} · {bytes_returned} bytes"),
            ),
            TurnActivitySummary::DirectoryCreated => {
                ("Directory created", Outcome::Complete, String::new())
            }
            TurnActivitySummary::FileCreated { bytes_written } => (
                "File created",
                Outcome::Complete,
                format!("Wrote {bytes_written} bytes"),
            ),
            TurnActivitySummary::TextReplaced { bytes_written } => (
                "Text replaced",
                Outcome::Complete,
                format!("Resulting file: {bytes_written} bytes"),
            ),
            TurnActivitySummary::DirectoryListed { entry_count } => (
                "Directory listed",
                Outcome::Complete,
                format!("{entry_count} entries"),
            ),
            TurnActivitySummary::TextSearched { location_count } => (
                "Text search",
                Outcome::Complete,
                format!("{location_count} matching locations"),
            ),
            TurnActivitySummary::TreeTextSearched { location_count } => (
                "Workspace search",
                Outcome::Complete,
                format!("{location_count} matching locations"),
            ),
            TurnActivitySummary::AgentQuestion => (
                "Agent question",
                Outcome::Complete,
                "Owner response state recorded".into(),
            ),
            TurnActivitySummary::BudgetExhausted { actions } => (
                "Action budget",
                Outcome::Notice,
                format!("Stopped after {actions} actions"),
            ),
            TurnActivitySummary::Cancelled => ("Cancelled", Outcome::Notice, String::new()),
            TurnActivitySummary::ActionFailed { action } => (
                "Workspace action · failed",
                Outcome::Failed,
                failed_action_label(action).into(),
            ),
            TurnActivitySummary::Completed
            | TurnActivitySummary::ExtensionCompleted
            | TurnActivitySummary::Continued => return None,
            _ => return None,
        };
        Some(Self::mount(app, transcript, name, outcome, detail))
    }

    pub(crate) fn process(app: &App, transcript: &impl Container, summary: ProcessSummary) -> Self {
        let (status, tone) = process_outcome(summary);
        let mut lines = vec![
            format!("Profile: {}", profile_name(summary.profile)),
            format!("Result: {status}"),
            format!(
                "Retained output: {} bytes{}",
                summary.retained_output_bytes,
                if summary.truncated {
                    " · truncated"
                } else {
                    ""
                }
            ),
            format!(
                "Cleanup: {}",
                if summary.cleanup_confirmed {
                    "confirmed"
                } else {
                    "unconfirmed"
                }
            ),
        ];
        if summary.recovery_hold {
            lines.push("Recovery hold: active".to_owned());
        }
        Self::mount(app, transcript, "Process", tone, lines.join("\n"))
    }

    pub(super) fn mount(
        app: &App,
        transcript: &impl Container,
        name: &str,
        outcome: Outcome,
        detail: String,
    ) -> Self {
        let header = Text::new(app, Self::header_spans(app, name, outcome))
            .height(1)
            .truncate(true)
            .shrink(0.0);
        let detail_slot = View::new(app).column().shrink(0.0).visible(false);
        let details = details::Detail::new(app, &detail_slot, detail);
        let activated = details.clone();
        header.on_click(move |cx, _| {
            let mut details = activated.borrow_mut();
            details.fit_viewport(cx.app().size());
            if details.toggle() {
                cx.stop_propagation();
            }
        });
        let row = View::new(app)
            .column()
            .shrink(0.0)
            .margin_edge(Edge::Top, 1)
            .child(&header)
            .child(&detail_slot);
        crate::transcript_layout::align_message(app, &row);
        transcript.add(&row);
        Self {
            row,
            origin: transcript.downgrade(),
            header,
            details,
            activity_navigation: None,
        }
    }

    pub(super) fn row_view(&self) -> View {
        self.row.clone()
    }

    pub(super) fn bind_activity_navigation(&mut self, page: PageActivity) {
        self.activity_navigation = Some(page);
    }
    pub(crate) fn has_activity_navigation(&self) -> bool {
        self.activity_navigation.is_some()
    }
    pub(crate) fn page_activity(&self, app: &App, forward: bool) -> bool {
        self.activity_navigation
            .as_ref()
            .is_some_and(|page| page(app, forward))
    }
    pub(crate) fn belongs_to(&self, transcript: &ScrollBox) -> bool {
        let mut parent = self.origin.upgrade();
        while let Some(node) = parent {
            if node.is(transcript) {
                return true;
            }
            parent = node.parent();
        }
        false
    }
    fn header_spans(app: &App, name: &str, outcome: Outcome) -> Vec<Span<'static>> {
        let (marker, color) = match outcome {
            Outcome::Complete => ("✓", app.theme().success),
            Outcome::Failed => ("×", app.theme().error),
            Outcome::Notice => ("•", app.theme().warning),
            Outcome::Unknown => ("?", app.theme().muted),
        };
        vec![
            Span::styled(marker, Style::new().fg(color).bold()),
            Span::raw(format!(" {name}")),
        ]
    }

    pub(super) fn set_header(&self, app: &App, label: &str, tone: Outcome) {
        self.header.set_text(Self::header_spans(app, label, tone));
    }

    pub(super) fn set_body(&mut self, _app: &App, body: &str) {
        self.details.borrow_mut().replace(body.to_owned())
    }
    pub(super) fn append_body(&self, text: &str) {
        self.details.borrow_mut().append(text);
    }
    pub(super) fn prepend_body(&self, text: &str) {
        self.details.borrow_mut().prepend(text);
    }
    pub(super) fn body_len(&self) -> usize {
        self.details.borrow().len()
    }
    // The logical owner of a cached row is not enough for keyboard
    // interaction: it may be detached while another activity page is shown.
    fn mounted_in(&self, transcript: &ScrollBox) -> bool {
        if !self.row.is_shown() || !transcript.is_shown() {
            return false;
        }
        let mut parent = self.row.parent();
        while let Some(node) = parent {
            if node.is(transcript) {
                return true;
            }
            parent = node.parent();
        }
        false
    }

    fn visible_in(&self, transcript: &ScrollBox) -> bool {
        if !self.mounted_in(transcript) {
            return false;
        }
        let row = self.row.rect();
        let viewport = transcript.rect();
        // Before the next native layout, a newly attached row has no
        // rectangle yet. Its ancestry is already authoritative.
        if row.width == 0.0 && row.height == 0.0 {
            return true;
        }
        row.width > 0.0
            && row.height > 0.0
            && row.screen_x < viewport.screen_x + f64::from(viewport.width)
            && viewport.screen_x < row.screen_x + f64::from(row.width)
            && row.screen_y < viewport.screen_y + f64::from(viewport.height)
            && viewport.screen_y < row.screen_y + f64::from(row.height)
    }

    pub(super) fn page_visible_details(
        &self,
        app: &App,
        transcript: &ScrollBox,
        forward: bool,
    ) -> bool {
        if !self.visible_in(transcript) {
            return false;
        }
        let mut details = self.details.borrow_mut();
        details.fit_viewport(app.size());
        details.page(forward)
    }

    pub(crate) fn toggle_visible_details(&mut self, app: &App, transcript: &ScrollBox) -> bool {
        // The collective expand/collapse shortcut applies to the whole
        // mounted page, even when part of it lies below the scroll viewport.
        if !self.mounted_in(transcript) {
            return false;
        }
        let mut details = self.details.borrow_mut();
        details.fit_viewport(app.size());
        details.toggle()
    }

    #[cfg(test)]
    pub(super) fn page_details(&self, forward: bool) -> bool {
        self.details.borrow_mut().page(forward)
    }

    pub(crate) fn has_details(&self) -> bool {
        !self.details.borrow().is_empty()
    }
    #[cfg(test)]
    pub(crate) fn toggle_details(&mut self) -> bool {
        self.details.borrow_mut().toggle()
    }
    pub(super) fn archive_detail(&self) -> Option<Rc<ArchivedDetail>> {
        let saved = self.details.borrow_mut().snapshot()?;
        saved.subscribe(&self.details);
        Some(saved)
    }
    pub(super) fn link_detail(&self, detail: &Rc<ArchivedDetail>) {
        self.details.borrow_mut().link(detail);
        detail.subscribe(&self.details);
    }
    pub(crate) fn prune_details(&mut self) {
        self.details.borrow_mut().prune();
    }
}

fn failed_action_label(action: TurnActivityAction) -> &'static str {
    match action {
        TurnActivityAction::GitStatus => "Git status",
        TurnActivityAction::OfflineCargoTest => "Offline Cargo test",
        TurnActivityAction::OfflineReadOnlyExec => "Offline read-only command",
        TurnActivityAction::OfflineBoundedWorkspaceExec => "Offline workspace command",
        TurnActivityAction::ExecCommand => "Workspace command",
        TurnActivityAction::ReadFile => "File read",
        TurnActivityAction::ReadRange => "File range read",
        TurnActivityAction::ListDirectory => "Directory listing",
        TurnActivityAction::CreateDirectory => "Directory creation",
        TurnActivityAction::CreateFile => "File creation",
        TurnActivityAction::ReplaceText => "Text replacement",
        TurnActivityAction::SearchText => "Text search",
        TurnActivityAction::SearchTreeText => "Workspace search",
        TurnActivityAction::Unsupported => "Unsupported action",
        _ => "Workspace action",
    }
}

pub(super) fn process_outcome(summary: ProcessSummary) -> (String, Outcome) {
    let (mut status, outcome) = match summary.outcome {
        ProcessOutcome::Exited(0) => ("exited with code 0".into(), Outcome::Complete),
        ProcessOutcome::Exited(code) => (format!("exited with code {code}"), Outcome::Failed),
        ProcessOutcome::Signaled(signal) => {
            (format!("stopped by signal {signal}"), Outcome::Failed)
        }
        ProcessOutcome::Denied => ("denied".into(), Outcome::Notice),
        ProcessOutcome::TimedOut => ("timed out".into(), Outcome::Failed),
        ProcessOutcome::Cancelled => ("cancelled".into(), Outcome::Notice),
        ProcessOutcome::InvalidTestFilter => ("invalid test filter".into(), Outcome::Failed),
        ProcessOutcome::NoTestsMatched => ("no tests matched".into(), Outcome::Failed),
        ProcessOutcome::SandboxUnavailable => ("sandbox unavailable".into(), Outcome::Failed),
        ProcessOutcome::SandboxSetupFailed => ("sandbox setup failed".into(), Outcome::Failed),
        ProcessOutcome::HostExecutionUnavailable => {
            ("host execution unavailable".into(), Outcome::Failed)
        }
        ProcessOutcome::SpawnFailed => ("spawn failed".into(), Outcome::Failed),
        ProcessOutcome::ResourceLimitExceeded { resource } => (
            format!("resource limit exceeded: {resource:?}"),
            Outcome::Failed,
        ),
        ProcessOutcome::OutputLimitExceeded => ("output limit exceeded".into(), Outcome::Failed),
        ProcessOutcome::OutcomeUnknown => ("outcome unknown".into(), Outcome::Unknown),
        ProcessOutcome::Running => ("still running".into(), Outcome::Notice),
    };
    if matches!(summary.outcome, ProcessOutcome::Exited(0))
        && !summary.profile.settlement_succeeded(
            summary.outcome,
            summary.truncated,
            summary.cleanup_confirmed,
            summary.recovery_hold,
        )
    {
        if summary.truncated && !summary.profile.permits_truncated_settlement() {
            status.push_str(" · output truncated");
        }
        if !summary.cleanup_confirmed {
            status.push_str(" · cleanup unconfirmed");
        }
        if summary.recovery_hold {
            status.push_str(" · recovery hold active");
        }
        return (status, Outcome::Unknown);
    }
    (status, outcome)
}

fn profile_name(profile: ProcessExecutionProfile) -> &'static str {
    match profile {
        ProcessExecutionProfile::OfflineCargoTest => "Offline Cargo test",
        ProcessExecutionProfile::OfflineReadOnlyExecV1 => "Offline/read-only command",
        ProcessExecutionProfile::GitStatusV1 => "Git status",
        ProcessExecutionProfile::IsolatedLoopbackReadOnlyExecV1 => "Loopback-only command",
        ProcessExecutionProfile::RestrictedEgressReadOnlyExecV1 => "Scoped-network command",
        ProcessExecutionProfile::OfflineBoundedWorkspaceExecV1 => "Bounded workspace command",
        ProcessExecutionProfile::DangerFullAccessExecCommandV1 => "Full-access command",
        ProcessExecutionProfile::ExternalSandboxExecCommandV1 => "External-sandbox command",
        ProcessExecutionProfile::SandboxedExecCommandV1 => "Sandboxed command",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentui::testing::TestApp;
    use std::path::Path;

    #[test]
    fn keyboard_detail_navigation_ignores_detached_and_refits_resized_rows() {
        let app = TestApp::new(60, 24);
        let shell = crate::Shell::mount(&app, Path::new("/workspace"), None);
        let slot = View::new(&app).column().shrink(0.0);
        shell.transcript.add(&slot);
        let source = "0123456789".repeat(1000);
        let mut visible =
            ToolCall::mount(&app, &slot, "visible", Outcome::Complete, source.clone());
        let mut detached = ToolCall::mount(&app, &slot, "detached", Outcome::Complete, source);
        // No frame has assigned geometry yet. Mounted rows accept the
        // normal detail shortcut immediately, while detached rows do not.
        assert!(visible.toggle_visible_details(&app, &shell.transcript));
        assert!(visible.toggle_visible_details(&app, &shell.transcript));
        assert!(detached.toggle_details());
        detached.row_view().detach();
        assert!(!detached.toggle_visible_details(&app, &shell.transcript));
        assert!(!detached.page_visible_details(&app, &shell.transcript, true));
        app.render();
        assert!(detached.belongs_to(&shell.transcript));
        assert!(!detached.toggle_visible_details(&app, &shell.transcript));
        assert!(!detached.page_visible_details(&app, &shell.transcript, true));
        assert_eq!(detached.details.borrow().page_bounds().0, 0);
        assert!(visible.toggle_visible_details(&app, &shell.transcript));
        assert_eq!(visible.details.borrow().page_bounds(), (0, 60 * 24));
        app.resize(80, 30);
        app.render();
        shell.transcript.scroll_to(0.0, 0.0);
        app.render();
        assert!(visible.page_visible_details(&app, &shell.transcript, true));
        assert_eq!(
            visible.details.borrow().page_bounds(),
            (80 * 30, 2 * 80 * 30)
        );
        assert!(visible.page_visible_details(&app, &shell.transcript, false));
        assert_eq!(visible.details.borrow().page_bounds(), (0, 80 * 30));
    }

    #[test]
    fn activity_frames_show_only_authoritative_safe_summary_fields() {
        let app = TestApp::new(60, 16);
        let shell = crate::Shell::mount(&app, Path::new("/workspace"), None);
        let call = ToolCall::activity(&app, &shell.transcript, TaskActivityKind::FileRead).unwrap();
        let collapsed = app.render().text();
        assert!(collapsed.contains("File read"));
        assert!(!collapsed.contains("secret.txt"));
        assert!(!call.has_details());
    }

    #[test]
    fn restored_process_summary_does_not_infer_a_failure_from_a_false_success_flag() {
        let app = TestApp::new(60, 16);
        let shell = crate::Shell::mount(&app, Path::new("/workspace"), None);
        let mut call = ToolCall::retained_activity(
            &app,
            &shell.transcript,
            TurnActivitySummary::ProcessFinished {
                succeeded: false,
                output_bytes: 37,
            },
        )
        .unwrap();
        let collapsed = app.render().text();
        assert!(
            collapsed.contains("? Process · outcome unconfirmed"),
            "{collapsed}"
        );
        assert!(!collapsed.contains("Process · failed"), "{collapsed}");
        assert!(call.toggle_details());
        let expanded = app.render().text();
        assert!(expanded.contains("Retained output: 37 bytes"), "{expanded}");
    }

    #[test]
    fn restored_read_only_and_cargo_summaries_keep_false_states_truthful() {
        let app = TestApp::new(80, 20);
        let shell = crate::Shell::mount(&app, Path::new("/workspace"), None);
        ToolCall::retained_activity(
            &app,
            &shell.transcript,
            TurnActivitySummary::OfflineReadOnlyExecFinished {
                succeeded: false,
                output_bytes: 0,
            },
        )
        .unwrap();
        ToolCall::retained_activity(
            &app,
            &shell.transcript,
            TurnActivitySummary::OfflineCargoTestFinished {
                filter_hash: None,
                passed: false,
                retry_any_filter: false,
            },
        )
        .unwrap();

        let frame = app.render().text();
        assert!(
            frame.contains("? Read-only command · outcome unconfirmed"),
            "{frame}"
        );
        assert!(frame.contains("• Cargo test · did not pass"), "{frame}");
        assert!(!frame.contains("Read-only command · failed"), "{frame}");
        assert!(!frame.contains("Cargo test · failed"), "{frame}");
    }

    #[test]
    fn settled_process_frame_has_expandable_authoritative_cleanup_details() {
        let app = TestApp::new(80, 20);
        let shell = crate::Shell::mount(&app, Path::new("/workspace"), None);
        let mut call = ToolCall::process(
            &app,
            &shell.transcript,
            ProcessSummary {
                profile: ProcessExecutionProfile::OfflineReadOnlyExecV1,
                outcome: ProcessOutcome::Exited(0),
                cleanup_confirmed: true,
                recovery_hold: false,
                retained_output_bytes: 12,
                truncated: false,
            },
        );
        let collapsed = app.render().text();
        assert!(collapsed.contains("Process"));
        assert!(!collapsed.contains("0.4s"));
        assert!(!collapsed.contains("Cleanup: confirmed"));
        assert!(call.toggle_details());
        let expanded = app.render().text();
        assert!(expanded.contains("Offline/read-only command"));
        assert!(expanded.contains("exited with code 0"));
        assert!(expanded.contains("Retained output: 12 bytes"));
        assert!(expanded.contains("Cleanup: confirmed"));
    }

    #[test]
    fn zero_exit_with_unconfirmed_cleanup_is_not_presented_as_success() {
        let app = TestApp::new(80, 20);
        let shell = crate::Shell::mount(&app, Path::new("/workspace"), None);
        let mut call = ToolCall::process(
            &app,
            &shell.transcript,
            ProcessSummary {
                profile: ProcessExecutionProfile::OfflineReadOnlyExecV1,
                outcome: ProcessOutcome::Exited(0),
                cleanup_confirmed: false,
                recovery_hold: false,
                retained_output_bytes: 12,
                truncated: false,
            },
        );
        let collapsed = app.render().text();
        assert!(collapsed.contains("? Process"), "{collapsed}");
        assert!(!collapsed.contains("✓ Process"), "{collapsed}");
        assert!(call.toggle_details());
        let expanded = app.render().text();
        assert!(
            expanded.contains("exited with code 0 · cleanup unconfirmed"),
            "{expanded}"
        );
        assert!(expanded.contains("Cleanup: unconfirmed"), "{expanded}");
    }

    #[test]
    fn pruning_details_keeps_the_summary_row_and_removes_its_detail_widget() {
        let app = TestApp::new(80, 20);
        let shell = crate::Shell::mount(&app, Path::new("/workspace"), None);
        let mut call = ToolCall::process(
            &app,
            &shell.transcript,
            ProcessSummary {
                profile: ProcessExecutionProfile::OfflineReadOnlyExecV1,
                outcome: ProcessOutcome::Exited(0),
                cleanup_confirmed: true,
                recovery_hold: false,
                retained_output_bytes: 987,
                truncated: false,
            },
        );
        assert!(call.has_details());
        call.prune_details();
        assert!(!call.has_details());
        assert!(!call.toggle_details());
        let frame = app.render().text();
        assert!(frame.contains("Process"));
        assert!(!frame.contains("987 bytes"));
    }

    #[test]
    fn process_failure_and_denial_have_distinct_status_tones() {
        let app = TestApp::new(80, 20);
        let shell = crate::Shell::mount(&app, Path::new("/workspace"), None);
        let _failed = ToolCall::process(
            &app,
            &shell.transcript,
            ProcessSummary {
                profile: ProcessExecutionProfile::OfflineReadOnlyExecV1,
                outcome: ProcessOutcome::Exited(2),
                cleanup_confirmed: true,
                recovery_hold: false,
                retained_output_bytes: 0,
                truncated: false,
            },
        );
        let frame = app.render();
        let (cols, rows) = app.size();
        assert!((0..u32::from(rows)).any(|y| {
            (0..u32::from(cols)).any(|x| {
                frame
                    .cell(x, y)
                    .is_some_and(|cell| cell.fg == app.theme().error)
            })
        }));
        let _denied = ToolCall::process(
            &app,
            &shell.transcript,
            ProcessSummary {
                profile: ProcessExecutionProfile::OfflineReadOnlyExecV1,
                outcome: ProcessOutcome::Denied,
                cleanup_confirmed: true,
                recovery_hold: false,
                retained_output_bytes: 0,
                truncated: false,
            },
        );
        let frame = app.render();
        assert!((0..u32::from(rows)).any(|y| {
            (0..u32::from(cols)).any(|x| {
                frame
                    .cell(x, y)
                    .is_some_and(|cell| cell.fg == app.theme().warning)
            })
        }));
    }

    #[test]
    fn older_process_activity_without_result_is_not_rendered_as_success() {
        let app = TestApp::new(72, 12);
        let shell = crate::Shell::mount(&app, Path::new("/workspace"), None);
        let _call =
            ToolCall::activity(&app, &shell.transcript, TaskActivityKind::ProcessFinished).unwrap();
        let frame = app.render();
        assert!(frame.text().contains("? Process"), "{}", frame.text());
        assert!(!frame.text().contains("✓ Process"));
    }

    #[test]
    fn settlement_activity_categories_match_the_authoritative_process_profile() {
        assert_eq!(
            settlement_activity_kinds(ProcessExecutionProfile::OfflineCargoTest),
            &[
                TaskActivityKind::ProcessFinished,
                TaskActivityKind::OfflineCargoTestFinished
            ]
        );
        assert_eq!(
            settlement_activity_kinds(ProcessExecutionProfile::OfflineReadOnlyExecV1),
            &[TaskActivityKind::OfflineReadOnlyExecFinished]
        );
        assert_eq!(
            settlement_activity_kinds(ProcessExecutionProfile::DangerFullAccessExecCommandV1),
            &[TaskActivityKind::ProcessFinished]
        );
    }

    #[test]
    fn activity_rows_keep_reader_position_and_follow_tail_only_from_bottom() {
        let app = TestApp::new(56, 14);
        let shell = crate::Shell::mount(&app, Path::new("/workspace"), None);
        app.render();
        let composer_y = shell.composer.rect().screen_y;
        for index in 0..28 {
            shell
                .transcript
                .add(&Text::new(&app, format!("fixture row {index}")).height(1));
        }
        app.render();
        let bottom = shell.transcript.scroll_position().1;
        assert!(bottom > 0.0);

        shell.transcript.scroll_to(0.0, 0.0);
        app.render();
        let _call =
            ToolCall::activity(&app, &shell.transcript, TaskActivityKind::FileRangeRead).unwrap();
        app.render();
        assert_eq!(shell.transcript.scroll_position().1, 0.0);
        assert_eq!(shell.composer.rect().screen_y, composer_y);

        shell.transcript.scroll_to_bottom();
        app.render();
        let at_bottom = shell.transcript.scroll_position().1;
        let _call =
            ToolCall::activity(&app, &shell.transcript, TaskActivityKind::FileRead).unwrap();
        app.render();
        assert!(shell.transcript.scroll_position().1 >= at_bottom);
    }

    #[test]
    fn process_details_reflow_when_terminal_width_changes() {
        let app = TestApp::new(60, 16);
        let shell = crate::Shell::mount(&app, Path::new("/workspace"), None);
        let mut call = ToolCall::process(
            &app,
            &shell.transcript,
            ProcessSummary {
                profile: ProcessExecutionProfile::OfflineReadOnlyExecV1,
                outcome: ProcessOutcome::Exited(0),
                cleanup_confirmed: true,
                recovery_hold: true,
                retained_output_bytes: 640,
                truncated: true,
            },
        );
        assert!(call.toggle_details());
        let wide = app.render().text();
        assert!(wide.contains("Recovery hold: active"), "{wide}");
        app.resize(28, 12);
        shell.resize(28, 12);
        let narrow = app.render().text();
        let narrow_flat = narrow.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            narrow_flat.contains("Retained output: 640 bytes"),
            "{narrow}"
        );
        assert!(narrow_flat.contains("Recovery hold:"), "{narrow}");
        assert!(narrow_flat.contains("active"), "{narrow}");
    }
}
