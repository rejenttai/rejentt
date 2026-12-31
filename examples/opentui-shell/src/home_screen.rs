//! Native first-run and idle screen for the retained workspace chat.

use crate::{RejenttDark, Shell};
use opentui::prelude::*;
use rejentt::frontend::session_model::SessionModelRoute;
use std::time::{Duration, SystemTime};

const MAX_VISIBLE_SESSIONS: usize = 5;

#[derive(Clone, Debug)]
pub(crate) struct RecentSession {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) updated_at: Option<SystemTime>,
}

impl From<rejentt::cli::ChatSessionSummary> for RecentSession {
    fn from(summary: rejentt::cli::ChatSessionSummary) -> Self {
        Self {
            id: summary.thread_id.to_string(),
            title: summary.title,
            updated_at: summary.updated_at,
        }
    }
}

pub(crate) struct HomeScreen {
    root: View,
}

impl HomeScreen {
    pub(crate) fn mount(
        app: &App,
        shell: &Shell,
        route: Option<&SessionModelRoute>,
        sessions: &[RecentSession],
        session_list_available: bool,
        skipped_sessions: usize,
    ) -> Self {
        let root = View::new(app)
            .column()
            .min_width(0)
            .shrink(0.0)
            .margin_edge(Edge::Top, 2);
        let title = Text::new(app, "Rejentt")
            .fg(RejenttDark::WORK_MODE_LABEL)
            .bold()
            .height(1)
            .shrink(0.0);
        let intro = Text::new(app, "A native workspace for agent tasks")
            .fg(app.theme().muted)
            .height(1)
            .shrink(0.0);
        let workspace = Text::new(app, "Workspace captured")
            .fg(app.theme().success)
            .height(1)
            .shrink(0.0)
            .margin_edge(Edge::Top, 1);
        let model = Text::new(app, model_readiness(route))
            .fg(if route.is_some() {
                app.theme().success
            } else {
                app.theme().warning
            })
            .height(1)
            .truncate(true)
            .shrink(0.0);
        let recent_heading = Text::new(app, "Recent sessions")
            .fg(RejenttDark::REASONING_LABEL)
            .bold()
            .height(1)
            .shrink(0.0)
            .margin_edge(Edge::Top, 2);
        root.child(&title)
            .child(&intro)
            .child(&workspace)
            .child(&model)
            .child(&recent_heading);

        if !session_list_available {
            root.child(
                &Text::new(app, "Saved sessions could not be loaded")
                    .fg(app.theme().warning)
                    .height(1)
                    .shrink(0.0),
            );
        } else if sessions.is_empty() {
            root.child(
                &Text::new(app, "No saved sessions in this workspace")
                    .fg(app.theme().muted)
                    .height(1)
                    .shrink(0.0),
            );
        } else {
            for session in sessions.iter().take(MAX_VISIBLE_SESSIONS) {
                let title = safe_session_title(&session.title);
                let label = Text::new(
                    app,
                    vec![
                        Span::styled("• ", Style::new().fg(RejenttDark::SHORTCUT_KEY)),
                        Span::raw(title),
                        Span::styled(
                            format!("  {}", updated_label(session.updated_at)),
                            Style::new().dim(),
                        ),
                    ],
                )
                .height(1)
                .truncate(true)
                .shrink(0.0);
                root.child(&label);
            }
            if sessions.len() > MAX_VISIBLE_SESSIONS {
                root.child(
                    &Text::new(
                        app,
                        format!(
                            "{} more · Ctrl+P then Sessions",
                            sessions.len() - MAX_VISIBLE_SESSIONS
                        ),
                    )
                    .fg(app.theme().muted)
                    .height(1)
                    .shrink(0.0),
                );
            }
        }
        if skipped_sessions > 0 {
            root.child(
                &Text::new(
                    app,
                    format!("{skipped_sessions} saved session(s) could not be validated"),
                )
                .fg(app.theme().warning)
                .height(1)
                .truncate(true)
                .shrink(0.0),
            );
        }
        root.child(
            &Text::new(
                app,
                "Ctrl+P · sessions and model   /sessions · resume a chat",
            )
            .fg(app.theme().muted)
            .height(1)
            .truncate(true)
            .shrink(0.0)
            .margin_edge(Edge::Top, 2),
        );
        crate::transcript_layout::align_message(app, &root);
        shell.transcript.add(&root);
        Self { root }
    }

    pub(crate) fn dismiss(&self) {
        self.root.detach();
    }
}

fn model_readiness(route: Option<&SessionModelRoute>) -> String {
    match route {
        Some(route) => format!(
            "Model selected · {} / {} · provider checked when a task starts",
            safe_display(&route.provider),
            safe_display(&route.model)
        ),
        None => "No model selected · Ctrl+P then Switch model".into(),
    }
}

pub(crate) fn safe_session_title(value: &str) -> String {
    let visible = safe_display(value);
    if visible.trim().is_empty() {
        "Untitled chat".into()
    } else {
        visible
    }
}

fn safe_display(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                '�'
            } else {
                ch
            }
        })
        .collect()
}

pub(crate) fn updated_label(updated_at: Option<SystemTime>) -> String {
    let Some(updated_at) = updated_at else {
        return "time unavailable".into();
    };
    let elapsed = SystemTime::now()
        .duration_since(updated_at)
        .unwrap_or(Duration::ZERO);
    match elapsed.as_secs() {
        0..=59 => "just now".into(),
        seconds @ 60..=3_599 => format!("{}m ago", seconds / 60),
        seconds @ 3_600..=86_399 => format!("{}h ago", seconds / 3_600),
        seconds => format!("{}d ago", seconds / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentui::testing::TestApp;
    use std::path::Path;

    #[test]
    fn home_frame_shows_readiness_and_bounded_recent_sessions() {
        let app = TestApp::new(72, 20);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let sessions = (0..7)
            .map(|index| RecentSession {
                id: format!("session-{index}"),
                title: format!("Recent task {index}"),
                updated_at: None,
            })
            .collect::<Vec<_>>();
        let home = HomeScreen::mount(&app, &shell, None, &sessions, true, 1);
        let frame = app.render().text();
        assert!(frame.contains("Workspace captured"), "{frame}");
        assert!(frame.contains("No model selected"), "{frame}");
        assert!(frame.contains("Recent task 0"), "{frame}");
        assert!(frame.contains("Recent task 4"), "{frame}");
        assert!(!frame.contains("Recent task 5"), "{frame}");
        assert!(frame.contains("2 more"), "{frame}");
        assert!(frame.contains("could not be validated"), "{frame}");
        home.dismiss();
        assert!(!app.render().text().contains("Recent task 0"));
    }

    #[test]
    fn selected_model_is_not_reported_as_provider_connectivity() {
        let route = SessionModelRoute {
            provider: "fixture".into(),
            model: "local model".into(),
            connection_binding: None,
        };
        let label = model_readiness(Some(&route));
        assert!(label.contains("Model selected"));
        assert!(label.contains("provider checked when a task starts"));
        assert!(!label.contains("ready"));
    }
}
