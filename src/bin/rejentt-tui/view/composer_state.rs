//! Rendering for the task-status composer and its transcript, caret, route, and hints.

use super::{content_area, key_hints, status_text, ComposerMode, ComposerStatus, ReplyViewport};
use crate::editor::{visible_line, visible_line_for_caret};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::Frame;
use rejentt::task_lifecycle::TaskState;

pub(crate) fn render_state(
    frame: &mut Frame<'_>,
    input: &str,
    input_cursor: usize,
    conversation: Text<'_>,
    status_state: ComposerStatus,
    mode: ComposerMode,
    reply: &mut ReplyViewport,
) {
    let area = content_area(frame.area());
    let line_count = input.split('\n').count();
    let extra_rows = (line_count - 1)
        .min(2)
        .min(usize::from(area.height.saturating_sub(12))) as u16;
    let height = area.height;
    // Keep the composer and caret usable on a one-row terminal. Allocate the
    // real task state (or draft line count) next, then the transcript and hints.
    let input_height = u16::from(height > 0) + extra_rows;
    let (label, color, cancellable, pulse_color) = match status_state {
        #[cfg(any(test, target_os = "linux", target_os = "macos", target_os = "windows"))]
        ComposerStatus::Starting => ("starting", Color::Yellow, true, None),
        #[cfg(any(test, target_os = "linux", target_os = "macos", target_os = "windows"))]
        ComposerStatus::LocalCancellationPending => ("cancelling", Color::Yellow, true, None),
        #[cfg(any(test, target_os = "linux", target_os = "macos", target_os = "windows"))]
        ComposerStatus::LocalWorking { bright } => (
            "running",
            Color::Yellow,
            true,
            Some(if bright {
                Color::LightYellow
            } else {
                Color::Yellow
            }),
        ),
        ComposerStatus::Task(state) => {
            let color = match state {
                Some(TaskState::Running) => Color::Yellow,
                Some(TaskState::Succeeded) => Color::Green,
                Some(TaskState::Cancelled | TaskState::Failed) => Color::Red,
                _ => Color::Cyan,
            };
            (
                state.map_or("", TaskState::as_str),
                color,
                state == Some(TaskState::Running),
                None,
            )
        }
    };
    let status_height = u16::from(height >= 2 && (!label.is_empty() || line_count > 1));
    // The active route belongs to the composer, not the scrolling transcript.
    // Keep input and task status first, then the route before optional hints.
    let route: Option<&str> = match &mode {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        ComposerMode::LocalModel(route) => route.as_deref(),
        _ => None,
    };
    let keys_height =
        u16::from(height >= input_height + status_height + 1 + u16::from(route.is_none()));
    let [body, status, input_area, keys] = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(status_height),
        Constraint::Length(input_height),
        Constraint::Length(keys_height),
    ])
    .areas(area);
    let text = status_text(label, line_count, status.width);
    let keep_marker = text.len() + 2 <= usize::from(status.width);
    let mut status_line = Line::styled(text, Style::default().fg(color));
    if let Some(pulse_color) = pulse_color.filter(|_| keep_marker) {
        status_line
            .spans
            .push(Span::styled(" ●", Style::default().fg(pulse_color)));
    }
    frame.render_widget(status_line, status);
    if body.is_empty() {
        reply.measure(0, 0);
    } else {
        let paragraph = Paragraph::new(conversation).wrap(Wrap { trim: false });
        let offset = reply.measure(paragraph.line_count(body.width), body.height);
        frame.render_widget(paragraph.scroll((offset, 0)), body);
    }

    // Keep the active draft line and its grapheme-aligned caret in view.
    let mut caret = (area.x, area.y);
    if !input_area.is_empty() {
        let prefix = &input[..input_cursor];
        let active = prefix.bytes().filter(|&ch| ch == b'\n').count();
        let line_cursor = prefix.rsplit('\n').next().unwrap_or_default().len();
        let height = usize::from(input_area.height);
        let start = active.saturating_sub(height - 1);
        for (row, line) in input.split('\n').skip(start).take(height).enumerate() {
            let y = input_area.y + row as u16;
            let area = Rect::new(input_area.x, y, input_area.width, 1);
            let selected = start + row == active;
            let position = if selected { line_cursor } else { line.len() };
            let indent = if area.width >= 3 { 2 } else { 0 };
            let text_width = area.width - indent;
            let (content, col) = if selected {
                visible_line_for_caret(line, position, text_width)
            } else {
                visible_line(line, position, text_width)
            };
            let marker = match (indent, row) {
                (0, _) => "",
                (_, 0) => "› ",
                _ => "  ",
            };
            frame.render_widget(
                Line::from(vec![
                    Span::styled(marker, Style::default().fg(Color::Cyan)),
                    Span::raw(content),
                ]),
                area,
            );
            if selected {
                caret = (area.x + indent + col, y);
            }
        }
    }
    // A visible caret also avoids Ratatui's hidden-cursor Drop path on output errors.
    frame.set_cursor_position(caret);
    let mut hints_area = keys;
    if let Some(route) = route {
        // Never show a clipped identity that could be mistaken for a shorter ID.
        let label = [route, "Widen for model", "Model…", "…"]
            .into_iter()
            .find(|s| Line::raw(*s).width() <= usize::from(keys.width))
            .unwrap_or_default();
        frame.render_widget(Line::raw(label), keys);
        let used = (Line::raw(label).width() as u16)
            .saturating_add(3)
            .min(keys.width);
        hints_area.x += used;
        hints_area.width -= used;
    }
    let hints = if !cancellable && crate::palette::help_discovery(input) {
        let choices = if input == crate::palette::HELP_COMMAND {
            [
                "/help | Enter: menu | Esc: exit",
                "/help | Enter: menu",
                "/help",
            ]
        } else {
            [
                "/help | Tab: complete | Esc: exit",
                "/help | Tab: complete",
                "/help",
            ]
        };
        choices
            .into_iter()
            .find(|label| label.len() <= usize::from(hints_area.width))
            .unwrap_or_else(|| key_hints(&mode, cancellable, hints_area.width))
    } else {
        key_hints(&mode, cancellable, hints_area.width)
    };
    frame.render_widget(Line::from(hints), hints_area);
}
