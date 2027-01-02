//! Native Rejentt terminal renderer.

// Shared native Markdown presentation. The runtime adapter mounts it only for
// authoritative assistant output and reconciles it with the Core final reply.
#[allow(dead_code)]
mod streaming_presentation;
// Standalone native previews remain available as separate CLI entry points.
#[cfg(all(
    feature = "runtime-host",
    any(target_os = "linux", target_os = "macos")
))]
mod companion_modes;
#[cfg(all(
    feature = "runtime-host",
    any(target_os = "linux", target_os = "macos")
))]
mod event_viewer;
#[cfg(all(
    feature = "runtime-host",
    any(target_os = "linux", target_os = "macos")
))]
mod local_read_view;
#[allow(dead_code)]
mod motion;
#[cfg(feature = "runtime-host")]
mod provider_menu;
#[cfg(feature = "runtime-host")]
mod runtime_chat;
#[cfg(feature = "runtime-host")]
mod tool_call;
#[cfg(all(feature = "runtime-host", windows))]
mod windows_console;
#[cfg(all(feature = "runtime-host", windows))]
mod windows_preview;
#[cfg(all(feature = "runtime-host", any(windows, test)))]
mod windows_terminal_queries;
#[allow(dead_code)]
mod working_status;

mod appearance;
#[cfg(all(test, feature = "runtime-host"))]
mod golden_frames;
#[cfg(feature = "runtime-host")]
mod home_screen;
#[cfg(feature = "runtime-host")]
mod message_clock;
mod transcript_layout;
#[cfg(feature = "runtime-host")]
mod ui;

use appearance::RejenttDark;
use opentui::prelude::*;
#[cfg(feature = "runtime-host")]
use rejentt::cli::TuiWorkspacePermission;
use std::cell::Cell;
use std::io::{self, IsTerminal};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

const MAX_DRAFT_ROWS: u16 = 6;
const DRAFT_PLACEHOLDER: &str = "Write a draft...";

#[cfg(feature = "runtime-host")]
type SlashGeometry = (u16, u16, u16, u16);

#[derive(Clone)]
struct Shell {
    root: View,
    workspace_header: View,
    tokens: Text,
    token_room: Rc<Cell<bool>>,
    transcript: ScrollBox,
    #[cfg(feature = "runtime-host")]
    archive: ScrollBox,
    #[cfg(feature = "runtime-host")]
    archive_selected: Rc<Cell<bool>>,
    #[cfg(feature = "runtime-host")]
    transcript_room: Rc<Cell<bool>>,
    #[cfg(feature = "runtime-host")]
    message_clock: message_clock::MessageClock,
    status: working_status::WorkingStatus,
    follow_up: Text,
    prompt: Text,
    draft: Textarea,
    composer: View,
    #[cfg(feature = "runtime-host")]
    work_mode: Rc<Cell<Option<&'static str>>>,
    #[cfg(feature = "runtime-host")]
    mode_permission: Rc<Cell<Option<TuiWorkspacePermission>>>,
    #[cfg(feature = "runtime-host")]
    mode_border_focused: Rc<Cell<bool>>,
    #[cfg(feature = "runtime-host")]
    permission_room: Rc<Cell<bool>>,
    #[cfg(feature = "runtime-host")]
    work_mode_label: Text,
    #[cfg(feature = "runtime-host")]
    mode_room: Rc<Cell<bool>>,
    #[cfg(feature = "runtime-host")]
    slash_slot: View,
    #[cfg(feature = "runtime-host")]
    slash_rows: Rc<Cell<u16>>,
    #[cfg(feature = "runtime-host")]
    slash_geometry: Rc<Cell<Option<SlashGeometry>>>,
    footer_row: View,
    footer: Text,
    model_footer: Text,
    model_footer_room: Rc<Cell<bool>>,
}

impl Shell {
    fn mount(app: &App, workspace: &Path, home: Option<&Path>) -> Self {
        let workspace = Text::new(app, workspace_label(workspace, home))
            .fg(app.theme().muted)
            .truncate(true)
            .height(1)
            .min_width(0)
            .grow(1.0);
        let tokens = Text::new(app, "")
            .height(1)
            .shrink(0.0)
            .fg(RejenttDark::SECONDARY)
            .visible(false);
        let workspace_header = View::new(app)
            .row()
            .gap(2)
            .height(1)
            .shrink(0.0)
            .child(&workspace)
            .child(&tokens);
        let transcript = ScrollBox::new(app)
            .axes(false, true)
            .sticky(true)
            .min_height(0)
            .grow(1.0);
        #[cfg(feature = "runtime-host")]
        let archive = ScrollBox::new(app)
            .axes(false, true)
            .sticky(false)
            .min_height(0)
            .grow(1.0)
            .visible(false);
        let status = working_status::WorkingStatus::new(app);
        let follow_up = Text::new(app, "")
            .fg(app.theme().muted)
            .height(1)
            .shrink(0.0)
            .truncate(true)
            .visible(false);
        let (composer, prompt, draft) = mount_composer(app);
        // OpenTUI 0.9.18 gives native border titles the border style itself.
        // Keep the border untouched; paint a styled one-row label over it.
        #[cfg(feature = "runtime-host")]
        let work_mode_label = Text::new(app, "")
            .absolute()
            .height(1)
            .fg(RejenttDark::WORK_MODE_LABEL)
            .bg(app.theme().background)
            .z_index(1)
            .visible(false);
        #[cfg(feature = "runtime-host")]
        let slash_slot = View::new(app)
            .column()
            .absolute()
            .z_index(2000)
            .bg(app.theme().surface)
            .min_height(0)
            .shrink(0.0)
            .visible(false);
        let footer = Text::new(
            app,
            RejenttDark::shortcut("Draft only (not connected) · ", "Ctrl+C", " exit"),
        )
        .fg(app.theme().muted)
        .truncate(true)
        .height(1)
        .min_width(0)
        .grow(1.0);
        let model_footer = Text::new(app, "")
            .fg(app.theme().muted)
            .truncate(true)
            .height(1)
            .shrink(0.0)
            .visible(false);
        let footer_row = View::new(app)
            .row()
            .height(1)
            .shrink(0.0)
            .gap(1)
            .child(&footer)
            .child(&model_footer);

        let root = app.root();
        root.column().child(&workspace_header).child(&transcript);
        #[cfg(feature = "runtime-host")]
        root.child(&archive);
        root.child(status.widget()).child(&follow_up);
        #[cfg(feature = "runtime-host")]
        root.child(&slash_slot);
        root.child(&composer).child(&footer_row);
        #[cfg(feature = "runtime-host")]
        root.child(&work_mode_label);

        let shell = Self {
            root,
            workspace_header,
            tokens,
            token_room: Rc::new(Cell::new(false)),
            transcript,
            #[cfg(feature = "runtime-host")]
            archive,
            #[cfg(feature = "runtime-host")]
            archive_selected: Rc::new(Cell::new(false)),
            #[cfg(feature = "runtime-host")]
            transcript_room: Rc::new(Cell::new(true)),
            #[cfg(feature = "runtime-host")]
            message_clock: message_clock::MessageClock::default(),
            status,
            follow_up,
            prompt,
            draft,
            composer,
            #[cfg(feature = "runtime-host")]
            work_mode: Rc::new(Cell::new(None)),
            #[cfg(feature = "runtime-host")]
            mode_permission: Rc::new(Cell::new(None)),
            #[cfg(feature = "runtime-host")]
            mode_border_focused: Rc::new(Cell::new(false)),
            #[cfg(feature = "runtime-host")]
            permission_room: Rc::new(Cell::new(false)),
            #[cfg(feature = "runtime-host")]
            work_mode_label,
            #[cfg(feature = "runtime-host")]
            mode_room: Rc::new(Cell::new(false)),
            #[cfg(feature = "runtime-host")]
            slash_slot,
            #[cfg(feature = "runtime-host")]
            slash_rows: Rc::new(Cell::new(0)),
            #[cfg(feature = "runtime-host")]
            slash_geometry: Rc::new(Cell::new(None)),
            footer_row,
            footer,
            model_footer,
            model_footer_room: Rc::new(Cell::new(false)),
        };
        let (cols, rows) = app.size();
        shell.resize(cols, rows);
        #[cfg(feature = "runtime-host")]
        {
            let focus_shell = shell.clone();
            shell
                .draft
                .on_focus(move |_, _| focus_shell.layout_work_mode());
        }
        shell.draft.focus();
        shell
    }

    #[cfg(feature = "runtime-host")]
    fn set_slash_rows(&self, app: &App, rows: u16) {
        self.slash_rows.set(rows);
        self.layout_slash(app.size().1);
        if rows > 0 {
            let shell = self.clone();
            app.defer(move |cx| shell.layout_slash(cx.app().size().1));
        }
    }

    #[cfg(feature = "runtime-host")]
    fn layout_slash(&self, terminal_rows: u16) {
        let anchor = self.composer.rect();
        let parent = self.root.rect();
        let left = (anchor.screen_x - parent.screen_x).max(0.0) as u16;
        let bottom = (anchor.screen_y - parent.screen_y).max(0.0) as u16;
        let width = anchor.width.max(0.0) as u16;
        let height = self.slash_rows.get().min(10).min(bottom);
        let geometry = (height > 0 && width > 0 && bottom < terminal_rows).then_some((
            left,
            bottom.saturating_sub(height),
            width,
            height,
        ));
        if self.slash_geometry.replace(geometry) == geometry {
            return;
        }
        if let Some((left, top, width, height)) = geometry {
            self.slash_slot
                .position(Edge::Left, left)
                .position(Edge::Top, top)
                .width(width)
                .height(height)
                .visible(true);
        } else {
            self.slash_slot.visible(false);
        }
    }

    #[cfg(feature = "runtime-host")]
    fn set_tokens(&self, label: Option<&str>) {
        self.tokens.set_text(label.unwrap_or(""));
        self.layout_tokens();
    }

    fn layout_tokens(&self) {
        self.tokens
            .visible(self.token_room.get() && !self.tokens.text().is_empty());
    }

    #[cfg(feature = "runtime-host")]
    fn set_work_mode(
        &self,
        label: Option<&'static str>,
        permission: Option<TuiWorkspacePermission>,
    ) {
        self.work_mode.set(label);
        self.mode_permission.set(permission);
        self.layout_work_mode();
    }

    #[cfg(feature = "runtime-host")]
    fn layout_work_mode(&self) {
        let mode = self.work_mode.get().filter(|_| self.mode_room.get());
        let permission = self
            .mode_permission
            .get()
            .filter(|_| self.permission_room.get());
        if let Some(mode) = mode {
            let focused = self.draft.is_focused();
            let focus_changed = self.mode_border_focused.replace(focused) != focused;
            let border_color = if focused {
                RejenttDark::COMPOSER_FOCUSED_BORDER
            } else {
                RejenttDark::COMPOSER_BORDER
            };
            let mode_style = Style::new().fg(RejenttDark::WORK_MODE_LABEL).bold();
            let (title, spans) = if let Some(permission) = permission {
                let (label, label_color) = match permission {
                    TuiWorkspacePermission::ReadOnly => ("Read", border_color),
                    TuiWorkspacePermission::Ask => ("Ask", RejenttDark::ASK_PERMISSION_LABEL),
                    TuiWorkspacePermission::Auto => ("Auto", RejenttDark::AUTO_PERMISSION_LABEL),
                    TuiWorkspacePermission::FullAccess => {
                        ("Full", RejenttDark::FULL_PERMISSION_LABEL)
                    }
                };
                (
                    format!(" {label} • {mode} "),
                    vec![
                        Span::styled(format!(" {label}"), Style::new().fg(label_color)),
                        Span::styled(" • ", Style::new().fg(border_color)),
                        Span::styled(format!("{mode} "), mode_style),
                    ],
                )
            } else {
                let text = format!(" {mode} ");
                (text.clone(), vec![Span::styled(text, mode_style)])
            };
            if focus_changed || self.work_mode_label.text() != title {
                // Every glyph in this label, including the bullet, occupies one cell.
                self.work_mode_label.width(title.chars().count() as u16);
                self.work_mode_label.set_text(spans);
            }
        }
        self.work_mode_label.visible(mode.is_some());
    }

    #[cfg(feature = "runtime-host")]
    fn set_footer_model(&self, model: Vec<Span<'static>>) {
        self.model_footer.set_text(model);
        self.layout_footer_model();
    }

    fn layout_footer_model(&self) {
        self.model_footer
            .visible(self.model_footer_room.get() && !self.model_footer.text().is_empty());
    }

    #[cfg(feature = "runtime-host")]
    fn show_archive(&self, selected: bool) {
        self.archive_selected.set(selected);
        self.transcript
            .visible(self.transcript_room.get() && !selected);
        self.archive.visible(self.transcript_room.get() && selected);
    }

    #[cfg(feature = "runtime-host")]
    fn visible_transcript(&self) -> &ScrollBox {
        if self.archive_selected.get() {
            &self.archive
        } else {
            &self.transcript
        }
    }

    fn resize(&self, cols: u16, rows: u16) {
        let (horizontal, vertical) = RejenttDark::outer_insets(cols, rows);
        self.root.padding_x(horizontal).padding_y(vertical);
        transcript_layout::resize(&self.transcript, cols, horizontal);
        #[cfg(feature = "runtime-host")]
        transcript_layout::resize(&self.archive, cols, horizontal);
        #[cfg(feature = "runtime-host")]
        self.message_clock.resize(cols);
        let cols = cols.saturating_sub(horizontal * 2);
        let rows = rows.saturating_sub(vertical * 2);
        let chrome = rows >= 6;
        let gap = if chrome { vertical } else { 0 };
        self.workspace_header.margin_edge(Edge::Bottom, gap);
        self.footer_row.margin_edge(Edge::Top, gap);
        // Keep a notice above the editor even in compact terminals. Drop
        // the editor border only if it would crowd out the notice.
        let notice_room = self.status.has_notice() && rows >= 2 && cols > 0;
        let border = cols >= 5 && rows >= 3 + u16::from(notice_room);
        self.workspace_header.visible(chrome);
        self.footer_row.visible(chrome);
        self.footer.visible(chrome);
        self.model_footer_room.set(chrome && cols >= 24);
        self.model_footer.max_width(cols.saturating_sub(12));
        self.layout_footer_model();
        // Keep the prompt outside the editable buffer. Drop the inner
        // inset first on narrow screens, then the prompt if necessary.
        let inset = u16::from(border && cols >= 9);
        self.composer
            .border_sides(if border { Sides::ALL } else { Sides::NONE })
            .padding_x(inset);
        #[cfg(feature = "runtime-host")]
        {
            self.mode_room.set(border && cols >= 11);
            self.permission_room.set(border && cols >= 25);
            // Horizontal padding and the corner stay outside the label. Its
            // bottom offset tracks the fixed footer, not the draft height.
            self.work_mode_label
                .position(Edge::Right, horizontal + 1)
                .position(Edge::Bottom, vertical + gap + u16::from(chrome));
            self.layout_work_mode();
        }
        // The status strip shares the composer's inner edges, not its border.
        self.status.widget().padding_x(u16::from(border) + inset);
        let content_cols = cols.saturating_sub(u16::from(border) * 2 + inset * 2);
        self.prompt.visible(content_cols >= 3);

        self.token_room.set(chrome && cols >= 60);
        self.layout_tokens();
        self.status
            .set_room(notice_room || (rows >= 8 && cols >= 12));
        self.follow_up
            .visible(rows >= 10 && cols >= 12 && !self.follow_up.text().is_empty());
        let reserved = u16::from(chrome) * 2
            + u16::from(border) * 2
            + gap * 2
            + u16::from(self.status.widget().is_visible())
            + u16::from(self.follow_up.is_visible());
        let available = rows.saturating_sub(reserved);
        // A long draft must not consume the last visible conversation row.
        let history_rows = u16::from(available >= 2);
        self.draft.max_height(
            available
                .saturating_sub(history_rows)
                .clamp(1, MAX_DRAFT_ROWS),
        );
        #[cfg(not(feature = "runtime-host"))]
        self.transcript.visible(history_rows != 0);
        #[cfg(feature = "runtime-host")]
        {
            self.transcript_room.set(history_rows != 0);
            self.show_archive(self.archive_selected.get());
        }
    }
}

// Native editor state is owned by one widget for its entire lifetime.
// Resize adjusts constraints rather than replacing text, cursor or undo history.
fn mount_composer(app: &App) -> (View, Text, Textarea) {
    let theme = app.theme();
    let prompt = Text::new(app, format!("{} ", RejenttDark::COMPOSER_GLYPH))
        .fg(theme.foreground)
        .width(2)
        .height(1)
        .shrink(0.0);
    let draft = Textarea::new(app)
        .grow(1.0)
        .min_height(1)
        .max_height(MAX_DRAFT_ROWS)
        .max_length(4096)
        .wrap(WrapMode::Word)
        .placeholder(DRAFT_PLACEHOLDER)
        .placeholder_color(RejenttDark::SECONDARY)
        .colors(theme.foreground, theme.background)
        .focused_colors(theme.foreground, theme.background)
        .bind("shift+enter", EditorAction::Newline)
        // Until there is a real submission route, neither Enter nor
        // Alt+Enter sends a turn. Never clear the buffer on a fake submit.
        .unbind("alt+enter");
    crate::appearance::style_composer_selection(app, &draft);
    let composer = View::new(app)
        .row()
        .bg(theme.background)
        .border(RejenttDark::BORDER)
        .border_color(RejenttDark::COMPOSER_BORDER)
        .focus_border_color(RejenttDark::COMPOSER_FOCUSED_BORDER)
        .shrink(0.0)
        .child(&prompt)
        .child(&draft);
    (composer, prompt, draft)
}

// The path is actual process state. Prevent control characters and directional
// overrides from becoming terminal instructions or misleading visible labels.
fn workspace_label(path: &Path, home: Option<&Path>) -> String {
    display_workspace_path(path, home)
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

// Use native path components rather than textual prefixes or separator
// heuristics. This never resolves symlinks or changes the actual workspace.
fn display_workspace_path(path: &Path, home: Option<&Path>) -> String {
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return path.to_string_lossy().into_owned();
    }
    let relative = home
        .filter(|home| {
            home.is_absolute() && !home.components().any(|part| part == Component::ParentDir)
        })
        .and_then(|home| path.strip_prefix(home).ok());
    let source = relative.unwrap_or(path);
    let count = source
        .components()
        .filter(|part| matches!(part, Component::Normal(_)))
        .count();
    if relative.is_some() {
        let mut label = String::from("~");
        for (index, part) in source.components().enumerate() {
            let Component::Normal(name) = part else {
                continue;
            };
            label.push('/');
            let name = name.to_string_lossy();
            if index + 2 < count {
                label.push_str(short_directory(&name));
            } else {
                label.push_str(&name);
            }
        }
        return label;
    }
    if count <= 2 {
        return path.to_string_lossy().into_owned();
    }
    // Prefix/root components (including Windows drive or UNC share) are
    // preserved. Only actual directory names before the last two shorten.
    let mut label = PathBuf::new();
    let mut remaining = count;
    for part in path.components() {
        match part {
            Component::Normal(name) => {
                if remaining > 2 {
                    label.push(short_directory(&name.to_string_lossy()));
                } else {
                    label.push(name);
                }
                remaining -= 1;
            }
            _ => label.push(part.as_os_str()),
        }
    }
    label.to_string_lossy().into_owned()
}

fn short_directory(name: &str) -> &str {
    // Keep leading dots, and end on a Unicode scalar boundary.
    match name.char_indices().find(|(_, ch)| *ch != '.') {
        Some((index, ch)) => &name[..index + ch.len_utf8()],
        None => name,
    }
}

fn main() {
    let result = run_main();
    #[cfg(unix)]
    if let Some(signal) = opentui::term::take_termination_signal() {
        std::process::exit(128 + signal);
    }
    if let Err(error) = result {
        write_startup_error(error.as_ref());
        std::process::exit(1);
    }
}

fn run_main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(feature = "runtime-host")]
    if let [option] = args.as_slice() {
        if option == "--version" {
            println!("rejentt-tui {}", rejentt::VERSION);
            return Ok(());
        }
        if option == "--help" || option == "-h" {
            println!(concat!(
                "Rejentt TUI (OpenTUI)\n\n",
                "  rejentt-tui --help\n",
                "  rejentt-tui --version\n",
                "  rejentt-tui --take-terminal"
            ));
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            println!(concat!(
                "  rejentt-tui --take-terminal --chat WORKSPACE\n",
                "  rejentt-tui --take-terminal --pick-model\n",
                "  rejentt-tui --inspect-checkpoint FILE\n",
                "\nSet REJENTT_TUI_REDUCED_MOTION=1 to hide the local working dot ",
                "while keeping the task status visible."
            ));
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            println!(concat!(
                "  rejentt-tui --take-terminal --read-local WORKSPACE\n",
                "  rejentt-tui --take-terminal --view-events-fd FD [--recover-incomplete-tail]\n",
                "  rejentt-tui --take-terminal --follow-events-fd FD [--ready-fd FD]\n",
            ));
            println!("Without a mode, --take-terminal opens a scripted preview that does not connect a model.");
            return Ok(());
        }
    }
    #[cfg(feature = "runtime-host")]
    if let [option, path] = args.as_slice() {
        if option == "--inspect-checkpoint" {
            rejentt::cli::write_saved_task_inspection(
                std::path::Path::new(path),
                &mut io::stdout().lock(),
            )
            .map_err(|error| match error.kind() {
                io::ErrorKind::InvalidData => {
                    io::Error::new(error.kind(), "invalid saved task checkpoint")
                }
                _ => error,
            })?;
            return Ok(());
        }
    }
    #[cfg(feature = "runtime-host")]
    if args.first().is_some_and(|arg| arg == "--take-terminal")
        && args.get(1).is_some_and(|arg| arg == "--inspect-checkpoint")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "checkpoint inspection does not take over a standalone terminal; run rejentt-tui --inspect-checkpoint FILE",
        )
        .into());
    }
    #[cfg(all(feature = "runtime-host", windows))]
    if args.first().is_some_and(|arg| arg == "--take-terminal") {
        let unavailable = match args.get(1).and_then(|mode| mode.to_str()) {
            Some("--read-local") => Some(
                "local read is available only on Linux and macOS; use rejentt-tui --take-terminal in a standalone terminal for the scripted preview (no model or workspace access)",
            ),
            Some("--view-events-fd") => {
                Some("event capture view is available only on Linux and macOS")
            }
            Some("--follow-events-fd") => {
                Some("live event view is available only on Linux and macOS")
            }
            _ => None,
        };
        if let Some(message) = unavailable {
            return Err(io::Error::new(io::ErrorKind::Unsupported, message).into());
        }
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "OpenTUI shell requires an interactive terminal; run rejentt-tui --take-terminal in a standalone terminal or see rejentt-tui --help",
        )
        .into());
    }
    #[cfg(unix)]
    if args.first().is_some_and(|arg| arg == "--take-terminal") {
        ensure_shutdown_signals_unblocked()?;
    }
    #[cfg(all(
        feature = "runtime-host",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    if args.first().is_some_and(|arg| arg == "--take-terminal") {
        if args.len() == 1 {
            #[cfg(windows)]
            return windows_preview::run();
            #[cfg(not(windows))]
            return companion_modes::preview();
        }
        if args.len() == 2 && args[1] == "--pick-model" {
            #[cfg(windows)]
            return open_shell(std::env::current_dir()?, true, true);
            #[cfg(not(windows))]
            return companion_modes::pick_model();
        }
        if let [_, mode, workspace] = args.as_slice() {
            if mode == "--chat" {
                return open_shell(std::path::PathBuf::from(workspace), true, false);
            }
        }
        if let [_, mode, workspace] = args.as_slice() {
            if mode == "--read-local" {
                #[cfg(windows)]
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "local read requires descriptor-relative workspace tools",
                )
                .into());
                #[cfg(not(windows))]
                return local_read_view::run(std::path::Path::new(workspace));
            }
        }
        #[cfg(windows)]
        return Err(
            io::Error::new(io::ErrorKind::InvalidInput, "unsupported Windows TUI mode").into(),
        );
        #[cfg(not(windows))]
        return event_viewer::run(&args);
    }
    let runtime_requested = match args.as_slice() {
        [] => false,
        [flag] if flag == "--runtime-chat" => true,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported OpenTUI arguments",
            )
            .into())
        }
    };
    #[cfg(unix)]
    ensure_shutdown_signals_unblocked()?;
    open_shell(std::env::current_dir()?, runtime_requested, false)
}

fn write_startup_error(error: &dyn std::error::Error) {
    let message = format!("Error: {error}\n");
    #[cfg(unix)]
    {
        use std::os::fd::RawFd;
        let fd: RawFd = libc::STDERR_FILENO;
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return;
        }
        let bytes = message.as_bytes();
        let mut written = 0;
        while written < bytes.len() {
            let result =
                unsafe { libc::write(fd, bytes[written..].as_ptr().cast(), bytes.len() - written) };
            if result > 0 {
                written += result as usize;
            } else if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
            {
                continue;
            } else {
                break;
            }
        }
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let _ = io::stderr().lock().write_all(message.as_bytes());
    }
}

#[cfg(unix)]
fn ensure_shutdown_signals_unblocked() -> io::Result<()> {
    let required = [
        libc::SIGHUP,
        libc::SIGINT,
        libc::SIGQUIT,
        libc::SIGTERM,
        libc::SIGTSTP,
        libc::SIGTTIN,
        libc::SIGTTOU,
    ];
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    let result = unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut mask) };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result));
    }
    for signal in required {
        let blocked = unsafe { libc::sigismember(&mask, signal) };
        if blocked < 0 {
            return Err(io::Error::last_os_error());
        }
        if blocked == 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("launcher blocks required shutdown signal {signal}"),
            ));
        }
    }
    Ok(())
}

fn open_shell(
    workspace: PathBuf,
    runtime_requested: bool,
    initial_model_picker: bool,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(all(windows, feature = "runtime-host")))]
    let _ = initial_model_picker;
    #[cfg(not(feature = "runtime-host"))]
    if runtime_requested {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "build with runtime-host").into());
    }
    #[cfg(feature = "runtime-host")]
    let host = if runtime_requested {
        Some(runtime_chat::Host::capture(&workspace)?)
    } else {
        None
    };
    let app = crate::appearance::ColorPolicy::open()?;
    let home = std::env::home_dir();
    let shell = Shell::mount(&app, &workspace, home.as_deref());
    #[cfg(feature = "runtime-host")]
    let chat = host.map(|host| runtime_chat::Chat::install(&app, shell.clone(), host));
    #[cfg(all(windows, feature = "runtime-host"))]
    if initial_model_picker {
        if let Some(chat) = &chat {
            chat.borrow_mut().open_model_picker(&app);
        }
    }
    #[cfg(feature = "runtime-host")]
    let resize_chat = chat.clone();
    app.on_resize(move |_cx, cols, rows| {
        shell.resize(cols, rows);
        #[cfg(feature = "runtime-host")]
        if let Some(chat) = resize_chat.as_ref() {
            chat.borrow().resize_menu(_cx.app(), cols, rows);
        }
    });
    let result = app.run();
    #[cfg(feature = "runtime-host")]
    if let Some(chat) = chat {
        chat.borrow_mut().shutdown();
    }
    result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentui::testing::TestApp;

    #[cfg(feature = "runtime-host")]
    #[test]
    fn workspace_header_preserves_long_thai_path_and_token_alignment_when_resized() {
        let app = TestApp::new(80, 24);
        let path = format!("/ก/{}", "โครงการภาษาไทย".repeat(12));
        let shell = Shell::mount(&app, Path::new(&path), None);
        let label = "2.40k in · 105 out · last decision";
        shell.set_tokens(Some(label));
        let frame = app.render();
        let row = frame.row(1);
        assert!(
            row.starts_with("  /ก/") && row.trim_end().ends_with(label),
            "{row}"
        );
        assert_eq!(frame.text().matches(label).count(), 1);
        app.resize(47, 16);
        shell.resize(47, 16);
        assert!(app.render().row(0).starts_with(" /ก/"));
        assert!(!app.render().text().contains(label));
        app.resize(80, 24);
        shell.resize(80, 24);
        assert!(app.render().row(1).trim_end().ends_with(label));
    }

    #[test]
    fn native_editor_preserves_draft_across_resize() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        app.render();
        app.paste("hello\nภาษาไทย");
        assert_eq!(shell.draft.text(), "hello\nภาษาไทย");
        app.resize(36, 12);
        shell.resize(36, 12);
        app.render();
        assert_eq!(shell.draft.text(), "hello\nภาษาไทย");
        assert!(shell.draft.rect().height >= 1.0);
    }

    #[test]
    fn native_shell_has_real_border_and_no_model_or_usage_claim() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let frame = app.render();
        assert!(frame.row(1).contains("/workspace"));
        assert!(frame.row(22).contains("Draft only (not connected)"));
        let area = shell.composer.rect();
        let top = frame.row(area.screen_y as u32);
        let bottom = frame.row((area.screen_y + f64::from(area.height) - 1.0) as u32);
        assert!(top.contains('╭') && top.contains('╮'));
        assert!(bottom.contains('╰') && bottom.contains('╯'));
        assert!(area.screen_y + f64::from(area.height) <= 21.0);
        assert!(shell.draft.text().is_empty());
    }

    #[cfg(feature = "runtime-host")]
    #[test]
    fn runtime_mode_uses_right_side_of_bottom_border_without_moving_the_editor() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        shell.draft.set_text("Keep this draft");
        shell.set_work_mode(Some("Build"), None);
        let frame = app.render();
        let area = shell.composer.rect();
        let row = (area.screen_y + f64::from(area.height) - 1.0) as u32;
        let bottom = frame.row(row);
        let x = bottom.split("Build").next().unwrap().chars().count() as u32;
        assert!(x > 40);
        assert!(bottom.contains('╯'));
        let cell = frame.cell(x, row).unwrap();
        assert_eq!(cell.fg, Color::hex(0xff7133));
        assert!(cell.attributes.contains(Attributes::BOLD));
        let edge = frame.cell(area.screen_x as u32 + 1, row).unwrap();
        assert_eq!(edge.symbol, "─");
        assert_ne!(edge.fg, RejenttDark::WORK_MODE_LABEL);
        assert!(!edge.attributes.contains(Attributes::BOLD));
        for (permission, label) in [
            (TuiWorkspacePermission::Ask, "Ask"),
            (TuiWorkspacePermission::Auto, "Auto"),
            (TuiWorkspacePermission::FullAccess, "Full"),
        ] {
            shell.set_work_mode(Some("Build"), Some(permission));
            let frame = app.render();
            let bottom = frame.row(row);
            assert!(bottom.contains(&format!("{label} • Build")));
            let start = bottom.find(label).unwrap();
            let start = bottom[..start].chars().count() as u32;
            for column in start..start + label.chars().count() as u32 {
                let cell = frame.cell(column, row).unwrap();
                let color = match permission {
                    TuiWorkspacePermission::Ask => Color::hex(0x22c55e),
                    TuiWorkspacePermission::Auto => Color::hex(0xffc107),
                    TuiWorkspacePermission::FullAccess => Color::hex(0xff7133),
                    _ => RejenttDark::WORK_MODE_LABEL,
                };
                assert_eq!(cell.fg, color);
                assert!(!cell.attributes.contains(Attributes::BOLD));
                assert!(!cell.attributes.contains(Attributes::DIM));
            }
            let mode = bottom.find("Build").unwrap();
            let mode = bottom[..mode].chars().count() as u32;
            assert!(frame
                .cell(mode, row)
                .unwrap()
                .attributes
                .contains(Attributes::BOLD));
        }
        shell.set_work_mode(Some("Plan"), Some(TuiWorkspacePermission::ReadOnly));
        for focused in [true, false, true] {
            if focused {
                shell.draft.focus();
            } else {
                app.blur();
            }
            let frame = app.render();
            let bottom = frame.row(row);
            assert!(bottom.contains("Read • Plan"));
            let read = bottom.find("Read").unwrap();
            let read = bottom[..read].chars().count() as u32;
            let bullet = read + 5;
            let edge = frame.cell(area.screen_x as u32 + 1, row).unwrap();
            for column in [read, bullet] {
                let cell = frame.cell(column, row).unwrap();
                assert_eq!(cell.fg, edge.fg);
                assert!(!cell.attributes.contains(Attributes::BOLD));
            }
        }
        assert_eq!(shell.draft.text(), "Keep this draft");
        shell.set_work_mode(None, None);
        assert!(!app.render().row(row).contains("Plan"));
    }

    #[test]
    fn placeholder_is_visible_only_for_empty_draft() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let empty = app.render();
        let row = shell.draft.rect().screen_y as u32;
        assert!(empty.row(row).contains("rite a draft..."));
        assert!(shell.draft.text().is_empty());

        app.paste("real input");
        let filled = app.render();
        let row = shell.draft.rect().screen_y as u32;
        assert!(filled.row(row).contains("real input"));
        assert!(!filled.row(row).contains("rite a draft..."));
        assert_eq!(shell.draft.text(), "real input");

        shell.draft.perform(EditorAction::SelectAll);
        shell.draft.perform(EditorAction::Backspace);
        let cleared = app.render();
        let row = shell.draft.rect().screen_y as u32;
        assert!(cleared.row(row).contains("rite a draft..."));
        assert!(shell.draft.text().is_empty());
    }

    #[test]
    fn composer_backspace_after_trailing_grapheme_extension_keeps_the_prefix() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        shell.draft.focus();

        app.feed("draftYก้".as_bytes());
        assert_eq!(shell.draft.text(), "draftYก้");
        assert_eq!(shell.draft.cursor_offset(), 7);

        app.press("backspace");
        assert_eq!(shell.draft.text(), "draftY");
        assert_eq!(shell.draft.cursor_offset(), 6);
    }

    #[test]
    fn composer_unicode_after_caret_move_stays_at_the_insertion_point() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        shell.draft.focus();

        app.type_text("draftY");
        app.press("left");
        app.feed("ก้".as_bytes());

        assert_eq!(shell.draft.text(), "draftก้Y");
        assert_eq!(shell.draft.cursor_offset(), 6);
    }

    #[test]
    fn native_focus_border_tracks_editor_without_resetting_draft() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        app.paste("retained draft");
        shell.draft.perform(EditorAction::MoveLeft);
        let offset = shell.draft.cursor_offset();
        let focused = app.render();
        let area = shell.composer.rect();
        let x = area.screen_x as u32 + 1;
        let y = area.screen_y as u32;
        assert_eq!(
            focused.cell(x, y).unwrap().fg,
            RejenttDark::COMPOSER_FOCUSED_BORDER
        );
        assert!(shell.draft.is_focused());

        app.blur();
        let blurred = app.render();
        assert_eq!(blurred.cell(x, y).unwrap().fg, RejenttDark::COMPOSER_BORDER);
        assert!(!shell.draft.is_focused());
        assert_eq!(shell.draft.text(), "retained draft");
        assert_eq!(shell.draft.cursor_offset(), offset);

        shell.draft.focus();
        let refocused = app.render();
        assert_eq!(
            refocused.cell(x, y).unwrap().fg,
            RejenttDark::COMPOSER_FOCUSED_BORDER
        );
        assert!(shell.draft.is_focused());
        assert_eq!(shell.draft.text(), "retained draft");
        assert_eq!(shell.draft.cursor_offset(), offset);
    }

    #[test]
    fn short_terminal_keeps_editor_and_draft() {
        let app = TestApp::new(36, 12);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        app.paste("draft");
        app.resize(12, 2);
        shell.resize(12, 2);
        app.render();
        assert!(shell.draft.rect().height >= 1.0);
        assert_eq!(shell.draft.text(), "draft");
        assert!(!shell.workspace_header.is_visible());
        assert!(!shell.footer.is_visible());
    }

    #[test]
    fn main_layout_aligns_regions_and_anchors_composer() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        app.render();
        let header = shell.workspace_header.rect();
        let history = shell.transcript.rect();
        let composer = shell.composer.rect();
        let footer = shell.footer.rect();

        assert_eq!(header.screen_x, 2.0);
        assert_eq!(header.screen_y, 1.0);
        assert_eq!(history.screen_x, header.screen_x);
        assert_eq!(composer.screen_x, header.screen_x);
        assert_eq!(footer.screen_x, header.screen_x);
        assert_eq!(header.width, 76.0);
        assert_eq!(composer.width, header.width);
        assert!(history.height > 0.0);
        assert_eq!(history.screen_y, header.screen_y + 2.0);
        assert_eq!(
            history.screen_y + f64::from(history.height),
            composer.screen_y
        );
        assert_eq!(
            composer.screen_y + f64::from(composer.height) + 1.0,
            footer.screen_y
        );
        assert_eq!(footer.screen_y, 22.0);

        app.resize(36, 12);
        shell.resize(36, 12);
        app.render();
        assert_eq!(shell.workspace_header.rect().screen_x, 1.0);
        assert_eq!(shell.workspace_header.rect().screen_y, 0.0);
        assert_eq!(shell.composer.rect().width, 34.0);
        assert_eq!(shell.footer.rect().screen_y, 11.0);
    }

    #[test]
    fn compact_threshold_preserves_draft_and_restores_spacing() {
        let app = TestApp::new(80, 21);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        app.render();
        app.paste("retained draft");
        for (rows, inset, top, footer) in [(20, 1.0, 0.0, 19.0), (21, 2.0, 1.0, 19.0)] {
            app.resize(80, rows);
            shell.resize(80, rows);
            app.render();
            assert_eq!(shell.workspace_header.rect().screen_x, inset);
            assert_eq!(shell.workspace_header.rect().screen_y, top);
            assert_eq!(shell.footer.rect().screen_y, footer);
            assert_eq!(shell.draft.text(), "retained draft");
        }
    }

    #[test]
    fn native_transcript_scrolls_without_moving_composer() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        app.render();
        let composer_y = shell.composer.rect().screen_y;
        // Fixture data exists only in this test. The production shell has
        // no conversation until a real runtime is connected.
        for index in 0..80 {
            shell
                .transcript
                .add(&Text::new(&app, format!("test row {index}")).height(1));
        }
        app.render();
        let bottom = shell.transcript.scroll_position().1;
        assert!(bottom > 0.0);
        assert_eq!(shell.composer.rect().screen_y, composer_y);
        shell.transcript.scroll_to(0.0, 0.0);
        app.render();
        assert_eq!(shell.transcript.scroll_position().1, 0.0);
        shell
            .transcript
            .add(&Text::new(&app, "test appended row").height(1));
        app.render();
        assert_eq!(shell.transcript.scroll_position().1, 0.0);
        assert_eq!(shell.composer.rect().screen_y, composer_y);
        shell.transcript.scroll_to_bottom();
        app.render();
        assert!(shell.transcript.scroll_position().1 >= bottom);
    }

    #[test]
    fn composer_grows_and_caps_native_editor_without_losing_text() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        app.render();
        let initial_height = shell.draft.rect().height;
        let text = (0..12).map(|_| "draft line").collect::<Vec<_>>().join("\n");
        app.paste(&text);
        app.render();
        assert!(shell.draft.rect().height > initial_height);
        assert!(shell.draft.rect().height <= f32::from(MAX_DRAFT_ROWS));
        assert!(shell.transcript.rect().height >= 1.0);
        assert_eq!(shell.draft.text(), text);
        assert_eq!(shell.prompt.rect().screen_y, shell.draft.rect().screen_y);
        assert_eq!(
            shell.draft.rect().screen_x,
            shell.prompt.rect().screen_x + 2.0
        );
        shell.draft.perform(EditorAction::SelectAll);
        shell.draft.perform(EditorAction::Backspace);
        app.render();
        assert!(shell.draft.text().is_empty());
        assert_eq!(shell.draft.rect().height, initial_height);
    }

    #[test]
    fn composer_keyboard_and_resize_preserve_real_edit_state() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        app.render();
        app.type_text("first");
        app.press("shift+enter");
        app.type_text("second");
        assert_eq!(shell.draft.text(), "first\nsecond");
        app.press("alt+enter");
        assert_eq!(shell.draft.text(), "first\nsecond");
        shell.draft.perform(EditorAction::MoveLeft);
        let offset = shell.draft.cursor_offset();
        app.resize(12, 6);
        shell.resize(12, 6);
        app.render();
        assert_eq!(shell.draft.cursor_offset(), offset);
        assert!(shell.draft.is_focused());
        assert_eq!(shell.draft.text(), "first\nsecond");
        assert!(shell.draft.rect().height >= 1.0);
        shell.draft.perform(EditorAction::Backspace);
        assert_ne!(shell.draft.text(), "first\nsecond");
        shell.draft.perform(EditorAction::Undo);
        assert_eq!(shell.draft.text(), "first\nsecond");
    }

    #[test]
    fn rounded_composer_survives_compact_resize() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        app.paste("retained draft");
        app.resize(36, 12);
        shell.resize(36, 12);
        let frame = app.render();
        let area = shell.composer.rect();
        let top = frame.row(area.screen_y as u32);
        let bottom = frame.row((area.screen_y + f64::from(area.height) - 1.0) as u32);
        assert!(top.contains('╭') && top.contains('╮'));
        assert!(bottom.contains('╰') && bottom.contains('╯'));
        assert_eq!(shell.draft.text(), "retained draft");
    }

    #[test]
    fn workspace_header_uses_home_and_keeps_last_two_directories() {
        let app = TestApp::new(80, 24);
        let home = std::env::current_dir().unwrap().join("test-home");
        let workspace = home.join("projects").join("group").join("rejentt");
        let shell = Shell::mount(&app, &workspace, Some(&home));
        let frame = app.render();
        assert!(frame.row(1).contains("~/p/group/rejentt"));
        assert_eq!(workspace_label(&home, Some(&home)), "~");
        assert_eq!(
            workspace_label(&home.join("projects").join("rejentt"), Some(&home)),
            "~/projects/rejentt"
        );
        assert_eq!(shell.draft.text(), "");
    }

    #[test]
    fn workspace_home_match_is_component_safe_and_preserves_unicode() {
        let root = std::env::current_dir().unwrap();
        let home = root.join("alice");
        let neighbor = root.join("alice-backup").join("repo");
        assert!(!workspace_label(&neighbor, Some(&home)).starts_with('~'));
        assert!(!workspace_label(&home, Some(Path::new("alice"))).starts_with('~'));
        assert!(!workspace_label(&home, None).starts_with('~'));
        let workspace = home.join(".ภาษาไทย").join("group").join("repo");
        assert_eq!(workspace_label(&workspace, Some(&home)), "~/.ภ/group/repo");
        let parent = home.join("..").join("other");
        assert!(!workspace_label(&parent, Some(&home)).starts_with('~'));
    }

    #[cfg(unix)]
    #[test]
    fn non_home_paths_keep_root_and_native_filename_separators() {
        assert_eq!(
            workspace_label(Path::new("/work/team\\notes/repo"), None),
            "/w/team\\notes/repo"
        );
        assert_eq!(
            workspace_label(Path::new("/opt/rejentt"), None),
            "/opt/rejentt"
        );
    }

    #[cfg(windows)]
    #[test]
    fn non_home_paths_keep_drive_and_unc_share() {
        assert_eq!(
            workspace_label(Path::new(r"C:\projects\group\repo"), None),
            r"C:\p\group\repo"
        );
        assert_eq!(
            workspace_label(Path::new(r"\\server\share\projects\group\repo"), None),
            r"\\server\share\p\group\repo"
        );
    }

    #[test]
    fn path_controls_are_not_rendered() {
        assert_eq!(workspace_label(Path::new("a\x1bb\u{202e}c"), None), "a�b�c");
    }
}
