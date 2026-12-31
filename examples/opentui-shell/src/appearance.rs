//! Shared native presentation policy. It does not own execution or session state.

use opentui::prelude::*;

/// Resolve once at an entry point, before mounting widgets. An empty NO_COLOR
/// does not opt out; an unset TERM is not evidence that a terminal is monochrome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ColorPolicy {
    RejenttDark,
    Monochrome,
}

impl ColorPolicy {
    pub(super) fn open() -> opentui::Result<App> {
        let policy = Self::detect();
        let app = App::new(policy.options())?;
        policy.apply(&app)?;
        Ok(app)
    }

    pub(super) fn detect() -> Self {
        Self::resolve(
            std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty()),
            std::env::var("TERM").ok().as_deref(),
        )
    }

    fn resolve(no_color: bool, term: Option<&str>) -> Self {
        if no_color || matches!(term, Some("dumb" | "mono" | "monochrome")) {
            Self::Monochrome
        } else {
            Self::RejenttDark
        }
    }

    pub(super) fn options(self) -> AppOptions {
        let mut theme = RejenttDark::theme();
        if self == Self::Monochrome {
            theme.foreground = Color::DEFAULT_FOREGROUND;
            theme.background = Color::DEFAULT_BACKGROUND;
            theme.cursor = Color::DEFAULT_FOREGROUND;
        }
        AppOptions::default().with_theme(theme)
    }

    pub(super) fn is_monochrome(app: &App) -> bool {
        matches!(
            app.theme().foreground.intent(),
            opentui::style::Intent::Default
        ) && matches!(
            app.theme().background.intent(),
            opentui::style::Intent::Default
        )
    }

    /// A native final-paint filter covers the entire tree (including nested
    /// Markdown syntax, overlays, and future widgets). No extra renderer,
    /// frame copy, timer, or work on ordinary RejenttDark frames.
    pub(super) fn apply(self, app: &App) -> opentui::Result<()> {
        if self == Self::Monochrome {
            app.session()
                .context()
                .set_selection_colors(SelectionColors::default())?;
            app.root()
                .add_filter(opentui::post::from_fn(|surface, _elapsed| {
                    for y in 0..surface.height() {
                        for x in 0..surface.width() {
                            surface.set_fg(x, y, Color::DEFAULT_FOREGROUND);
                            surface.set_bg(x, y, Color::DEFAULT_BACKGROUND);
                        }
                    }
                }));
        }
        Ok(())
    }
}

/// OpenTUI inverts the *colors* of editor selections. On a terminal-default
/// framebuffer that would erase the selection. Mirror the native editor's
/// exact display-cell range as a presentation-only highlight. This does not
/// modify the text, undo history, clipboard, cursor, bindings, or selection.
pub(super) fn style_composer_selection(app: &App, editor: &Textarea) {
    if !ColorPolicy::is_monochrome(app) {
        return;
    }
    use opentui::native::{EditQuery, Highlight, SyntaxStyle};
    use std::{cell::Cell, rc::Rc};
    // Native styling is optional if the renderer cannot allocate a style.
    let Ok(table) = SyntaxStyle::new(app.session().context()) else {
        return;
    };
    let Ok(style_id) = table.register("rejentt.selection", Style::new().inverse()) else {
        return;
    };
    editor.syntax_style(&table);
    let buffer = editor.buffer().clone();
    let view = editor.view().clone();
    let previous = Cell::new(None);
    let sync = Rc::new(move || {
        let Ok(selected) = view.selection() else {
            return;
        };
        let Ok(info) = buffer.info() else {
            return;
        };
        let state = (selected, info.content_epoch);
        if Some(state) == previous.get() {
            return;
        }
        // Reserved for the selection overlay; keep syntax and other native
        // highlighting untouched (the widget owns the extmark tag u16::MAX).
        const TAG: u16 = u16::MAX - 1;
        if buffer.remove_highlights(TAG).is_err() {
            return;
        }
        if let Some((lo, hi)) = selected {
            // Editor selections count the newline cell. Native ADD_RANGE
            // highlights omit it. Subtract each endpoint's zero-based line
            // index, without copying the draft or treating bytes as columns.
            let position = |n| {
                buffer
                    .position(EditQuery::Offset(n))
                    .ok()
                    .flatten()
                    .and_then(|p| p.offset.checked_sub(p.row))
            };
            let (Some(start), Some(end)) = (position(lo), position(hi)) else {
                return;
            };
            if start < end
                && buffer
                    .highlight(Highlight {
                        start,
                        end,
                        style_id,
                        priority: 255,
                        tag: TAG,
                    })
                    .is_err()
            {
                return;
            }
        }
        previous.set(Some(state));
    });
    let move_sync = Rc::clone(&sync);
    editor.on_cursor_change(move |_, _, _| move_sync());
    let change_sync = Rc::clone(&sync);
    editor.on_change(move |_, _| change_sync());
    // A collapsed selection can leave the cursor stationary. Read the
    // settled native range after keyboard and pointer handling as well.
    let key_sync = Rc::clone(&sync);
    app.on_key_capture(move |cx, _| {
        let sync = Rc::clone(&key_sync);
        cx.app().defer(move |_| sync());
    });
    let mouse_sync = Rc::clone(&sync);
    app.on_mouse(move |cx, _| {
        let sync = Rc::clone(&mouse_sync);
        cx.app().defer(move |_| sync());
    });
    app.on_selection(move |_, _| sync());
}

pub(super) struct RejenttDark;

impl RejenttDark {
    pub(super) const COMPOSER_GLYPH: &'static str = "❯";
    pub(super) const BORDER: BorderStyle = BorderStyle::Rounded;

    /// Standard and compact shell spacing; do not consume the last five
    /// columns of a tiny viewport or recreate the editor across breakpoints.
    pub(super) fn outer_insets(cols: u16, rows: u16) -> (u16, u16) {
        let compact = rows <= 20;
        (
            (if compact { 1 } else { 2 }).min(cols.saturating_sub(5) / 2),
            u16::from(!compact),
        )
    }

    pub(super) const SHORTCUT_KEY: Color = Color::hex(0xc8c8c8);
    pub(super) const SECONDARY: Color = Color::hex(0x6c6c6c);
    pub(super) const COMPOSER_BORDER: Color = Color::hex(0x404048);
    pub(super) const COMPOSER_FOCUSED_BORDER: Color = Color::hex(0x505058);
    #[cfg(feature = "runtime-host")]
    pub(super) const WORK_MODE_LABEL: Color = Color::hex(0xff7133);
    #[cfg(feature = "runtime-host")]
    pub(super) const REASONING_LABEL: Color = Color::hex(0xffffff);
    #[cfg(feature = "runtime-host")]
    pub(super) const ASK_PERMISSION_LABEL: Color = Color::hex(0x22c55e);
    #[cfg(feature = "runtime-host")]
    pub(super) const AUTO_PERMISSION_LABEL: Color = Color::hex(0xffc107);
    #[cfg(feature = "runtime-host")]
    pub(super) const FULL_PERMISSION_LABEL: Color = Color::hex(0xff7133);

    #[cfg(feature = "runtime-host")]
    pub(super) const USER_MESSAGE: Color = Color::hex(0x242424);
    #[cfg(feature = "runtime-host")]
    pub(super) const MENU_OVERLAY: Color = Color::rgba(0, 0, 0, 115);
    #[cfg(feature = "runtime-host")]
    pub(super) const MENU_ACTIVE_DESCRIPTION: Color = Color::hex(0x7ab8ff);
    #[cfg(feature = "runtime-host")]
    pub(super) const MENU_HIGHLIGHT: Color = Color::hex(0x39393d);

    pub(super) fn shortcut(
        prefix: impl Into<String>,
        key: &'static str,
        description: &'static str,
    ) -> Vec<Span<'static>> {
        vec![
            Span::raw(prefix.into()),
            Span::styled(key, Style::new().fg(Self::SHORTCUT_KEY).bold()),
            Span::styled(description, Style::new().fg(Self::SECONDARY)),
        ]
    }

    pub(super) const fn theme() -> Theme {
        Theme {
            background: Color::hex(0x141414),
            surface: Color::hex(0x232323),
            foreground: Color::hex(0xe6e6e6),
            muted: Color::hex(0xa6a6a6),
            accent: Color::hex(0x80cbbb),
            border: Color::hex(0x767676),
            focus: Color::hex(0x8cccca),
            selection_bg: Color::hex(0x35625d),
            selection_fg: Color::hex(0xf5f5f5),
            highlight_bg: Color::hex(0x39393d),
            highlight_fg: Color::hex(0xf3f3f3),
            input_bg: Color::hex(0x232323),
            input_focused_bg: Color::hex(0x232323),
            cursor: Color::hex(0xe6e6e6),
            track: Color::hex(0x292929),
            thumb: Color::hex(0x808080),
            success: Color::hex(0x80cbbb),
            warning: Color::hex(0xf0c674),
            error: Color::hex(0xff7b7b),
        }
    }

    #[cfg(feature = "runtime-host")]
    pub(super) fn submitted_prompt(app: &App, goal: &str, time: Option<&Text>) -> View {
        let prompt = Text::new(app, format!("{} {goal}", Self::COMPOSER_GLYPH))
            .fg(app.theme().foreground)
            .wrap(WrapMode::Word)
            .shrink(0.0);
        // Paint the trailing space of each wrapped visual row without changing
        // the editable draft, any assistant cell, or transcript scroll policy.
        crate::message_clock::row(app, &prompt, time)
            .padding_y(1)
            .bg(Self::USER_MESSAGE)
    }

    #[cfg(feature = "runtime-host")]
    pub(super) fn menu_insets(panel: &View, horizontal: u16, vertical: u16) {
        // Fit the border in the already reserved padding instead of adding
        // rows or columns. Very small layouts omit edges rather than content.
        let horizontal_edge = u16::from(horizontal > 0);
        let vertical_edge = u16::from(vertical > 0);
        let mut sides = Sides::NONE;
        if horizontal_edge != 0 {
            sides = sides | Sides::LEFT | Sides::RIGHT;
        }
        if vertical_edge != 0 {
            sides = sides | Sides::TOP | Sides::BOTTOM;
        }
        panel
            .border_sides(sides)
            .padding_x(horizontal - horizontal_edge)
            .padding_y(vertical - vertical_edge);
    }
}

#[cfg(all(test, feature = "runtime-host"))]
mod tests {
    use super::*;
    use opentui::testing::TestApp;

    #[test]
    fn terminal_opt_out_preserves_default_rendering_otherwise() {
        assert_eq!(ColorPolicy::resolve(false, None), ColorPolicy::RejenttDark);
        assert_eq!(
            ColorPolicy::resolve(false, Some("xterm-256color")),
            ColorPolicy::RejenttDark
        );
        for term in ["dumb", "mono", "monochrome"] {
            assert_eq!(
                ColorPolicy::resolve(false, Some(term)),
                ColorPolicy::Monochrome
            );
        }
        assert_eq!(
            ColorPolicy::resolve(true, Some("xterm-256color")),
            ColorPolicy::Monochrome
        );
    }

    #[test]
    fn monochrome_composer_selection_stays_visible_on_defaults() {
        let t = TestApp::with_options(26, 5, ColorPolicy::Monochrome.options());
        let app = t.app();
        ColorPolicy::Monochrome.apply(app).unwrap();
        let (composer, _, input) = crate::mount_composer(app);
        app.root().child(&composer);
        input.focus();
        input.set_text("visible");
        t.press("end");
        t.press("shift+left");
        let frame = t.render();
        assert_eq!(input.selected_text(), "e");
        assert!(frame
            .cells
            .iter()
            .any(|cell| cell.symbol == "e" && cell.attributes.contains(Attributes::INVERSE)));
        t.press("right");
        assert!(input.selected_text().is_empty());
        assert!(!t
            .render()
            .cells
            .iter()
            .any(|cell| cell.attributes.contains(Attributes::INVERSE)));
    }

    #[test]
    fn multiline_selection_uses_native_display_columns_not_newlines_or_utf8_bytes() {
        let t = TestApp::with_options(32, 10, ColorPolicy::Monochrome.options());
        let app = t.app();
        ColorPolicy::Monochrome.apply(app).unwrap();
        let (composer, _, input) = crate::mount_composer(app);
        app.root().child(&composer);
        input.focus();
        input.set_text("東京\ncd");
        t.press("end");
        t.press("shift+left");
        assert_eq!(input.selected_text(), "d");
        let frame = t.render();
        assert!(frame
            .cells
            .iter()
            .any(|cell| cell.symbol == "d" && cell.attributes.contains(Attributes::INVERSE)));
        assert!(!frame
            .cells
            .iter()
            .any(|cell| cell.symbol == "c" && cell.attributes.contains(Attributes::INVERSE)));
        t.press("left");
        assert!(!t
            .render()
            .cells
            .iter()
            .any(|cell| cell.attributes.contains(Attributes::INVERSE)));
    }

    #[test]
    fn shortcut_emphasizes_only_the_actual_key_chord() {
        let t = TestApp::with_options(
            30,
            6,
            AppOptions::default().with_theme(RejenttDark::theme()),
        );
        let app = t.app();
        app.root().child(&Text::new(
            app,
            RejenttDark::shortcut("", "Ctrl+P", " commands"),
        ));
        let frame = t.render();
        let key = frame.cell(0, 0).unwrap();
        let description = frame.cell(7, 0).unwrap();
        assert_eq!(key.symbol, "C");
        assert_eq!(key.fg, RejenttDark::SHORTCUT_KEY);
        assert!(key.attributes.contains(Attributes::BOLD));
        assert_eq!(description.symbol, "c");
        assert_eq!(description.fg, RejenttDark::SECONDARY);
        assert!(!description.attributes.contains(Attributes::BOLD));
        assert!(!description.attributes.contains(Attributes::DIM));
    }

    #[test]
    fn only_submitted_rows_have_a_symmetric_band_and_wrap_after_resize() {
        let t = TestApp::with_options(
            140,
            44,
            AppOptions::default().with_theme(RejenttDark::theme()),
        );
        let app = t.app();
        let shell = crate::Shell::mount(app, std::path::Path::new("/workspace"), None);
        let goal = "Submitted prompt has enough ordinary words to wrap over a compact terminal without clipping";
        let band = RejenttDark::submitted_prompt(app, goal, None);
        shell.transcript.add(&band);
        let assistant = Text::new(app, "another assistant line").height(1);
        crate::transcript_layout::align_message(app, &assistant);
        shell.transcript.add(&assistant);

        let wide = t.render();
        let rect = band.rect();
        assert_eq!((rect.screen_x, rect.width, rect.height), (2.0, 136.0, 3.0));
        let y = rect.screen_y as u32;
        for y in y..y + 3 {
            assert_eq!(wide.cell(1, y).unwrap().bg, app.theme().background);
            assert_eq!(wide.cell(2, y).unwrap().bg, RejenttDark::USER_MESSAGE);
            assert_eq!(wide.cell(137, y).unwrap().bg, RejenttDark::USER_MESSAGE);
            assert_eq!(wide.cell(138, y).unwrap().bg, app.theme().background);
        }
        assert!(wide
            .text()
            .lines()
            .any(|line| line.starts_with("     ❯ Submitted prompt")));
        assert_eq!(wide.cell(2, y + 3).unwrap().bg, app.theme().background);

        t.resize(47, 16);
        shell.resize(47, 16);
        let narrow = t.render();
        let rect = band.rect();
        assert_eq!((rect.screen_x, rect.width), (2.0, 43.0));
        assert!(rect.height > 3.0);
        let y = rect.screen_y as u32;
        assert_eq!(narrow.cell(1, y).unwrap().bg, app.theme().background);
        assert_eq!(narrow.cell(2, y).unwrap().bg, RejenttDark::USER_MESSAGE);
        assert_eq!(narrow.cell(44, y).unwrap().bg, RejenttDark::USER_MESSAGE);
        assert_eq!(narrow.cell(45, y).unwrap().bg, app.theme().background);
        assert!(narrow.text().contains("without clipping"));
    }
}
