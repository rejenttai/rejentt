//! Application-owned colors for the isolated native shell.

use opentui::prelude::*;

pub(super) struct RejenttDark;

impl RejenttDark {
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
        let prompt = Text::new(app, format!("❯ {goal}"))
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
