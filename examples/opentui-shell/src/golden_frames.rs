//! Fixed, reviewed native framebuffer expectations. Tests have no update mode.
use crate::{
    appearance::ColorPolicy, provider_menu::ProviderMenu, streaming_presentation::AssistantMessage,
    tool_call::ToolCall, RejenttDark, Shell, TuiWorkspacePermission,
};
use opentui::{native::Capture, prelude::*, style::Intent, testing::TestApp};
use rejentt::{streaming::TaskActivityKind, task_lifecycle::TurnActivitySummary};
use std::{fmt::Write as _, path::Path};

fn color(value: Color) -> String {
    match value.intent() {
        Intent::Default => "default".into(),
        Intent::Indexed(i) => format!("idx:{i}"),
        Intent::Rgb => format!(
            "{:02x}{:02x}{:02x}{:02x}",
            value.r, value.g, value.b, value.a
        ),
    }
}

// Preserve grapheme occupancy (including wide-continuation cells), native fg/bg
// intent and text attributes without storing a verbose object for every cell.
fn snapshot(frame: &Capture) -> String {
    let mut out = format!("native-frame {}x{}\n", frame.width, frame.height);
    let mut palette = Vec::new();
    for (y, row) in frame.cells.chunks_exact(frame.width as usize).enumerate() {
        let mut runs = Vec::new();
        let mut wide = Vec::new();
        for (x, c) in row.iter().enumerate() {
            if c.symbol.is_empty() {
                wide.push(x);
            }
            let style = (c.fg, c.bg, c.attributes.bits());
            let id = palette.iter().position(|v| v == &style).unwrap_or_else(|| {
                palette.push(style);
                palette.len() - 1
            });
            if runs.last().map(|&(_, s)| s) != Some(id) {
                runs.push((x, id));
            }
        }
        writeln!(
            out,
            "{:02} |{}",
            y,
            frame.row(y as u32).trim_end_matches(' ')
        )
        .unwrap();
        for (x, id) in runs {
            write!(out, " {x}:{id}").unwrap();
        }
        if !wide.is_empty() {
            write!(out, " wide={wide:?}").unwrap();
        }
        out.push('\n');
    }
    for (id, (fg, bg, attr)) in palette.into_iter().enumerate() {
        writeln!(out, "{id} = {} {} {attr:02x}", color(fg), color(bg)).unwrap();
    }
    out
}

pub(crate) fn check(name: &str, expected: &str, capture: Capture) {
    let actual = snapshot(&capture);
    assert_eq!(expected, actual, "native {name} snapshot changed");
}

fn mounted(t: &TestApp, policy: ColorPolicy) -> Shell {
    let app = t.app();
    policy.apply(app).unwrap();
    let shell = Shell::mount(app, Path::new("workspace"), None);
    shell.set_work_mode(Some("Build"), Some(TuiWorkspacePermission::Ask));
    shell.draft.set_text("Write next · 東京");
    shell.transcript.add(&RejenttDark::submitted_prompt(
        app,
        "Inspect 東京 and preserve café changes.",
        None,
    ));
    shell
}

#[test]
fn restored_activity_and_streaming_markdown_native_frame() {
    let t = TestApp::with_options(80, 24, ColorPolicy::RejenttDark.options());
    let app = t.app();
    let shell = mounted(&t, ColorPolicy::RejenttDark);
    let mut tool = ToolCall::retained_activity(
        app,
        &shell.transcript,
        TurnActivitySummary::FileRead { bytes_read: 73 },
    )
    .unwrap();
    assert!(tool.toggle_details());
    ToolCall::activity(app, &shell.transcript, TaskActivityKind::ActionFailed).unwrap();
    let mut msg = AssistantMessage::mount(app, &shell.transcript, 4096);
    msg.append("A **bounded** update with Unicode: 東京.\n\nSecond line.")
        .unwrap();
    msg.paint_tick().unwrap();
    check(
        "stream",
        include_str!("../tests/golden/stream.frame"),
        t.render(),
    );
}

#[test]
fn compact_approval_after_resize_native_frame() {
    let t = TestApp::with_options(80, 24, ColorPolicy::RejenttDark.options());
    let shell = mounted(&t, ColorPolicy::RejenttDark);
    let mut menu = ProviderMenu::mount(t.app(), &shell);
    assert!(menu.open_build_approval(t.app(), "Change a workspace file"));
    t.resize(46, 16);
    shell.resize(46, 16);
    menu.resize_with_app(t.app(), 46, 16);
    assert!(!shell.draft.is_focused());
    check(
        "approval",
        include_str!("../tests/golden/approval.frame"),
        t.render(),
    );
}

#[test]
fn monochrome_palette_keeps_native_selection_without_color() {
    let t = TestApp::with_options(54, 18, ColorPolicy::Monochrome.options());
    let shell = mounted(&t, ColorPolicy::Monochrome);
    let mut menu = ProviderMenu::mount(t.app(), &shell);
    menu.open_commands(t.app(), Default::default(), Default::default(), false);
    menu.move_selection(t.app(), true);
    let frame = t.render();
    assert!(frame
        .cells
        .iter()
        .all(|c| c.fg.intent() == Intent::Default && c.bg.intent() == Intent::Default));
    assert!(frame
        .cells
        .iter()
        .any(|c| c.attributes.contains(Attributes::INVERSE)));
    check("mono", include_str!("../tests/golden/mono.frame"), frame);
}

#[test]
fn interrupted_stream_stays_readable_after_scroll_and_resize() {
    let t = TestApp::with_options(48, 16, ColorPolicy::RejenttDark.options());
    let app = t.app();
    let shell = mounted(&t, ColorPolicy::RejenttDark);
    for n in 0..16 {
        shell.transcript.add(
            &Text::new(app, format!("Earlier row {n:02}"))
                .height(1)
                .shrink(0.0),
        );
    }
    let mut message = AssistantMessage::mount(app, &shell.transcript, 4096);
    message
        .append("First part of a wrapped response: 東京, café, and more words.")
        .unwrap();
    message.paint_tick().unwrap();
    t.render();
    shell.transcript.scroll_to(0.0, 0.0);
    // A cancellation flushes accepted text; it must not steal scroll position.
    message.append(" Last accepted part.").unwrap();
    message.interrupt().unwrap();
    t.render();
    assert_eq!(shell.transcript.scroll_position().1, 0.0);
    t.resize(43, 15);
    shell.resize(43, 15);
    t.render();
    shell.transcript.scroll_to_bottom();
    let frame = t.render();
    assert!(frame.text().contains("accepted"), "{}", frame.text());
    check(
        "interrupted",
        include_str!("../tests/golden/interrupted.frame"),
        frame,
    );
}
