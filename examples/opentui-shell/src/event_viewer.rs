//! OpenTUI view of a caller-owned event capture or pipe. No task is started.

use crate::appearance::RejenttDark;
use opentui::prelude::*;
use rejentt::frontend::event_viewer::capture::{EventCapture, EventStatus};
use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::io::{self, Write};
use std::rc::Rc;
use std::time::Duration;

enum Source {
    Recorded(EventCapture),
    Live(rejentt::frontend::event_viewer::live::LiveEvents),
}

impl Source {
    fn presentation(&self) -> (&'static str, EventStatus, &str) {
        match self {
            Self::Recorded(events) => (
                "Recorded events (read-only)",
                events.recorded_status(),
                events.display_text().unwrap_or("No reply text received."),
            ),
            Self::Live(events) => events.presentation(),
        }
    }
    fn format_live(
        events: &rejentt::frontend::event_viewer::live::LiveEvents,
        folded: bool,
    ) -> String {
        let (_, _, text) = events.presentation();
        if folded {
            rejentt::frontend::event_viewer::diff::fold(
                text,
                events.reply_ranges(),
                events.normalized_tab_offsets(),
                events.reply_finished(),
            )
        } else {
            text.to_owned()
        }
    }

    fn text(&self, folded: bool) -> String {
        use rejentt::frontend::event_viewer::diff::fold;
        let (_, _, text) = self.presentation();
        if !folded {
            return text.to_owned();
        }
        match self {
            Self::Recorded(events) => fold(
                text,
                std::slice::from_ref(&(0..text.len())),
                events.normalized_tab_offsets(),
                true,
            ),
            Self::Live(events) => Self::format_live(events, folded),
        }
    }
}

fn descriptor(arg: &OsString) -> io::Result<i32> {
    arg.to_str()
        .and_then(|v| v.parse().ok())
        .filter(|fd| *fd >= 3)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected event descriptor >= 3",
            )
        })
}

pub(crate) fn run(args: &[OsString]) -> std::result::Result<(), Box<dyn std::error::Error>> {
    use rejentt::frontend::event_viewer::live::{readiness_pipe, LiveEvents};
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid read-only viewer arguments",
        )
    };
    let (source, ready) = match args {
        [take, mode, fd, tail @ ..] if take == "--take-terminal" && mode == "--view-events-fd" => {
            let recover = match tail {
                [] => false,
                [flag] if flag == "--recover-incomplete-tail" => true,
                _ => return Err(invalid().into()),
            };
            (
                Source::Recorded(EventCapture::from_fd(descriptor(fd)?, recover)?),
                None,
            )
        }
        [take, mode, fd, tail @ ..]
            if take == "--take-terminal" && mode == "--follow-events-fd" =>
        {
            let fd = descriptor(fd)?;
            let ready = match tail {
                [] => None,
                [flag, output] if flag == "--ready-fd" && descriptor(output)? != fd => {
                    Some(readiness_pipe(descriptor(output)?)?)
                }
                _ => return Err(invalid().into()),
            };
            (Source::Live(LiveEvents::from_fd(fd)?), ready)
        }
        _ => return Err(invalid().into()),
    };
    let live = matches!(source, Source::Live(_));
    let app = App::new(AppOptions::default().with_theme(RejenttDark::theme()))?;
    let (heading, status, content) = source.presentation();
    let title = Text::new(&app, heading).height(1).shrink(0.0);
    let status_line = Text::new(&app, "").height(1).shrink(0.0).truncate(true);
    let text = Text::new(&app, content).wrap(WrapMode::Word);
    let view = ScrollBox::new(&app)
        .axes(false, true)
        .sticky(live)
        .min_height(0)
        .grow(1.0);
    view.child(&text);
    let footer = Text::new(&app, "Esc exit · ↑/↓ scroll · d fold diff")
        .height(1)
        .shrink(0.0);
    app.root()
        .column()
        .child(&title)
        .child(&status_line)
        .child(&view)
        .child(&footer);
    set_status(&status_line, status, 80);

    let state = Rc::new(RefCell::new(source));
    let folded = Rc::new(Cell::new(false));
    let key_state = state.clone();
    let key_folded = folded.clone();
    let key_text = text.clone();
    let interrupt = Rc::new(Cell::new(false));
    let interrupted = interrupt.clone();
    let scroll = view.clone();
    app.on_key_capture(move |cx, key| {
        if key.matches("esc") || key.matches("ctrl+c") {
            interrupted.set(key.matches("ctrl+c"));
            cx.prevent_default();
            cx.app().quit();
        } else if key.matches("d") && key.kind == opentui::input::KeyEventKind::Press {
            let toggled = !key_folded.get();
            key_folded.set(toggled);
            key_text.set_text(key_state.borrow().text(toggled));
        } else if key.matches("up") {
            scroll.scroll_by(0.0, -1.0);
        } else if key.matches("down") {
            scroll.scroll_by(0.0, 1.0);
        } else if key.matches("pageup") {
            scroll.scroll_by(0.0, -10.0);
        } else if key.matches("pagedown") {
            scroll.scroll_by(0.0, 10.0);
        } else if key.matches("home") {
            scroll.scroll_to(0.0, 0.0);
        } else if key.matches("end") {
            scroll.scroll_to_bottom();
        }
    });

    let width = Rc::new(Cell::new(80_u16));
    let resized = width.clone();
    let resize_state = state.clone();
    let resize_status = status_line.clone();
    app.on_resize(move |_, cols, _| {
        resized.set(u16::try_from(cols).unwrap_or(u16::MAX));
        set_status(
            &resize_status,
            resize_state.borrow().presentation().1,
            resized.get(),
        );
    });
    let error = Rc::new(RefCell::new(None));
    if live {
        let failure = error.clone();
        let mut ready = ready;
        let timer = Rc::new(Cell::new(None));
        let cancel = timer.clone();
        timer.set(Some(app.set_interval(
            Duration::from_millis(40),
            move |cx| {
                let result = (|| -> io::Result<bool> {
                    // Timers run outside rendering; acknowledge only after the
                    // renderer has completed its first event-loop frame.
                    if cx.app().frame_number() > 0 {
                        if let Some(mut output) = ready.take() {
                            output.write_all(b"R")?;
                        }
                    }
                    let mut source = state.borrow_mut();
                    let Source::Live(events) = &mut *source else {
                        return Ok(true);
                    };
                    if events.update()? {
                        let (_, status, _) = events.presentation();
                        text.set_text(Source::format_live(events, folded.get()));
                        set_status(&status_line, status, width.get());
                    }
                    Ok(events.next_poll().is_none() && ready.is_none())
                })();
                match result {
                    Ok(false) => {}
                    Ok(true) => {
                        if let Some(id) = cancel.take() {
                            cx.app().cancel_timer(id);
                        }
                    }
                    Err(err) => {
                        *failure.borrow_mut() = Some(err);
                        cx.app().quit();
                    }
                }
            },
        )));
    }
    app.run()?;
    if let Some(err) = error.borrow_mut().take() {
        return Err(err.into());
    }
    if interrupt.get() {
        // Preserve the legacy viewer's interrupt exit code, after terminal teardown.
        std::process::exit(130);
    }
    Ok(())
}

fn set_status(widget: &Text, status: EventStatus, width: u16) {
    let (label, usage) = status.label_and_usage(width);
    let line = match usage {
        Some(usage) => format!("{label} · {usage}"),
        None => label.to_owned(),
    };
    widget.set_text(line);
}
