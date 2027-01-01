//! OpenTUI view of a caller-owned event capture or pipe. No task is started.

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
    let app = crate::appearance::ColorPolicy::open()?;
    let (heading, status, content) = source.presentation();
    let title = Text::new(&app, heading).height(1).shrink(0.0);
    let status_line = Text::new(&app, "").height(1).shrink(0.0).truncate(true);
    let text = Text::new(&app, styled_diff_text(content)).wrap(WrapMode::Word);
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
    set_status(&status_line, status, app.size().0);

    let state = Rc::new(RefCell::new(source));
    let folded = Rc::new(Cell::new(false));
    // A detached reader must not move to unrelated rows when the observation
    // window rolls. Keep one bounded reading page (both fold views) only
    // while detached. The source keeps draining; status is always live.
    let pinned = Rc::new(RefCell::new(None::<(String, String)>));
    if live {
        let page = pinned.clone();
        let source = state.clone();
        let body = text.clone();
        let heading = title.clone();
        let fold = folded.clone();
        let content = view.content_view().clone();
        let wrapper = view.wrapper_view().clone();
        view.on_scroll(move |_, event| {
            if event.cause == opentui::widget::ScrollCause::Layout {
                return;
            }
            // Only the vertical axis scrolls; the wrapper is the viewport's height.
            let bottom = f64::from(content.rect().height - wrapper.rect().height)
                .max(0.0)
                .floor();
            let source = source.borrow();
            if event.position.1 < bottom {
                if page.borrow().is_none() {
                    *page.borrow_mut() = Some((source.text(false), source.text(true)));
                    heading.set_text(
                        "Live events (read-only) · Reading earlier content · End: latest",
                    );
                }
            } else if page.borrow_mut().take().is_some() {
                body.set_text(styled_diff_text(&source.text(fold.get())));
                heading.set_text(source.presentation().0);
            }
        });
    }
    let key_pinned = pinned.clone();
    let key_heading = title.clone();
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
            if let Some((plain, collapsed)) = key_pinned.borrow().as_ref() {
                key_text.set_text(styled_diff_text(if toggled { collapsed } else { plain }));
            } else {
                key_text.set_text(styled_diff_text(&key_state.borrow().text(toggled)));
            }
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
            // Resizing or folding the pinned page may already put its old
            // bottom on screen; End must resume even without a scroll event.
            if key_pinned.borrow_mut().take().is_some() {
                let state = key_state.borrow();
                key_text.set_text(styled_diff_text(&state.text(key_folded.get())));
                key_heading.set_text(state.presentation().0);
            }
            scroll.scroll_to_bottom();
        }
    });

    let width = Rc::new(Cell::new(app.size().0));
    let resized = width.clone();
    let resize_state = state.clone();
    let resize_status = status_line.clone();
    app.on_resize(move |_, cols, _| {
        resized.set(cols);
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
        schedule_poll(
            &app,
            Duration::from_millis(40),
            Rc::new(RefCell::new(move |app: &App| {
                let result = (|| -> io::Result<Option<Duration>> {
                    // Timers run outside rendering; acknowledge only after the
                    // renderer has completed its first event-loop frame.
                    if app.frame_number() > 0 {
                        if let Some(mut output) = ready.take() {
                            output.write_all(b"R")?;
                        }
                    }
                    let mut source = state.borrow_mut();
                    let Source::Live(events) = &mut *source else {
                        return Ok(None);
                    };
                    let (old_heading, old_status, _) = events.presentation();
                    let old_body = events.text_revision();
                    let old_finished = events.reply_finished();
                    if events.update()? {
                        let (heading, status, _) = events.presentation();
                        if pinned.borrow().is_none() {
                            // A usage or settlement-only event must not rebuild
                            // and re-hash the entire unchanged reading window.
                            // Completing a folded Markdown item can change its
                            // presentation even when no new text arrived.
                            if old_body != events.text_revision()
                                || (folded.get() && old_finished != events.reply_finished())
                            {
                                text.set_text(styled_diff_text(&Source::format_live(
                                    events,
                                    folded.get(),
                                )));
                            }
                            if old_heading != heading {
                                title.set_text(heading);
                            }
                        }
                        if old_status != status {
                            set_status(&status_line, status, width.get());
                        }
                    }
                    Ok(events
                        .next_poll_delay()
                        .or_else(|| ready.as_ref().map(|_| Duration::from_millis(40))))
                })();
                match result {
                    Ok(delay) => delay,
                    Err(err) => {
                        *failure.borrow_mut() = Some(err);
                        app.quit();
                        None
                    }
                }
            })),
        );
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

// Reuse the native interval while its cadence is unchanged. Catch-up uses
// the native minimum interval (1 ms); OpenTUI skips expired interval ticks
// and services input and redraws between finite bursts. Returning to an
// empty pipe restores the ordinary interval and EOF cancels it completely.
fn schedule_poll<F>(app: &App, delay: Duration, tick: Rc<RefCell<F>>)
where
    F: FnMut(&App) -> Option<Duration> + 'static,
{
    let timer = Rc::new(Cell::new(None));
    let active = timer.clone();
    timer.set(Some(app.set_interval(
        delay.max(Duration::from_millis(1)),
        move |cx| {
            let next = tick.borrow_mut()(cx.app());
            if next == Some(delay) {
                return;
            }
            if let Some(id) = active.take() {
                cx.app().cancel_timer(id);
            }
            if let Some(next) = next {
                schedule_poll(cx.app(), next, Rc::clone(&tick));
            }
        },
    )));
}

fn styled_diff_text(text: &str) -> Vec<Span<'static>> {
    let mut in_diff = false;
    let mut spans = Vec::new();
    for line in text.split_inclusive('\n') {
        let content = line.strip_suffix('\n').unwrap_or(line);
        let marker = content.trim_start();
        if marker.starts_with("~~~diff") || marker.starts_with("```diff") {
            in_diff = true;
        }
        let color = if in_diff && content.starts_with('+') && !content.starts_with("+++") {
            Some(Color::GREEN)
        } else if in_diff && content.starts_with('-') && !content.starts_with("---") {
            Some(Color::RED)
        } else {
            None
        };
        if let Some(color) = color {
            spans.push(Span::styled(line.to_owned(), Style::new().fg(color)));
        } else {
            spans.push(Span::raw(line.to_owned()));
        }
        if in_diff
            && (marker.starts_with("~~~") || marker.starts_with("```"))
            && !marker.starts_with("~~~diff")
            && !marker.starts_with("```diff")
        {
            in_diff = false;
        }
    }
    spans
}

fn set_status(widget: &Text, status: EventStatus, width: u16) {
    let (label, usage) = status.label_and_usage(width);
    let line = match usage {
        Some(usage) => format!("{label}{usage}"),
        None => label.to_owned(),
    };
    widget.set_text(line);
}
