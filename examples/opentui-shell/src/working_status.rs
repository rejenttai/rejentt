//! Native, time-based working indicator. A caller must supply actual active
//! lifecycle transitions. This module never starts or completes a task.
//!
//! Observable reference: animated activity dot, theme-palette shimmer,
//! compact elapsed time, low-color blink and reduced-motion fallback. Keep
//! rendering and motion separate from the runtime's event/permission authority.

use opentui::prelude::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::motion::{preferences, scheduler, shimmer, spinner};

#[derive(Clone, Copy)]
struct Phase {
    started: Instant,
    heading_since: Instant,
    heading: &'static str,
    outgoing: Option<&'static str>,
    loading: bool,
    interruptible: bool,
}

#[derive(Clone)]
pub(crate) struct WorkingStatus {
    row: Text,
    strip: View,
    phase: Rc<RefCell<Option<Phase>>>,
    room: Rc<Cell<bool>>,
    notice: Rc<RefCell<Vec<Span<'static>>>>,
    timer: Rc<Cell<Option<TimerId>>>,
    origin: Instant,
    motion: bool,
    truecolor: bool,
}

impl WorkingStatus {
    pub(crate) fn new(app: &App) -> Self {
        Self::with_motion(
            app,
            preferences::animations_enabled(),
            preferences::terminal_has_truecolor()
                && !crate::appearance::ColorPolicy::is_monochrome(app),
        )
    }

    fn with_motion(app: &App, motion: bool, truecolor: bool) -> Self {
        let row = Text::new(app, "")
            .height(1)
            .min_width(0)
            .grow(1.0)
            .truncate(true);
        let strip = View::new(app)
            .row()
            .height(1)
            .shrink(0.0)
            .child(&row)
            .visible(false);
        Self {
            row,
            strip,
            phase: Rc::new(RefCell::new(None)),
            room: Rc::new(Cell::new(true)),
            notice: Rc::new(RefCell::new(Vec::new())),
            timer: Rc::new(Cell::new(None)),
            origin: app.now(),
            motion,
            truecolor,
        }
    }

    pub(crate) fn widget(&self) -> &View {
        &self.strip
    }

    pub(crate) fn has_notice(&self) -> bool {
        !self.notice.borrow().is_empty()
    }

    pub(crate) fn set_room(&self, room: bool) {
        self.room.set(room);
        self.strip
            .visible(room && (self.phase.borrow().is_some() || !self.notice.borrow().is_empty()));
    }

    pub(crate) fn notice(&self, app: &App, spans: Vec<Span<'static>>) {
        *self.notice.borrow_mut() = spans;
        self.set_room(self.room.get());
        self.paint(app);
    }

    /// Only call on an authoritative start/resume, never just because a
    /// draft was typed. Repeated starts keep the existing clock.
    pub(crate) fn start(&self, app: &App) {
        if self
            .phase
            .borrow()
            .as_ref()
            .is_some_and(|phase| !phase.loading)
        {
            return;
        }
        self.begin(app, false);
    }

    /// Loading represents an actual submitted worker, not an active turn.
    pub(crate) fn start_loading(&self, app: &App) {
        if self.phase.borrow().is_none() {
            self.begin(app, true);
        }
    }

    fn begin(&self, app: &App, loading: bool) {
        if let Some(timer) = self.timer.take() {
            app.cancel_timer(timer);
        }
        let now = app.now();
        *self.phase.borrow_mut() = Some(Phase {
            started: now,
            heading_since: now,
            heading: if loading { "Starting task" } else { "Working" },
            outgoing: None,
            loading,
            interruptible: true,
        });
        self.set_room(self.room.get());
        self.paint(app);
        let status = self.clone();
        let interval = scheduler::status_interval(self.motion);
        self.timer.set(Some(app.set_interval(interval, move |cx| {
            status.paint(cx.app());
        })));
    }

    /// Labels come from trusted, fixed lifecycle/activity projections, not
    /// arbitrary provider text. Changing a label doesn't reset elapsed time.
    pub(crate) fn update(&self, app: &App, heading: &'static str, interruptible: bool) {
        if let Some(phase) = self.phase.borrow_mut().as_mut() {
            if phase.heading != heading {
                // Cancellation must be visible immediately, never faded out.
                phase.outgoing = interruptible.then_some(phase.heading);
                phase.heading = heading;
                phase.heading_since = app.now();
            }
            phase.interruptible = interruptible;
        }
        self.paint(app);
    }

    /// Remove the busy row and cancel its timer on terminal outcome.
    pub(crate) fn stop(&self, app: &App) {
        self.phase.borrow_mut().take();
        self.notice.borrow_mut().clear();
        if let Some(timer) = self.timer.take() {
            app.cancel_timer(timer);
        }
        self.row.set_text("");
        self.set_room(self.room.get());
    }

    fn paint(&self, app: &App) {
        let Some(phase) = *self.phase.borrow() else {
            self.row.set_text(self.notice.borrow().clone());
            return;
        };
        if !self.room.get() {
            return;
        }
        let now = app.now();
        let theme = app.theme();
        let colors = self
            .truecolor
            .then_some((theme.foreground, theme.background));
        let mut spans = if phase.loading {
            let glyph =
                spinner::loading_glyph(now.saturating_duration_since(phase.started), self.motion);
            vec![Span::raw(format!("{glyph} {}", phase.heading))]
        } else {
            status_spans(
                phase.heading,
                now.saturating_duration_since(phase.started),
                now.saturating_duration_since(phase.heading_since),
                now.saturating_duration_since(self.origin),
                phase.interruptible,
                self.motion,
                self.truecolor,
                colors,
                phase.outgoing,
            )
        };
        let notice = self.notice.borrow();
        if !notice.is_empty() {
            spans.push(Span::styled(
                " · ",
                Style::new().fg(crate::RejenttDark::SECONDARY),
            ));
            spans.extend(notice.iter().cloned());
        }
        self.row.set_text(spans);
    }
}

#[allow(clippy::too_many_arguments)]
fn status_spans(
    heading: &'static str,
    elapsed: Duration,
    heading_elapsed: Duration,
    pulse_elapsed: Duration,
    interruptible: bool,
    motion: bool,
    truecolor: bool,
    colors: Option<(Color, Color)>,
    outgoing: Option<&'static str>,
) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    if motion {
        spans.push(spinner::activity_dot(
            elapsed,
            pulse_elapsed,
            truecolor,
            colors,
        ));
    }
    spans.extend(shimmer::heading_spans(
        heading,
        heading_elapsed,
        motion,
        colors,
        outgoing,
    ));

    let time = elapsed_label(elapsed.as_secs());
    let suffix = if interruptible {
        format!(" ({time} • esc to interrupt)")
    } else {
        format!(" ({time})")
    };
    spans.push(Span::styled(suffix, Style::new().dim()));
    spans
}

fn elapsed_label(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = (seconds / 60) % 60;
    let remaining = seconds % 60;
    match (hours, minutes) {
        (0, 0) => format!("{remaining}s"),
        (0, _) => format!("{minutes}m {remaining:02}s"),
        _ => format!("{hours}h {minutes:02}m {remaining:02}s"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentui::testing::TestApp;

    #[test]
    fn loading_hands_off_to_authoritative_turn_and_stops() {
        let app = TestApp::new(80, 24);
        let status = WorkingStatus::with_motion(&app, true, false);
        app.root().add(status.widget());
        status.start_loading(&app);
        assert!(status.row.text().starts_with("⠋ Starting task"));
        app.advance(Duration::from_millis(128));
        assert!(status.row.text().starts_with("⠙ Starting task"));
        status.start(&app);
        assert!(status.row.text().starts_with("• Working (0s"));
        status.stop(&app);
        app.advance(Duration::from_secs(1));
        assert!(status.row.text().is_empty());
        assert!(status.timer.get().is_none());
    }

    #[test]
    fn fallback_dot_changes_at_reference_boundary_and_reduced_motion_hides_it() {
        let app = TestApp::new(80, 24);
        let status = WorkingStatus::with_motion(&app, true, false);
        app.root().add(status.widget());
        assert!(!status.widget().is_visible());
        status.start(&app);
        assert!(status.row.text().starts_with("• Working"));
        app.advance(Duration::from_millis(640));
        assert!(status.row.text().starts_with("◦ Working"));
        app.advance(Duration::from_millis(640));
        assert!(status.row.text().starts_with("• Working"));
        status.stop(&app);
        assert!(!status.widget().is_visible());
        assert!(status.timer.get().is_none());
        app.advance(Duration::from_secs(2));
        assert!(status.row.text().is_empty());

        let reduced = WorkingStatus::with_motion(&app, false, false);
        app.root().add(reduced.widget());
        reduced.start(&app);
        assert!(reduced.row.text().starts_with("Working"));
        app.advance(Duration::from_secs(1));
        assert!(reduced.row.text().contains("1s"));
        reduced.stop(&app);
    }

    #[test]
    fn palette_pulse_and_heading_sweep_vary_colors_without_changing_text() {
        let fg = Color::rgb(220, 220, 220);
        let bg = Color::rgb(20, 20, 20);
        let sample = |millis| {
            let elapsed = Duration::from_millis(millis);
            status_spans(
                "Working",
                elapsed,
                elapsed,
                elapsed,
                true,
                true,
                true,
                Some((fg, bg)),
                None,
            )
        };
        let first = sample(0);
        let later = sample(1000);
        assert_eq!(first[0].content, later[0].content);
        assert_ne!(first[0].style.fg, later[0].style.fg);
        assert_ne!(first[3].style.fg, later[3].style.fg);
        // At rest both reversed grayscale palettes share the same midpoint.
        // Compare during a sweep when the highlighted cells favor foreground.
        let elapsed = Duration::from_millis(1000);
        let light = status_spans(
            "Working",
            elapsed,
            elapsed,
            elapsed,
            true,
            true,
            true,
            Some((bg, fg)),
            None,
        );
        assert_ne!(later[3].style.fg, light[3].style.fg);
    }

    #[test]
    fn heading_uses_app_theme_without_a_terminal_palette() {
        let app = TestApp::with_options(
            80,
            24,
            AppOptions::default().with_theme(crate::RejenttDark::theme()),
        );
        let status = WorkingStatus::with_motion(&app, true, true);
        app.root().add(status.widget());
        status.start(&app);
        app.advance(Duration::from_millis(1000));
        status.paint(&app);
        let frame = app.render();
        let rect = status.row.rect();
        let theme = app.theme();
        let expected = status_spans(
            "Working",
            Duration::from_millis(1000),
            Duration::from_millis(1000),
            Duration::from_millis(1000),
            true,
            true,
            true,
            Some((theme.foreground, theme.background)),
            None,
        );
        let cell = frame
            .cell(rect.screen_x as u32 + 2, rect.screen_y as u32)
            .unwrap();
        assert_eq!(cell.fg, expected[1].style.fg.unwrap());
    }

    #[test]
    fn heading_changes_and_compact_visibility_preserve_elapsed_clock() {
        let app = TestApp::new(80, 24);
        let status = WorkingStatus::with_motion(&app, true, false);
        app.root().add(status.widget());
        status.start(&app);
        app.advance(Duration::from_secs(2));
        status.update(&app, "Exploring files", true);
        assert!(status.row.text().contains("Exploring files (2s"));
        status.set_room(false);
        assert!(!status.widget().is_visible());
        app.advance(Duration::from_secs(1));
        status.set_room(true);
        status.paint(&app);
        assert!(status.row.text().contains("3s"));
        status.update(&app, "Cancelling", false);
        assert!(!status.row.text().contains("esc to interrupt"));
        status.stop(&app);
        assert_eq!(elapsed_label(3661), "1h 01m 01s");
    }
}
