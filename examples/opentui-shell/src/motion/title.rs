//! Opt-in terminal title status. Never infer permission requests from text.

use super::{preferences, spinner};
use opentui::prelude::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TitleMode {
    Idle,
    Working,
    Paused,
}

fn title_at(mode: TitleMode, elapsed: Duration, animated: bool) -> String {
    match mode {
        TitleMode::Idle => "Rejentt".into(),
        TitleMode::Working if animated => {
            format!(
                "{} Rejentt · Working",
                spinner::loading_glyph(elapsed, true)
            )
        }
        TitleMode::Working => "Rejentt · Working".into(),
        TitleMode::Paused if animated && elapsed.as_secs().is_multiple_of(2) => {
            "[ ! ] Rejentt · Paused".into()
        }
        TitleMode::Paused => "Rejentt · Paused".into(),
    }
}

#[derive(Clone)]
pub(crate) struct TitleStatus {
    enabled: bool,
    animated: bool,
    mode: Rc<Cell<TitleMode>>,
    started: Rc<Cell<Instant>>,
    timer: Rc<Cell<Option<TimerId>>>,
    last: Rc<RefCell<Option<String>>>,
}

impl TitleStatus {
    pub(crate) fn new(app: &App) -> Self {
        Self {
            enabled: std::env::var("REJENTT_TUI_TITLE_ANIMATION")
                .ok()
                .is_some_and(|value| matches!(value.as_str(), "1" | "true")),
            animated: preferences::animations_enabled(),
            mode: Rc::new(Cell::new(TitleMode::Idle)),
            started: Rc::new(Cell::new(app.now())),
            timer: Rc::new(Cell::new(None)),
            last: Rc::new(RefCell::new(None)),
        }
    }

    pub(crate) fn set(&self, app: &App, mode: TitleMode) {
        if !self.enabled || self.mode.get() == mode {
            return;
        }
        if let Some(timer) = self.timer.take() {
            app.cancel_timer(timer);
        }
        self.mode.set(mode);
        self.started.set(app.now());
        self.paint(app);
        if !self.animated || mode == TitleMode::Idle {
            return;
        }
        let interval = match mode {
            TitleMode::Working => Duration::from_millis(100),
            TitleMode::Paused => Duration::from_secs(1),
            TitleMode::Idle => return,
        };
        let title = self.clone();
        self.timer.set(Some(app.set_interval(interval, move |cx| {
            title.paint(cx.app());
        })));
    }

    fn paint(&self, app: &App) {
        let label = title_at(
            self.mode.get(),
            app.now().saturating_duration_since(self.started.get()),
            self.animated,
        );
        let mut last = self.last.borrow_mut();
        if last.as_ref() != Some(&label) {
            app.set_title(&label);
            *last = Some(label);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_frames_and_paused_notice_follow_motion_preference() {
        assert_eq!(
            title_at(TitleMode::Working, Duration::ZERO, true),
            "⠋ Rejentt · Working"
        );
        assert_eq!(
            title_at(TitleMode::Working, Duration::from_millis(100), true),
            "⠙ Rejentt · Working"
        );
        assert_eq!(
            title_at(TitleMode::Working, Duration::ZERO, false),
            "Rejentt · Working"
        );
        assert_eq!(
            title_at(TitleMode::Paused, Duration::ZERO, true),
            "[ ! ] Rejentt · Paused"
        );
        assert_eq!(
            title_at(TitleMode::Paused, Duration::from_secs(1), true),
            "Rejentt · Paused"
        );
        assert_eq!(
            title_at(TitleMode::Paused, Duration::ZERO, false),
            "Rejentt · Paused"
        );
        assert_eq!(title_at(TitleMode::Idle, Duration::ZERO, true), "Rejentt");
    }
}
