//! Keep authorized detail text separate from the native render window. A
//! collapsed row retains bytes but does not parse, wrap or copy them into a
//! text widget. The caller owns the underlying host/admission budgets.
use opentui::prelude::*;
use std::{cell::RefCell, rc::Rc};

pub(super) struct Detail {
    source: String,
    start: usize,
    // UTF-8 byte target for one viewport-sized page; boundaries stay valid.
    budget: usize,
    view: View,
    text: Text,
    nav: View,
    prev: Text,
    next: Text,
}

impl Detail {
    pub fn new(app: &App, view: &View, source: String) -> Rc<RefCell<Self>> {
        let size = app.size();
        let prev = Text::new(app, "‹ Previous").fg(app.theme().muted);
        let next = Text::new(app, "Next ›").fg(app.theme().muted);
        let state = Rc::new(RefCell::new(Self {
            source,
            start: 0,
            budget: Self::budget(size),
            text: Text::new(app, "")
                .fg(app.theme().muted)
                .wrap(WrapMode::Word)
                .shrink(0.0),
            nav: View::new(app)
                .row()
                .gap(2)
                .shrink(0.0)
                .child(&prev)
                .child(&next),
            view: view.clone(),
            prev: prev.clone(),
            next: next.clone(),
        }));
        for (button, forward) in [(prev, false), (next, true)] {
            let weak = Rc::downgrade(&state);
            button.on_click(move |cx, _| {
                if let Some(state) = weak.upgrade() {
                    cx.stop_propagation();
                    state.borrow_mut().page(forward);
                }
            });
        }
        state
    }
    fn budget((w, h): (u16, u16)) -> usize {
        usize::from(w)
            .saturating_mul(usize::from(h))
            .clamp(256, 32 * 1024)
    }
    fn end(&self) -> usize {
        let mut end = self
            .source
            .len()
            .min(self.start.saturating_add(self.budget));
        while !self.source.is_char_boundary(end) {
            end -= 1;
        }
        end
    }
    fn paint(&self) {
        let end = self.end();
        self.text.set_text(&self.source[self.start..end]);
        let nav = self.start != 0 || end != self.source.len();
        self.nav.visible(nav);
        self.prev.visible(self.start != 0);
        self.next.visible(end != self.source.len());
    }
    pub fn page(&mut self, forward: bool) -> bool {
        if !self.view.is_visible() {
            return false;
        }
        if forward {
            let end = self.end();
            if end == self.source.len() {
                return false;
            }
            self.start = end;
        } else {
            if self.start == 0 {
                return false;
            }
            // Move toward the previous start without skipping partial scalars.
            let mut start = self.start.saturating_sub(self.budget);
            while !self.source.is_char_boundary(start) {
                start += 1;
            }
            self.start = start;
        }
        self.paint();
        true
    }
    pub fn toggle(&mut self) -> bool {
        if self.source.is_empty() {
            return false;
        }
        let open = !self.view.is_visible();
        self.view.visible(open);
        if open {
            self.view.add(&self.text);
            self.view.add(&self.nav);
            self.paint();
        } else {
            self.view.clear();
            self.text.set_text("");
        }
        true
    }
    pub fn is_empty(&self) -> bool {
        self.source.is_empty()
    }
    pub fn len(&self) -> usize {
        self.source.len()
    }
    pub fn clear(&mut self) {
        self.source = String::new();
        self.start = 0;
        self.view.clear();
        self.view.visible(false);
        self.text.set_text("");
    }
    pub fn replace(&mut self, source: String) {
        self.source = source;
        self.start = 0;
        if self.source.is_empty() {
            self.clear();
        } else if self.view.is_visible() {
            self.paint();
        }
    }
    pub fn append(&mut self, text: &str) {
        let old_end = self.end();
        let update_tail = self.view.is_visible() && old_end == self.source.len();
        self.source.push_str(text);
        if update_tail {
            self.paint();
        }
    }
    pub fn prepend(&mut self, prefix: &str) {
        self.source.insert_str(0, prefix);
        self.start = 0;
        if self.view.is_visible() {
            self.paint();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentui::testing::TestApp;

    #[test]
    fn hidden_stream_remains_lazy_and_unicode_pages_recover_every_byte() {
        let app = TestApp::new(40, 16);
        let view = View::new(&app).column().visible(false);
        let detail = Detail::new(&app, &view, String::new());
        let source = "αก🦀test\n".repeat(1500);
        for piece in source.split_inclusive('\n') {
            detail.borrow_mut().append(piece);
        }
        assert!(view.children().is_empty());
        let mut detail = detail.borrow_mut();
        assert!(detail.toggle());
        let mut observed = String::new();
        loop {
            observed.push_str(&detail.source[detail.start..detail.end()]);
            if !detail.page(true) {
                break;
            }
        }
        assert_eq!(observed, source);
        assert!(detail.page(false));
        assert!(detail.toggle());
        assert!(view.children().is_empty());
    }
}
