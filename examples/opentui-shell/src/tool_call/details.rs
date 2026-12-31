//! Keep authorized detail text separate from the native render window. A
//! collapsed row retains bytes but does not parse, wrap or copy them into a
//! text widget. The caller owns the underlying host/admission budgets.
use opentui::prelude::*;
use std::{
    cell::{Cell, RefCell},
    rc::{Rc, Weak},
};
pub(crate) struct ArchivedDetail {
    text: Box<str>,
    offset: Cell<usize>,
    viewers: RefCell<Vec<Weak<RefCell<Detail>>>>,
}
impl ArchivedDetail {
    pub(super) fn subscribe(&self, view: &Rc<RefCell<Detail>>) {
        let view = Rc::downgrade(view);
        let mut viewers = self.viewers.borrow_mut();
        viewers.retain(|w| w.strong_count() != 0 && !w.ptr_eq(&view));
        viewers.push(view);
    }
}
impl Drop for ArchivedDetail {
    fn drop(&mut self) {
        // Even an already expanded native page must stop exposing expired
        // bytes. Weak handles keep zero detached widgets alive.
        for view in self.viewers.get_mut().drain(..).filter_map(|w| w.upgrade()) {
            if let Ok(mut detail) = view.try_borrow_mut() {
                if detail.view.is_visible() && matches!(detail.source_view(), Source::Expired) {
                    detail.page_index = 0;
                    detail.paint();
                }
            }
        }
    }
}
const EXPIRED: &str = "Live detail no longer retained";
enum Source<'a> {
    Current(&'a str),
    Saved(Rc<ArchivedDetail>),
    Expired,
}
impl std::ops::Deref for Source<'_> {
    type Target = str;
    fn deref(&self) -> &str {
        match self {
            Self::Current(s) => s,
            Self::Saved(s) => &s.text,
            Self::Expired => EXPIRED,
        }
    }
}

pub(super) struct Detail {
    source: String,
    archive: Option<Weak<ArchivedDetail>>,
    page_index: usize,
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
            archive: None,
            page_index: 0,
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
                    let mut detail = state.borrow_mut();
                    detail.fit(cx.app().size());
                    detail.page(forward);
                }
            });
        }
        state
    }
    // Cached bytes belong to the current owner/epoch, not a retained widget.
    fn source_view(&self) -> Source<'_> {
        match &self.archive {
            Some(link) if self.source.is_empty() => {
                link.upgrade().map_or(Source::Expired, Source::Saved)
            }
            _ => Source::Current(&self.source),
        }
    }
    pub fn snapshot(&mut self) -> Option<Rc<ArchivedDetail>> {
        if self.source.is_empty() {
            return None;
        }
        let offset = self.start();
        let archive = Rc::new(ArchivedDetail {
            text: std::mem::take(&mut self.source).into_boxed_str(),
            offset: Cell::new(offset),
            viewers: RefCell::default(),
        });
        self.archive = Some(Rc::downgrade(&archive));
        Some(archive)
    }
    pub fn link(&mut self, archive: &Rc<ArchivedDetail>) {
        self.source.clear();
        self.archive = Some(Rc::downgrade(archive));
        self.page_index = self.index_for_anchor(archive.offset.get());
    }
    pub fn prune(&mut self) {
        if self.archive.is_none() {
            self.clear();
            return;
        }
        self.source = String::new();
        if self.view.is_visible() {
            self.paint();
        }
    }
    fn budget((w, h): (u16, u16)) -> usize {
        usize::from(w)
            .saturating_mul(usize::from(h))
            .clamp(256, 32 * 1024)
    }
    // Identical viewport pages in either direction. Flooring successive *grid*
    // boundaries, rather than adding to a previously rounded UTF-8 offset,
    // avoids duplicated or missing scalars after backtracking.
    fn boundary(&self, index: usize) -> usize {
        let mut offset = index
            .saturating_mul(self.budget)
            .min(self.source_view().len());
        while !self.source_view().is_char_boundary(offset) {
            offset -= 1;
        }
        offset
    }
    fn index_for_anchor(&self, anchor: usize) -> usize {
        let index = anchor / self.budget;
        // A grid edge rounded back to the beginning of a UTF-8 scalar can
        // lie just below index*budget. Restore the exact same page.
        let next = self.boundary(index + 1);
        if next <= anchor && next < self.source_view().len() {
            index + 1
        } else {
            index
        }
    }
    fn start(&self) -> usize {
        if matches!(self.source_view(), Source::Expired) {
            0
        } else {
            self.boundary(self.page_index)
        }
    }
    fn end(&self) -> usize {
        self.boundary(self.page_index.saturating_add(1))
    }
    fn fit(&mut self, size: (u16, u16)) {
        let budget = Self::budget(size);
        if self.budget != budget {
            let anchor = self.start();
            self.budget = budget;
            self.page_index = self.index_for_anchor(anchor);
            if self.view.is_visible() {
                self.paint();
            }
        }
    }
    fn paint(&self) {
        let end = self.end();
        self.text.set_text(&self.source_view()[self.start()..end]);
        let nav = self.page_index != 0 || end != self.source_view().len();
        self.nav.visible(nav);
        self.prev.visible(self.page_index != 0);
        self.next.visible(end != self.source_view().len());
    }
    pub fn page(&mut self, forward: bool) -> bool {
        if !self.view.is_visible() {
            return false;
        }
        if forward {
            let end = self.end();
            if end == self.source_view().len() {
                return false;
            }
            self.page_index += 1;
        } else {
            if self.page_index == 0 {
                return false;
            }
            self.page_index -= 1;
        }
        if let Some(saved) = self.archive.as_ref().and_then(Weak::upgrade) {
            saved.offset.set(self.start());
        }
        self.paint();
        true
    }
    #[cfg(test)]
    pub(super) fn page_bounds(&self) -> (usize, usize) {
        (self.start(), self.end())
    }
    pub fn fit_viewport(&mut self, size: (u16, u16)) {
        self.fit(size);
    }
    pub fn toggle(&mut self) -> bool {
        if self.source_view().is_empty() {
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
        self.source_view().is_empty()
    }
    pub fn len(&self) -> usize {
        self.source.len()
    }
    pub fn clear(&mut self) {
        self.archive = None;
        self.source = String::new();
        self.page_index = 0;
        self.view.clear();
        self.view.visible(false);
        self.text.set_text("");
    }
    pub fn replace(&mut self, source: String) {
        self.archive = None;
        self.source = source;
        self.page_index = 0;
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
        self.page_index = 0;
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
        let mut pages = Vec::new();
        loop {
            pages.push((detail.start(), detail.end()));
            observed.push_str(&detail.source[detail.start()..detail.end()]);
            if !detail.page(true) {
                break;
            }
        }
        assert_eq!(observed, source);
        while pages.pop().is_some_and(|_| !pages.is_empty()) {
            assert!(detail.page(false));
            assert_eq!(pages.last(), Some(&(detail.start(), detail.end())));
        }
        assert_eq!(detail.start(), 0);
        assert!(detail.page(true));
        let anchor = detail.start();
        detail.fit((81, 23));
        assert!((detail.start()..detail.end()).contains(&anchor));
        assert!(detail.toggle());
        assert!(view.children().is_empty());
    }
}
