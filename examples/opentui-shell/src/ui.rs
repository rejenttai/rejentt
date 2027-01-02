//! Shared native interaction primitives used by the retained OpenTUI shell.

use opentui::prelude::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

type Dismiss = Rc<dyn Fn(&App)>;

/// Neutral interaction results returned to the owner of a dialog. Components
/// report user intent; Runtime and feature owners keep all action authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DialogResult {
    ActivateSelection,
    Submitted(String),
    Acknowledged,
    Cancelled,
    Dismissed,
}

struct Entry {
    key: &'static str,
    surface: View,
    restore_focus: Option<AnyWidget>,
    focus_order: Vec<AnyWidget>,
}

struct Inner {
    app: App,
    root: View,
    backdrop: View,
    entries: RefCell<Vec<Entry>>,
    dismiss: RefCell<Option<Dismiss>>,
    escape: RefCell<Option<Dismiss>>,
    resize_handler: Cell<Option<HandlerId>>,
    key_handler: Cell<Option<HandlerId>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(handler) = self.resize_handler.get() {
            self.app.remove_handler(handler);
        }
        if let Some(handler) = self.key_handler.get() {
            self.app.remove_handler(handler);
        }
        let entries = std::mem::take(self.entries.get_mut());
        let restore_focus = entries
            .first()
            .and_then(|entry| entry.restore_focus.clone());
        let focused_in_host = self.app.focused().is_some_and(|focused| {
            std::iter::successors(Some(focused), |widget| widget.parent())
                .any(|widget| widget.is(&self.root))
        });
        if focused_in_host {
            self.app.blur();
        }
        for entry in entries {
            entry.surface.visible(false).detach();
        }
        self.backdrop.visible(false);
        self.root.visible(false).detach();
        if let Some(focus) = restore_focus.filter(|focus| focus.is_shown()) {
            focus.focus();
        }
    }
}

/// A retained, stackable modal host over existing OpenTUI surfaces.
///
/// The host owns overlay ordering, the shared backdrop, resize coverage, and
/// focus return. Callers own each surface's content, state, and action policy.
#[derive(Clone)]
pub(crate) struct DialogHost(Rc<Inner>);

impl DialogHost {
    pub(crate) fn new(app: &App, parent: &View) -> Self {
        let (width, height) = app.size();
        let backdrop = View::new(app)
            .absolute()
            .position(Edge::Left, 0)
            .position(Edge::Top, 0)
            .width(width)
            .height(height)
            .z_index(0)
            .bg(crate::RejenttDark::MENU_OVERLAY)
            .visible(false);
        let root = View::new(app)
            .absolute()
            .position(Edge::Left, 0)
            .position(Edge::Top, 0)
            .width(width)
            .height(height)
            .z_index(2998)
            .visible(false)
            .child(&backdrop);
        let inner = Rc::new(Inner {
            app: app.clone(),
            root: root.clone(),
            backdrop: backdrop.clone(),
            entries: RefCell::new(Vec::new()),
            dismiss: RefCell::new(None),
            escape: RefCell::new(None),
            resize_handler: Cell::new(None),
            key_handler: Cell::new(None),
        });
        parent.add(&root);

        let dismiss = Rc::downgrade(&inner);
        backdrop.on_click(move |cx, event| {
            let Some(inner) = dismiss.upgrade() else {
                return;
            };
            let over_surface = inner.entries.borrow().last().is_some_and(|entry| {
                entry
                    .surface
                    .rect()
                    .contains(f64::from(event.x), f64::from(event.y))
            });
            if over_surface {
                return;
            }
            cx.stop_propagation();
            let callback = inner.dismiss.borrow().clone();
            if let Some(callback) = callback {
                cx.app().defer(move |cx| callback(cx.app()));
            } else {
                DialogHost(inner).pop();
            }
        });

        let resize = Rc::downgrade(&inner);
        let resize_handler = app.on_resize(move |_cx, width, height| {
            if let Some(inner) = resize.upgrade() {
                layout(&inner, u32::from(width), u32::from(height));
            }
        });
        inner.resize_handler.set(Some(resize_handler));
        let modal_keys = Rc::downgrade(&inner);
        let key_handler = app.on_key_capture(move |cx, key| {
            let Some(inner) = modal_keys.upgrade() else {
                return;
            };
            let modal_open = !inner.entries.borrow().is_empty();
            if key.matches("esc") && modal_open {
                cx.prevent_default();
                cx.stop_propagation();
                if inner.app.selected_text().is_some() {
                    inner.app.clear_selection();
                    return;
                }
                let callback = inner.escape.borrow().clone();
                if let Some(callback) = callback {
                    cx.app().defer(move |cx| callback(cx.app()));
                } else {
                    DialogHost(inner).pop();
                }
                return;
            }
            let is_tab = key.matches("tab") || key.matches("shift+tab") || key.matches("backtab");
            if is_tab && modal_open {
                cx.prevent_default();
                cx.stop_propagation();
                focus_step(&inner, !key.matches("shift+tab") && !key.matches("backtab"));
                return;
            }

            let top = inner
                .entries
                .borrow()
                .last()
                .map(|entry| (entry.surface.clone(), entry.focus_order.clone()));
            if let Some((surface, focus_order)) = top {
                let focus_is_inside = cx
                    .app()
                    .focused()
                    .is_some_and(|focused| is_descendant(&focused, &surface));
                if !focus_is_inside {
                    if let Some(focus) = focus_order
                        .iter()
                        .find(|focus| focus.is_shown() && is_descendant(focus, &surface))
                    {
                        focus.focus();
                    } else {
                        cx.app().blur();
                    }
                }
            }
        });
        inner.key_handler.set(Some(key_handler));
        Self(inner)
    }

    /// Shows a surface above the current one and gives it focus. Re-adding a
    /// surface already in the stack is rejected so one widget tree cannot be
    /// mounted twice or silently displace its own focus owner.
    pub(crate) fn push(&self, key: &'static str, surface: &View, focus: Option<AnyWidget>) -> bool {
        let focus_order = focus.into_iter().collect::<Vec<_>>();
        self.push_with_focus_order(key, surface, focus_order)
    }

    /// Shows a surface with an explicit, modal-local Tab order. Widgets must
    /// belong to the surface; stale or unrelated widgets are ignored.
    pub(crate) fn push_with_focus_order(
        &self,
        key: &'static str,
        surface: &View,
        focus_order: impl IntoIterator<Item = AnyWidget>,
    ) -> bool {
        let mut entries = self.0.entries.borrow_mut();
        if entries
            .iter()
            .any(|entry| entry.surface.id() == surface.id())
        {
            return false;
        }
        let restore_focus = self.0.app.focused();
        self.0.app.blur();
        if let Some(previous) = entries.last() {
            previous.surface.visible(false);
        }
        surface
            .z_index(
                i32::try_from(entries.len())
                    .unwrap_or(i32::MAX)
                    .saturating_add(1),
            )
            .visible(true);
        self.0.root.add(surface);
        self.0.root.visible(true);
        self.0.backdrop.visible(true);
        let focus_order = focus_order
            .into_iter()
            .filter(|focus| focus.is_shown() && is_descendant(focus, surface))
            .collect::<Vec<_>>();
        entries.push(Entry {
            key,
            surface: surface.clone(),
            restore_focus,
            focus_order: focus_order.clone(),
        });
        drop(entries);
        if let Some(focus) = focus_order.first() {
            focus.focus();
        }
        true
    }

    /// Replaces the active surface's Tab order after a retained dialog changes
    /// between interactive and read-only presentations.
    pub(crate) fn set_focus_order(
        &self,
        surface: &View,
        focus_order: impl IntoIterator<Item = AnyWidget>,
    ) -> bool {
        let mut entries = self.0.entries.borrow_mut();
        let Some(entry) = entries.last_mut() else {
            return false;
        };
        if entry.surface.id() != surface.id() {
            return false;
        }
        entry.focus_order = focus_order
            .into_iter()
            .filter(|focus| focus.is_shown() && is_descendant(focus, surface))
            .collect();
        true
    }

    /// Closes the upper surface and restores the focus that surface covered.
    pub(crate) fn pop(&self) -> Option<&'static str> {
        let entry = self.0.entries.borrow_mut().pop()?;
        self.0.app.blur();
        entry.surface.visible(false).detach();
        let top = self
            .0
            .entries
            .borrow()
            .last()
            .map(|entry| entry.surface.clone());
        if let Some(top) = top {
            top.visible(true);
        } else {
            self.0.backdrop.visible(false);
            self.0.root.visible(false);
        }
        if let Some(focus) = entry.restore_focus.filter(|focus| focus.is_shown()) {
            focus.focus();
        }
        Some(entry.key)
    }

    /// Pop one named surface only when it is currently on top of the stack.
    /// This keeps one owner from closing another modal that was pushed later.
    pub(crate) fn pop_if_top(&self, key: &'static str) -> bool {
        let is_top = self
            .0
            .entries
            .borrow()
            .last()
            .is_some_and(|entry| entry.key == key);
        is_top && self.pop().is_some()
    }

    /// Closes every surface. Returns whether the opening focus was restored.
    pub(crate) fn clear(&self) -> bool {
        let entries = std::mem::take(&mut *self.0.entries.borrow_mut());
        let Some(focus) = entries
            .first()
            .and_then(|entry| entry.restore_focus.clone())
        else {
            self.0.app.blur();
            self.0.backdrop.visible(false);
            self.0.root.visible(false);
            for entry in entries {
                entry.surface.visible(false).detach();
            }
            return false;
        };
        self.0.app.blur();
        for entry in entries {
            entry.surface.visible(false).detach();
        }
        self.0.backdrop.visible(false);
        self.0.root.visible(false);
        let shown = focus.is_shown();
        if shown {
            focus.focus();
        }
        shown
    }

    pub(crate) fn is_open(&self) -> bool {
        self.len() != 0
    }

    pub(crate) fn len(&self) -> usize {
        self.0.entries.borrow().len()
    }

    /// Gives an owner a shared result contract for modal cancellation and
    /// backdrop dismissal without deciding what either action means.
    pub(crate) fn on_result(&self, callback: impl Fn(&App, DialogResult) + 'static) {
        let callback = Rc::new(callback);
        let escape = callback.clone();
        *self.0.escape.borrow_mut() =
            Some(Rc::new(move |app| escape(app, DialogResult::Cancelled)));
        *self.0.dismiss.borrow_mut() =
            Some(Rc::new(move |app| callback(app, DialogResult::Dismissed)));
    }
}

/// A theme-aware surface for dialogs built from caller-owned OpenTUI slots.
/// The caller controls content and actions; this component owns the common
/// frame styling and responsive placement used by selections and form dialogs.
#[derive(Clone)]
pub(crate) struct DialogFrame {
    panel: View,
    slots: DialogSlots,
    theme: Theme,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DialogKind {
    Prompt,
    Confirm,
    Alert,
    Loading,
    Empty,
    Error,
}

#[derive(Clone, Default)]
pub(crate) struct DialogSlots {
    header: Option<View>,
    input_row: Option<View>,
    heading: Option<Text>,
    input: Option<Input>,
    list: Option<ScrollBox>,
    details: Option<Text>,
    hint: Option<Text>,
}

impl DialogSlots {
    pub(crate) fn header(mut self, header: View) -> Self {
        self.header = Some(header);
        self
    }

    pub(crate) fn input_row(mut self, input_row: View) -> Self {
        self.input_row = Some(input_row);
        self
    }

    pub(crate) fn heading(mut self, heading: Text) -> Self {
        self.heading = Some(heading);
        self
    }

    pub(crate) fn input(mut self, input: Input) -> Self {
        self.input = Some(input);
        self
    }

    pub(crate) fn list(mut self, list: ScrollBox) -> Self {
        self.list = Some(list);
        self
    }

    pub(crate) fn details(mut self, details: Text) -> Self {
        self.details = Some(details);
        self
    }

    pub(crate) fn hint(mut self, hint: Text) -> Self {
        self.hint = Some(hint);
        self
    }
}

impl DialogFrame {
    pub(crate) fn new(
        app: &App,
        slots: DialogSlots,
        supplemental: impl IntoIterator<Item = AnyWidget>,
    ) -> Self {
        let theme = app.theme();
        let panel = View::new(app)
            .column()
            .absolute()
            .bg(theme.surface)
            .border(crate::RejenttDark::BORDER)
            .border_color(theme.border)
            .min_height(0)
            .visible(false);
        let header = slots.header.as_ref().map(|widget| widget.as_any());
        let standalone_heading = slots
            .heading
            .as_ref()
            .filter(|widget| {
                slots
                    .header
                    .as_ref()
                    .is_none_or(|header| !is_descendant(&widget.as_any(), header))
            })
            .map(|widget| widget.as_any());
        let standalone_input_row = slots
            .input_row
            .as_ref()
            .filter(|widget| {
                slots
                    .header
                    .as_ref()
                    .is_none_or(|header| !is_descendant(&widget.as_any(), header))
            })
            .map(|widget| widget.as_any());
        let children = header
            .into_iter()
            .chain(standalone_heading)
            .chain(standalone_input_row)
            .chain(slots.list.iter().map(|widget| widget.as_any()))
            .chain(slots.details.iter().map(|widget| widget.as_any()))
            .chain(slots.hint.iter().map(|widget| widget.as_any()))
            .chain(supplemental);
        for child in children {
            panel.add(&child);
        }
        Self {
            panel,
            slots,
            theme,
        }
    }

    pub(crate) fn view(&self) -> &View {
        &self.panel
    }

    pub(crate) fn select(&self, placeholder: &str) {
        if let Some(header) = &self.slots.header {
            header.direction(FlexDirection::ColumnReverse);
        }
        if let Some(heading) = &self.slots.heading {
            heading.set_text("").visible(false);
        }
        if let Some(input_row) = &self.slots.input_row {
            input_row.visible(true);
        }
        if let Some(input) = &self.slots.input {
            input.set_value("").placeholder(placeholder);
        }
        if let Some(list) = &self.slots.list {
            list.visible(true).margin_edge(Edge::Top, 1);
        }
        if let Some(details) = &self.slots.details {
            details.visible(false);
        }
        if let Some(hint) = &self.slots.hint {
            hint.visible(false);
        }
    }

    pub(crate) fn prompt(&self, title: &str, body: &str, placeholder: &str) {
        self.message(
            title,
            body,
            Some(placeholder),
            None,
            WrapMode::Word,
            self.theme.muted,
        );
    }

    /// Shows a text prompt alongside a caller-owned selectable list.
    pub(crate) fn prompt_with_list(&self, title: &str, placeholder: &str, hint: &str) {
        if let Some(header) = &self.slots.header {
            header.column();
        }
        if let Some(heading) = &self.slots.heading {
            heading.set_text(title).visible(true);
        }
        if let Some(input_row) = &self.slots.input_row {
            input_row.visible(true);
        }
        if let Some(input) = &self.slots.input {
            input.set_value("").placeholder(placeholder);
        }
        if let Some(list) = &self.slots.list {
            list.visible(true).margin_edge(Edge::Top, 1);
        }
        if let Some(details) = &self.slots.details {
            details.visible(false);
        }
        if let Some(hint_widget) = &self.slots.hint {
            hint_widget.set_text(hint).visible(true);
        }
    }

    pub(crate) fn confirm(&self, title: &str, body: &str, placeholder: &str, wrap: WrapMode) {
        self.message(title, body, Some(placeholder), None, wrap, self.theme.muted);
    }

    pub(crate) fn alert(&self, title: &str, body: &str, acknowledge: &str) {
        self.message(
            title,
            body,
            None,
            Some(acknowledge),
            WrapMode::Word,
            self.theme.muted,
        );
    }

    pub(crate) fn loading(&self, title: &str, body: &str) {
        self.message(title, body, None, None, WrapMode::Word, self.theme.muted);
    }

    pub(crate) fn empty(&self, title: &str, body: &str, dismiss: &str) {
        self.message(
            title,
            body,
            None,
            Some(dismiss),
            WrapMode::Word,
            self.theme.muted,
        );
    }

    pub(crate) fn error(&self, title: &str, body: &str, dismiss: &str) {
        self.message(
            title,
            body,
            None,
            Some(dismiss),
            WrapMode::Word,
            self.theme.error,
        );
    }

    fn message(
        &self,
        title: &str,
        body: &str,
        input_placeholder: Option<&str>,
        hint: Option<&str>,
        wrap: WrapMode,
        color: Color,
    ) {
        if let Some(header) = &self.slots.header {
            header.column();
        }
        if let Some(heading) = &self.slots.heading {
            heading.set_text(title).visible(true);
        }
        if let Some(input_row) = &self.slots.input_row {
            input_row.visible(input_placeholder.is_some());
        }
        if let Some(input) = &self.slots.input {
            input
                .set_value("")
                .placeholder(input_placeholder.unwrap_or_default());
        }
        if let Some(list) = &self.slots.list {
            list.visible(false);
        }
        if let Some(details) = &self.slots.details {
            details.wrap(wrap).fg(color).set_text(body).visible(true);
        }
        if let Some(hint_widget) = &self.slots.hint {
            hint_widget
                .set_text(hint.unwrap_or_default())
                .visible(hint.is_some());
        }
    }

    pub(crate) fn focus_target(&self) -> Option<AnyWidget> {
        let (input_row, input) = (self.slots.input_row.as_ref()?, self.slots.input.as_ref()?);
        (input_row.is_visible() && input.is_visible()).then(|| input.as_any())
    }

    /// Routes input submission as a neutral result to the owning interaction
    /// state machine. Hidden inputs remain inert.
    pub(crate) fn on_submit(&self, callback: impl Fn(&App, DialogResult) + 'static) -> bool {
        let Some(input) = &self.slots.input else {
            return false;
        };
        let callback = Rc::new(callback);
        input.on_submit(move |cx, value| {
            callback(cx.app(), DialogResult::Submitted(value.to_owned()));
        });
        true
    }

    pub(crate) fn place(
        &self,
        left: u16,
        top: u16,
        width: u16,
        height: u16,
        horizontal_inset: u16,
        vertical_inset: u16,
    ) {
        self.panel
            .position(Edge::Left, left)
            .position(Edge::Top, top)
            .width(width)
            .height(height);
        crate::RejenttDark::menu_insets(
            &self.panel,
            horizontal_inset.min(width.saturating_sub(1) / 2),
            vertical_inset.min(height.saturating_sub(1) / 2),
        );
    }
}

/// Typed state shared by searchable selects and composer-attached completion.
/// Rendering and activation stay with the caller; this owns filtering,
/// deterministic ranking, selection reconciliation, and wrapped navigation.
pub(crate) struct SelectState<T> {
    options: Vec<T>,
    visible: Vec<usize>,
    selected_index: usize,
    query: String,
}

impl<T> Default for SelectState<T> {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl<T> SelectState<T> {
    pub(crate) fn new(options: Vec<T>) -> Self {
        let visible = (0..options.len()).collect();
        Self {
            options,
            visible,
            selected_index: 0,
            query: String::new(),
        }
    }

    pub(crate) fn replace(&mut self, options: Vec<T>) {
        self.options = options;
        self.visible = (0..self.options.len()).collect();
        self.selected_index = 0;
        self.query.clear();
    }

    pub(crate) fn replace_preserving<K: PartialEq>(
        &mut self,
        options: Vec<T>,
        key: impl Fn(&T) -> K,
    ) {
        let selected = self.selected().map(&key);
        self.options = options;
        self.visible = (0..self.options.len()).collect();
        self.selected_index = selected
            .and_then(|selected| {
                self.visible
                    .iter()
                    .position(|&index| key(&self.options[index]) == selected)
            })
            .unwrap_or(0);
    }

    pub(crate) fn filter<K: PartialEq>(
        &mut self,
        query: &str,
        score: impl Fn(&T, &str) -> Option<u32>,
        key: impl Fn(&T) -> K,
    ) {
        let query = query.trim().to_lowercase();
        let previous = (self.query == query)
            .then(|| self.selected().map(&key))
            .flatten();
        self.query = query.clone();
        let mut ranked = self
            .options
            .iter()
            .enumerate()
            .filter_map(|(index, option)| score(option, &query).map(|score| (index, score)))
            .collect::<Vec<_>>();
        if !query.is_empty() {
            ranked.sort_by(|(left_index, left_score), (right_index, right_score)| {
                right_score
                    .cmp(left_score)
                    .then_with(|| left_index.cmp(right_index))
            });
        }
        self.visible = ranked.into_iter().map(|(index, _)| index).collect();
        self.selected_index = previous
            .and_then(|previous| {
                self.visible
                    .iter()
                    .position(|&index| key(&self.options[index]) == previous)
            })
            .unwrap_or(0);
    }

    pub(crate) fn options(&self) -> &[T] {
        &self.options
    }

    pub(crate) fn visible_indices(&self) -> &[usize] {
        &self.visible
    }

    #[cfg(test)]
    pub(crate) fn visible_values(&self) -> impl Iterator<Item = &T> {
        self.visible
            .iter()
            .filter_map(|&index| self.options.get(index))
    }

    pub(crate) fn selected_index(&self) -> usize {
        self.selected_index
    }

    pub(crate) fn selected(&self) -> Option<&T> {
        self.selected_at(self.selected_index)
    }

    pub(crate) fn selected_at(&self, index: usize) -> Option<&T> {
        self.visible
            .get(index)
            .and_then(|&option_index| self.options.get(option_index))
    }

    pub(crate) fn select(&mut self, index: usize) -> bool {
        if index >= self.visible.len() {
            return false;
        }
        self.selected_index = index;
        true
    }

    pub(crate) fn select_key<K: PartialEq>(&mut self, wanted: &K, key: impl Fn(&T) -> K) -> bool {
        let Some(index) = self
            .visible
            .iter()
            .position(|&index| key(&self.options[index]) == *wanted)
        else {
            return false;
        };
        self.selected_index = index;
        true
    }

    pub(crate) fn move_selection(&mut self, down: bool) -> bool {
        if self.visible.is_empty() {
            return false;
        }
        self.selected_index = if down {
            (self.selected_index + 1) % self.visible.len()
        } else {
            (self.selected_index + self.visible.len() - 1) % self.visible.len()
        };
        true
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.visible.is_empty()
    }
}

fn is_descendant(widget: &AnyWidget, ancestor: &impl Widget) -> bool {
    std::iter::successors(Some(widget.clone()), |widget| widget.parent())
        .any(|widget| widget.is(ancestor))
}

fn focus_step(inner: &Inner, forward: bool) {
    let Some((surface, focus_order)) = inner
        .entries
        .borrow()
        .last()
        .map(|entry| (entry.surface.clone(), entry.focus_order.clone()))
    else {
        return;
    };
    let focus_order = focus_order
        .into_iter()
        .filter(|focus| focus.is_shown() && is_descendant(focus, &surface))
        .collect::<Vec<_>>();
    if focus_order.is_empty() {
        inner.app.blur();
        return;
    }
    let current = inner.app.focused().and_then(|focused| {
        focus_order
            .iter()
            .position(|candidate| candidate.id() == focused.id())
    });
    let next = match (current, forward) {
        (None, true) => 0,
        (None, false) => focus_order.len() - 1,
        (Some(index), true) => (index + 1) % focus_order.len(),
        (Some(index), false) => (index + focus_order.len() - 1) % focus_order.len(),
    };
    focus_order[next].focus();
}

fn layout(inner: &Inner, width: u32, height: u32) {
    inner.root.width(width).height(height);
    inner.backdrop.width(width).height(height);
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentui::testing::TestApp;
    use std::cell::Cell;
    use std::rc::Rc;

    #[test]
    fn searchable_selection_ranks_matches_and_preserves_a_still_visible_choice() {
        let mut select = SelectState::new(vec![
            "Alpha".to_owned(),
            "Beta".to_owned(),
            "Alphabet".to_owned(),
            "xalp".to_owned(),
        ]);
        let score = |value: &String, query: &str| {
            let folded = value.to_ascii_lowercase();
            if folded.starts_with(query) {
                Some(800)
            } else if folded.contains(query) {
                Some(600)
            } else {
                None
            }
        };
        select.filter("alp", score, Clone::clone);

        assert_eq!(
            select.visible_values().collect::<Vec<_>>(),
            ["Alpha", "Alphabet", "xalp"]
        );
        assert!(select.select_key(&"xalp".to_owned(), Clone::clone));
        select.filter("alp", score, Clone::clone);
        assert_eq!(select.selected(), Some(&"xalp".to_owned()));

        select.filter("beta", score, Clone::clone);
        assert_eq!(select.visible_values().collect::<Vec<_>>(), ["Beta"]);
        assert_eq!(select.selected(), Some(&"Beta".to_owned()));

        select.filter("missing", score, Clone::clone);
        assert!(select.is_empty());
        assert_eq!(select.selected(), None);
        assert!(!select.move_selection(true));
    }

    #[test]
    fn dialog_frame_can_compose_an_alert_without_search_or_list_slots() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let heading = Text::new(&app, "");
        let details = Text::new(&app, "").grow(1.0);
        let frame = DialogFrame::new(
            &app,
            DialogSlots::default().heading(heading).details(details),
            std::iter::empty(),
        );
        frame.alert(
            "Connection information",
            "Provider settings are unavailable.",
            "Enter / Esc to close",
        );
        frame.place(8, 3, 44, 8, 1, 1);
        root.add(frame.view());
        frame.view().visible(true);

        let rendered = app.render().text();

        assert!(rendered.contains("Connection information"));
        assert!(rendered.contains("Provider settings are unavailable."));
        assert!(frame.focus_target().is_none());
    }

    #[test]
    fn dialog_frame_mounts_optional_slots_separate_from_its_header() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let header = View::new(&app).row();
        let heading = Text::new(&app, "");
        let input = Input::new(&app);
        let input_row = View::new(&app).row().child(&input);
        let details = Text::new(&app, "").grow(1.0);
        let frame = DialogFrame::new(
            &app,
            DialogSlots::default()
                .header(header)
                .heading(heading.clone())
                .input_row(input_row.clone())
                .input(input.clone())
                .details(details),
            std::iter::empty(),
        );
        frame.prompt(
            "Endpoint",
            "Enter a provider endpoint.",
            "https://example.invalid",
        );
        frame.place(8, 3, 44, 8, 1, 1);
        root.add(frame.view());
        frame.view().visible(true);

        let rendered = app.render().text();

        assert!(rendered.contains("Endpoint"));
        assert!(rendered.contains("Enter a provider endpoint."));
        assert!(input_row.is_shown());
        assert!(frame.focus_target().is_some());
    }

    #[test]
    fn prompt_submission_uses_the_neutral_dialog_result_contract() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let heading = Text::new(&app, "");
        let input = Input::new(&app);
        let input_row = View::new(&app).row().child(&input);
        let frame = DialogFrame::new(
            &app,
            DialogSlots::default()
                .heading(heading)
                .input_row(input_row)
                .input(input.clone()),
            std::iter::empty(),
        );
        frame.prompt(
            "Endpoint",
            "Enter a provider endpoint.",
            "https://example.invalid",
        );
        frame.place(8, 3, 44, 8, 1, 1);
        root.add(frame.view());
        frame.view().visible(true);
        let result = Rc::new(RefCell::new(None));
        let observed = result.clone();
        assert!(frame.on_submit(move |_app, value| *observed.borrow_mut() = Some(value)));
        app.render();
        input.focus();
        input.set_value("https://provider.example");
        app.press("enter");

        assert_eq!(
            *result.borrow(),
            Some(DialogResult::Submitted(
                "https://provider.example".to_owned()
            ))
        );
    }

    #[test]
    fn host_reports_cancel_and_backdrop_dismiss_as_neutral_results() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let host = DialogHost::new(&app, &root);
        let observed = Rc::new(RefCell::new(Vec::new()));
        let result = observed.clone();
        host.on_result(move |_app, value| result.borrow_mut().push(value));
        let surface = View::new(&app)
            .absolute()
            .position(Edge::Left, 15)
            .position(Edge::Top, 4)
            .width(28)
            .height(5);
        assert!(host.push("dialog", &surface, None));
        app.render();
        app.press("esc");
        assert!(host.is_open());
        app.render();
        app.click(0, 0);

        assert_eq!(
            *observed.borrow(),
            vec![DialogResult::Cancelled, DialogResult::Dismissed]
        );
    }

    fn render_sample(modal: bool) -> std::time::Duration {
        let app = TestApp::new(80, 24);
        let root = View::new(&app);
        app.root().add(&root);
        let label = Text::new(&app, "frame 0");
        if modal {
            let host = DialogHost::new(&app, &root);
            let surface = View::new(&app)
                .absolute()
                .position(Edge::Left, 10)
                .position(Edge::Top, 4)
                .width(60)
                .height(12)
                .bg(Color::hex(0x232323))
                .child(&label);
            assert!(host.push("measure", &surface, None));
        } else {
            root.add(&label);
        }
        app.set_verify(false);
        app.render();
        for frame in 0..20 {
            label.set_text(format!("frame {frame}"));
            app.present().expect("warm native render");
        }
        let start = std::time::Instant::now();
        for frame in 20..220 {
            label.set_text(format!("frame {frame}"));
            app.present().expect("measured native render");
        }
        start.elapsed()
    }

    #[test]
    fn native_modal_render_cost_is_measured_without_a_timing_gate() {
        let mut baseline_ns: Vec<_> = (0..5)
            .map(|_| render_sample(false).as_nanos() / 200)
            .collect();
        let mut modal_ns: Vec<_> = (0..5)
            .map(|_| render_sample(true).as_nanos() / 200)
            .collect();
        baseline_ns.sort_unstable();
        modal_ns.sort_unstable();
        let baseline_median = baseline_ns[2];
        let modal_median = modal_ns[2];
        eprintln!(
            "native-ui-render: 5x200 frames, baseline median/max={baseline_median}/{}, modal median/max={modal_median}/{}, median delta={} ns/frame",
            baseline_ns[4],
            modal_ns[4],
            modal_median.saturating_sub(baseline_median)
        );
        assert!(baseline_ns.iter().all(|sample| *sample > 0));
        assert!(modal_ns.iter().all(|sample| *sample > 0));
    }

    #[test]
    fn stacked_dialog_surfaces_restore_the_parent_and_original_focus() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app).column();
        app.root().add(&root);
        let composer = Input::new(&app).placeholder("composer");
        root.add(&composer);
        let host = DialogHost::new(&app, &root);
        composer.focus();

        let first_input = Input::new(&app).placeholder("first search");
        let first = View::new(&app)
            .absolute()
            .position(Edge::Left, 5)
            .position(Edge::Top, 2)
            .width(28)
            .height(5)
            .bg(Color::hex(0x232323))
            .child(&Text::new(&app, "Command palette"))
            .child(&first_input);
        assert!(host.push("commands", &first, Some(first_input.as_any())));
        let first_frame = app.render().text();
        assert!(first_frame.contains("Command palette"));
        assert!(first_input.is_focused());
        let idle = app.idle(std::time::Duration::from_secs(30));
        assert_eq!((idle.frames, idle.wakeups), (0, 0));

        let second_input = Input::new(&app).placeholder("provider search");
        let second = View::new(&app)
            .absolute()
            .position(Edge::Left, 8)
            .position(Edge::Top, 3)
            .width(28)
            .height(5)
            .bg(Color::hex(0x232323))
            .child(&Text::new(&app, "Provider picker"))
            .child(&second_input);
        assert!(host.push("providers", &second, Some(second_input.as_any())));
        let second_frame = app.render().text();
        assert!(second_frame.contains("Provider picker"));
        assert!(!second_frame.contains("Command palette"));
        assert!(second_input.is_focused());
        assert_eq!(host.len(), 2);
        let idle = app.idle(std::time::Duration::from_secs(30));
        assert_eq!((idle.frames, idle.wakeups), (0, 0));

        app.resize(40, 12);
        app.render();
        assert_eq!(host.0.root.rect().width, 40.0);
        assert_eq!(host.0.root.rect().height, 12.0);
        assert_eq!(host.0.backdrop.rect().width, 40.0);
        assert_eq!(host.0.backdrop.rect().height, 12.0);

        app.click(39, 11);
        assert_eq!(host.len(), 1);
        assert!(first_input.is_focused());
        let restored_frame = app.render().text();
        assert!(restored_frame.contains("Command palette"));
        assert!(!restored_frame.contains("Provider picker"));

        assert_eq!(host.pop(), Some("commands"));
        assert!(composer.is_focused());
        assert!(!host.is_open());
        assert_eq!(app.render().text().trim(), "composer");
    }

    #[test]
    fn clicking_the_backdrop_notifies_the_owner_without_consuming_the_dialog() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let host = DialogHost::new(&app, &root);
        let dismissed = Rc::new(Cell::new(0));
        let observed = dismissed.clone();
        host.on_result(move |_, result| {
            if result == DialogResult::Dismissed {
                observed.set(observed.get() + 1);
            }
        });
        let surface = View::new(&app)
            .absolute()
            .position(Edge::Left, 15)
            .position(Edge::Top, 4)
            .width(28)
            .height(5)
            .bg(Color::hex(0x232323))
            .child(&Text::new(&app, "Open dialog"));
        assert!(host.push("dialog", &surface, None));

        app.render();
        app.click(0, 0);

        assert_eq!(dismissed.get(), 1);
        assert_eq!(host.pop(), Some("dialog"));
    }

    #[test]
    fn clicking_the_backdrop_without_an_owner_closes_the_top_surface() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let host = DialogHost::new(&app, &root);
        let surface = View::new(&app)
            .absolute()
            .position(Edge::Left, 15)
            .position(Edge::Top, 4)
            .width(28)
            .height(5)
            .bg(Color::hex(0x232323))
            .child(&Text::new(&app, "dismissible dialog"));
        assert!(host.push("dialog", &surface, None));

        app.render();
        app.click(0, 0);

        assert!(!host.is_open());
        assert!(!app.render().text().contains("dismissible dialog"));
    }

    #[test]
    fn escape_delegates_to_the_owner_without_discarding_nested_state() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let host = DialogHost::new(&app, &root);
        let escaped = Rc::new(RefCell::new(Vec::new()));
        let observed = escaped.clone();
        host.on_result(move |_, result| observed.borrow_mut().push(result));
        let surface = View::new(&app)
            .absolute()
            .position(Edge::Left, 15)
            .position(Edge::Top, 4)
            .width(28)
            .height(5);
        assert!(host.push("nested", &surface, None));

        app.press("esc");

        assert_eq!(*escaped.borrow(), vec![DialogResult::Cancelled]);
        assert!(host.is_open());
    }

    #[test]
    fn escape_pops_the_top_surface_when_no_owner_handles_it() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let host = DialogHost::new(&app, &root);
        let surface = View::new(&app)
            .absolute()
            .position(Edge::Left, 15)
            .position(Edge::Top, 4)
            .width(28)
            .height(5);
        assert!(host.push("dismissible", &surface, None));

        app.press("esc");

        assert!(!host.is_open());
    }

    #[test]
    fn non_left_backdrop_buttons_do_not_dismiss_the_dialog() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let host = DialogHost::new(&app, &root);
        let surface = View::new(&app)
            .absolute()
            .position(Edge::Left, 15)
            .position(Edge::Top, 4)
            .width(28)
            .height(5)
            .bg(Color::hex(0x232323))
            .child(&Text::new(&app, "open dialog"));
        assert!(host.push("dialog", &surface, None));
        app.render();

        for button in [MouseButton::Right, MouseButton::Middle] {
            app.mouse(MouseEventKind::Down(button), 0, 0);
            app.mouse(MouseEventKind::Up(button), 0, 0);
            assert!(host.is_open());
        }

        assert!(app.render().text().contains("open dialog"));
    }

    #[test]
    fn backdrop_dismissal_requires_a_matching_outside_left_click() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let host = DialogHost::new(&app, &root);
        let surface = View::new(&app)
            .absolute()
            .position(Edge::Left, 15)
            .position(Edge::Top, 4)
            .width(28)
            .height(5)
            .bg(Color::hex(0x232323))
            .child(&Text::new(&app, "open dialog"));
        assert!(host.push("dialog", &surface, None));
        app.render();

        app.mouse(MouseEventKind::Up(MouseButton::Left), 0, 0);
        app.mouse(MouseEventKind::Down(MouseButton::Left), 16, 5);
        app.mouse(MouseEventKind::Up(MouseButton::Left), 0, 0);
        app.mouse(MouseEventKind::Down(MouseButton::Left), 0, 0);
        app.mouse(MouseEventKind::Up(MouseButton::Left), 16, 5);
        assert!(host.is_open());

        app.click(0, 0);

        assert!(!host.is_open());
    }

    #[test]
    fn tab_navigation_cannot_move_focus_from_a_modal_to_the_background() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app).column();
        app.root().add(&root);
        let background = Input::new(&app).placeholder("composer");
        root.add(&background);
        let host = DialogHost::new(&app, &root);
        let dialog_input = Input::new(&app).placeholder("dialog search");
        let surface = View::new(&app)
            .absolute()
            .position(Edge::Left, 10)
            .position(Edge::Top, 3)
            .width(32)
            .height(5)
            .child(&dialog_input);
        background.focus();
        assert!(host.push("search", &surface, Some(dialog_input.as_any())));

        app.press("tab");
        app.paste("inside");

        assert!(dialog_input.is_focused());
        assert_eq!(dialog_input.value(), "inside");
        assert_eq!(background.value(), "");
    }

    #[test]
    fn tab_order_cycles_only_through_focusable_widgets_in_the_top_surface() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app).column();
        app.root().add(&root);
        let background = Input::new(&app).placeholder("composer");
        root.add(&background);
        let first = Input::new(&app).placeholder("name");
        let second = Input::new(&app).placeholder("value");
        let surface = View::new(&app)
            .absolute()
            .position(Edge::Left, 10)
            .position(Edge::Top, 3)
            .width(32)
            .height(7)
            .child(&first)
            .child(&second);
        let host = DialogHost::new(&app, &root);

        assert!(host.push_with_focus_order(
            "form",
            &surface,
            [first.as_any(), second.as_any(), background.as_any()],
        ));
        app.press("tab");
        assert!(second.is_focused());
        app.press("tab");
        assert!(first.is_focused());
        app.press("shift+tab");

        assert!(second.is_focused());
        assert!(!background.is_focused());
    }

    #[test]
    fn stale_text_selection_does_not_block_backdrop_dismissal() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let transcript = Text::new(&app, "selected transcript text");
        root.add(&transcript);
        app.render();
        let rect = transcript.rect();
        let x = rect.screen_x as u16;
        let y = rect.screen_y as u16;
        app.drag((x, y), (x + 7, y));
        assert!(app.selected_text().is_some_and(|text| !text.is_empty()));

        let host = DialogHost::new(&app, &root);
        let surface = View::new(&app)
            .absolute()
            .position(Edge::Left, 15)
            .position(Edge::Top, 4)
            .width(28)
            .height(5)
            .bg(Color::hex(0x232323))
            .child(&Text::new(&app, "dismissible dialog"));
        assert!(host.push("dialog", &surface, None));
        app.render();

        app.click(0, 0);

        assert!(!host.is_open());
        assert!(app.selected_text().is_none());
    }

    #[test]
    fn escape_clears_selected_text_before_dismissing_the_dialog() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let transcript = Text::new(&app, "selected transcript text");
        root.add(&transcript);
        app.render();
        let rect = transcript.rect();
        app.drag(
            (rect.screen_x as u16, rect.screen_y as u16),
            (rect.screen_x as u16 + 7, rect.screen_y as u16),
        );
        assert!(app.selected_text().is_some_and(|text| !text.is_empty()));

        let host = DialogHost::new(&app, &root);
        let surface = View::new(&app)
            .absolute()
            .position(Edge::Left, 15)
            .position(Edge::Top, 4)
            .width(28)
            .height(5)
            .child(&Text::new(&app, "dialog"));
        assert!(host.push("dialog", &surface, None));

        app.press("esc");

        assert!(host.is_open());
        assert!(app.selected_text().is_none());

        app.press("esc");

        assert!(!host.is_open());
    }

    #[test]
    fn clearing_the_dialog_stack_removes_every_surface_and_restores_opening_focus() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let composer = Input::new(&app).placeholder("composer");
        root.add(&composer);
        let host = DialogHost::new(&app, &root);
        composer.focus();
        let parent = View::new(&app)
            .absolute()
            .position(Edge::Left, 5)
            .position(Edge::Top, 2)
            .width(28)
            .height(5)
            .child(&Text::new(&app, "parent dialog"));
        assert!(host.push("parent", &parent, None));
        let child = View::new(&app)
            .absolute()
            .position(Edge::Left, 8)
            .position(Edge::Top, 3)
            .width(28)
            .height(5)
            .child(&Text::new(&app, "child dialog"));
        assert!(host.push("child", &child, None));
        assert_eq!(host.len(), 2);

        assert!(host.clear());

        assert!(!host.is_open());
        assert!(composer.is_focused());
        let frame = app.render().text();
        assert!(!frame.contains("parent dialog"));
        assert!(!frame.contains("child dialog"));
    }

    #[test]
    fn dropping_the_host_removes_overlays_and_restores_focus() {
        let app = TestApp::new(60, 18);
        let root = View::new(&app);
        app.root().add(&root);
        let composer = Input::new(&app).placeholder("composer");
        root.add(&composer);
        composer.focus();
        let dialog_input = Input::new(&app).placeholder("search");
        let surface = View::new(&app)
            .absolute()
            .position(Edge::Left, 10)
            .position(Edge::Top, 4)
            .width(30)
            .height(5)
            .child(&Text::new(&app, "temporary dialog"))
            .child(&dialog_input);
        let host = DialogHost::new(&app, &root);
        let resize_handler = host
            .0
            .resize_handler
            .get()
            .expect("registered host resize handler");
        assert!(host.push("temporary", &surface, Some(dialog_input.as_any())));
        app.render();

        drop(host);

        assert!(composer.is_focused());
        assert!(!app.render().text().contains("temporary dialog"));
        assert!(!app.remove_handler(resize_handler));
    }
}
