//! Shared native command palette and dialog browser. Account and request
//! authority remain in the shared CLI host, not the presentation layer.

use crate::Shell;
use opentui::prelude::*;
use rejentt::cli::{
    configured_session_model_groups_for_current_user, PendingCatalogProfile, TuiApprovalMode,
    TuiGranularApprovals, TuiNetworkScope, TuiReasoning, TuiSandboxScope, TuiWorkMode,
};
use rejentt::frontend::{
    configured_models::SessionModelGroup,
    provider_directory::{
        browse,
        connection_presets::{catalog_endpoint, cloud_endpoint_hint, unavailable_reason},
        ProviderDirectoryEntry,
    },
    session_model::SessionModelRoute,
};
use std::cell::RefCell;
use std::rc::{Rc, Weak};

// Width classes and terminal-relative geometry follow the pinned dialog
// reference. All current dialogs use Medium; wider pages can opt in later.
const DIALOG_WIDTHS: [u16; 3] = [60, 88, 116];
const DIALOG_WIDTH: u16 = DIALOG_WIDTHS[0];
const DIALOG_INSET: u16 = 3;
const FULL_NOTICE_ROWS: u16 = 6;
const FULL_NOTICE: &str = "Danger Full Access: no sandbox.\nHost files, env and network.\nOutput may reach the active provider.\nEnds when permission or model\nchanges, or this session closes.";

fn menu_hints_fit(cols: u16, rows: u16) -> bool {
    cols >= 25 && rows >= 10
}

fn full_notice_fits(cols: u16, rows: u16) -> bool {
    cols >= 44 && rows >= 16
}

#[derive(Debug, PartialEq, Eq)]
struct DialogGeometry {
    left: u16,
    top: u16,
    width: u16,
    height: u16,
    list_rows: u16,
    tight: bool,
}

fn dialog_width(preferred: u16, cols: u16) -> u16 {
    preferred.min(cols.saturating_sub(2)).max(1)
}

#[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
fn qualified_network_preview_fits(preview: &str, cols: u16, rows: u16) -> bool {
    let width = dialog_width(DIALOG_WIDTH, cols);
    let inset = DIALOG_INSET.min(width.saturating_sub(1) / 2);
    let inner = usize::from(width.saturating_sub(2 + 2 * inset));
    let height = rows.saturating_sub(2).clamp(1, 16);
    // Border and vertical insets occupy four rows; heading and input two.
    // No wrapping is needed for these exact ASCII lines, including UUIDs.
    cols >= 60
        && rows >= 18
        && preview.lines().count() + 6 <= usize::from(height)
        && preview.lines().all(|line| line.len() <= inner)
}

// The native widget wraps on words. Count non-ASCII scalars conservatively
// here to reserve room without expanding a short notice into an empty panel.
fn wrapped_info_rows(text: &str, columns: u16) -> u16 {
    let columns = usize::from(columns.max(1));
    let mut rows = 0_u16;
    for line in text.split('\n') {
        rows = rows.saturating_add(1);
        let mut used = 0;
        for word in line.split_whitespace() {
            let cells: usize = word.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum();
            let gap = usize::from(used != 0);
            if used + gap + cells <= columns {
                used += gap + cells;
            } else {
                if used != 0 {
                    rows = rows.saturating_add(1);
                }
                rows = rows.saturating_add(
                    u16::try_from(cells.saturating_sub(1) / columns).unwrap_or(u16::MAX),
                );
                used = (cells.saturating_sub(1) % columns) + 1;
            }
        }
    }
    rows
}

fn list_geometry(
    cols: u16,
    rows: u16,
    preferred: u16,
    content_rows: u16,
    has_heading: bool,
) -> DialogGeometry {
    let width = dialog_width(preferred, cols);
    // Prefer the normal quarter-screen gap. Raise the panel before dropping
    // its vertical padding on short terminals.
    let normal_chrome = 4 + u16::from(has_heading);
    let limit = (rows / 2).saturating_sub(6).max(1);
    let requested = content_rows.max(1).min(limit);
    let tight = rows < normal_chrome.saturating_add(requested);
    let chrome = if tight {
        1 + u16::from(has_heading)
    } else {
        normal_chrome
    };
    let top = (rows / 4).min(rows.saturating_sub(chrome.saturating_add(requested)));
    let available = rows.saturating_sub(top).max(1);
    let list_rows = content_rows
        .max(1)
        .min(limit)
        .min(available.saturating_sub(chrome));
    DialogGeometry {
        left: cols.saturating_sub(width) / 2,
        top,
        width,
        height: chrome.saturating_add(list_rows).min(available),
        list_rows,
        tight,
    }
}

fn browse_geometry(heading: &Text, browser: &Browser, cols: u16, rows: u16) -> DialogGeometry {
    let content_rows = browser.items.last().map_or(1, |item| {
        u16::try_from(item.line.saturating_add(1)).unwrap_or(u16::MAX)
    });
    let reserve = u16::from(menu_hints_fit(cols, rows))
        + if browser.show_full_notice(cols, rows) {
            FULL_NOTICE_ROWS
        } else {
            0
        };
    let mut geometry = list_geometry(cols, rows, DIALOG_WIDTH, content_rows, heading.is_visible());
    geometry.height = geometry.height.saturating_add(reserve).min(rows);
    geometry.top = geometry.top.min(rows.saturating_sub(geometry.height));
    geometry
}

struct BrowseLayout {
    panel: View,
    heading: Text,
    list: ScrollBox,
    full_notice: Text,
}

impl BrowseLayout {
    fn refresh(&self, browser: &Browser, cols: u16, rows: u16) {
        let geometry = browse_geometry(&self.heading, browser, cols, rows);
        self.full_notice
            .visible(browser.show_full_notice(cols, rows));
        self.panel
            .position(Edge::Left, geometry.left)
            .position(Edge::Top, geometry.top)
            .width(geometry.width)
            .height(geometry.height);
        crate::RejenttDark::menu_insets(
            &self.panel,
            DIALOG_INSET.min(geometry.width.saturating_sub(1) / 2),
            u16::from(!geometry.tight),
        );
        self.list
            .height(geometry.list_rows)
            .margin_edge(Edge::Top, u16::from(!geometry.tight))
            .grow(0.0);
    }
}

/// How Enter handles a follow-up while an invocation is active.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum FollowUpBehavior {
    Steering,
    #[default]
    Queue,
}

impl FollowUpBehavior {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Steering => "Steering",
            Self::Queue => "Queue",
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct FollowUpCapabilities {
    pub(crate) steering: bool,
    pub(crate) queue: bool,
}

impl FollowUpCapabilities {
    fn supports(self, behavior: FollowUpBehavior) -> bool {
        match behavior {
            FollowUpBehavior::Steering => self.steering,
            FollowUpBehavior::Queue => self.queue,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Command {
    Connect,
    Models,
    Settings,
    Mode,
    Reasoning,
    Permissions,
    Sandbox,
    Network,
    Background,
}

impl Command {
    const ALL: [Self; 9] = [
        Self::Connect,
        Self::Models,
        Self::Settings,
        Self::Mode,
        Self::Reasoning,
        Self::Permissions,
        Self::Sandbox,
        Self::Network,
        Self::Background,
    ];

    pub(crate) fn slash(self) -> &'static str {
        match self {
            Self::Connect => "/connect",
            Self::Models => "/models",
            Self::Mode => "/mode",
            Self::Reasoning => "/reasoning",
            Self::Permissions => "/permissions",
            Self::Sandbox => "/sandbox",
            Self::Network => "/network",
            Self::Background => "/background",
            Self::Settings => "/settings",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Connect => "Connect provider",
            Self::Models => "Switch model",
            Self::Mode => "Mode",
            Self::Reasoning => "Reasoning",
            Self::Permissions => "Permissions",
            Self::Sandbox => "Sandbox",
            Self::Network => "Network",
            Self::Background => "Background processes",
            Self::Settings => "Open settings",
        }
    }

    fn allowed(self, busy: bool) -> bool {
        !busy || self == Self::Settings
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        if !text.starts_with('/') {
            return None;
        }
        let text = text.trim_end();
        Self::ALL.into_iter().find(|command| {
            command.slash() == text || (*command == Self::Models && text == "/model")
        })
    }
}

fn command_rows(busy: bool, slash: bool) -> Vec<Row> {
    let order = if slash {
        Command::ALL
    } else {
        [
            Command::Models,
            Command::Connect,
            Command::Settings,
            Command::Mode,
            Command::Reasoning,
            Command::Permissions,
            Command::Sandbox,
            Command::Network,
            Command::Background,
        ]
    };
    order
        .into_iter()
        .filter(|command| command.allowed(busy))
        .map(|command| Row {
            label: if slash {
                command.slash()
            } else {
                command.title()
            }
            .into(),
            description: if slash {
                command.title()
            } else {
                match command {
                    Command::Connect => "Configure a connection",
                    Command::Models => "Choose a model",
                    Command::Mode => "Switch between Plan and Build",
                    Command::Reasoning => "Choose model reasoning",
                    Command::Permissions => "Choose approval policy",
                    Command::Sandbox => "Choose sandbox scope",
                    Command::Network => "Choose network access",
                    Command::Background => "List and close retained processes",
                    Command::Settings => "Choose follow-up behavior",
                }
            }
            .into(),
            category: if slash {
                ""
            } else if matches!(
                command,
                Command::Connect | Command::Models | Command::Settings
            ) {
                "Suggested"
            } else {
                "Session"
            }
            .into(),
            target: Target::Command(command),
        })
        .collect()
}

/// Only a whole, single slash token triggers completion, not paths or prose.
pub(crate) fn slash_query(draft: &str) -> Option<&str> {
    let query = draft.strip_prefix('/')?;
    query
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        .then_some(query)
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Target {
    Provider(String),
    Model(SessionModelRoute),
    Connect,
    Command(Command),
    FollowUpSettings,
    FollowUp(FollowUpBehavior),
    WorkMode(TuiWorkMode),
    Reasoning(TuiReasoning),
    ApprovalMode(TuiApprovalMode),
    SandboxScope(TuiSandboxScope),
    NetworkScope(TuiNetworkScope),
    CloseBackground(i32),
    #[cfg(windows)]
    PreviewScroll(bool),
}

#[derive(Clone)]
struct Row {
    label: String,
    description: String,
    category: String,
    target: Target,
}

impl Row {
    fn selection_explanation(&self) -> &str {
        match &self.target {
            Target::Command(Command::Models) => "Choose a configured model.",
            Target::Command(Command::Connect) => "Check provider setup options.",
            Target::Command(Command::Settings) => "Open session preferences.",
            Target::Command(Command::Mode) => "Switch between Build and Plan.",
            Target::Command(Command::Reasoning) => "See model-supported reasoning.",
            Target::Command(Command::Permissions) => "Choose an approval policy.",
            Target::Command(Command::Sandbox) => "Choose the sandbox scope.",
            Target::Command(Command::Network) => "Choose the network policy.",
            Target::Command(Command::Background) => "Inspect and close live session processes.",
            Target::CloseBackground(_) => &self.description,
            Target::Connect => "Find a provider to connect.",
            Target::FollowUpSettings => "Set how follow-up input is handled.",
            Target::FollowUp(_) => &self.description,
            Target::WorkMode(TuiWorkMode::Build) => "Use your Build permission.",
            Target::WorkMode(TuiWorkMode::Plan) => "Plan without editing files.",
            Target::ApprovalMode(TuiApprovalMode::Untrusted) => {
                "Ask before effects in an untrusted project."
            }
            Target::ApprovalMode(TuiApprovalMode::OnRequest) => {
                "Ask before commands in restricted filesystem sandboxes."
            }
            Target::ApprovalMode(TuiApprovalMode::Granular) => {
                "Use the granular approval categories."
            }
            Target::ApprovalMode(TuiApprovalMode::GranularCategories(_)) => {
                "Configure which granular approval categories can prompt."
            }
            Target::ApprovalMode(TuiApprovalMode::Never) => {
                "Never prompt; the sandbox still applies."
            }
            Target::SandboxScope(TuiSandboxScope::DangerFullAccess) => {
                "Run without a sandbox after explicitly selecting this scope."
            }
            Target::SandboxScope(TuiSandboxScope::ReadOnly) => "Read files without changes.",
            Target::SandboxScope(TuiSandboxScope::Workspace) => {
                "Write inside the workspace sandbox."
            }
            Target::SandboxScope(TuiSandboxScope::ExternalSandbox) => {
                "Use caller-enforced outer sandbox; Rejentt does not verify it."
            }
            Target::NetworkScope(TuiNetworkScope::Default) => {
                "Use the default network policy for the selected sandbox scope."
            }
            Target::NetworkScope(TuiNetworkScope::Restricted) => {
                "Restrict network access; unavailable in Danger Full Access."
            }
            Target::NetworkScope(TuiNetworkScope::Enabled) => {
                "Allow network access through the selected sandbox policy."
            }
            Target::Reasoning(TuiReasoning::Default) => "Use the model default.",
            Target::Reasoning(TuiReasoning::Off) => "Disable model reasoning.",
            Target::Reasoning(TuiReasoning::Thinking) => "Enable model reasoning.",
            #[cfg(windows)]
            Target::PreviewScroll(_) => &self.description,
            Target::Provider(_) | Target::Model(_) => &self.description,
        }
    }
}

struct RowWidgets {
    line: usize,
    container: View,
    label: Text,
    detail: Text,
    is_setting_value: bool,
}

type Activation = Rc<dyn Fn(&App)>;

#[derive(Default)]
struct Browser {
    rows: Vec<Row>,
    matches: Vec<usize>,
    items: Vec<RowWidgets>,
    selected_index: usize,
    selected_target: Option<Target>,
    query: String,
    generation: u64,
    on_activate: Option<Activation>,
    full_disclosure: bool,
    browse_layout: Weak<BrowseLayout>,
    full_fit: bool,
    slash_popup: bool,
}

impl Browser {
    fn show_full_notice(&self, cols: u16, rows: u16) -> bool {
        self.full_disclosure
            && self.selected_target == Some(Target::SandboxScope(TuiSandboxScope::DangerFullAccess))
            && full_notice_fits(cols, rows)
    }

    fn refresh_browse_layout(&self, app: &App) {
        if let Some(layout) = self.browse_layout.upgrade() {
            if layout.panel.is_visible() && layout.list.is_visible() {
                let (cols, rows) = app.size();
                layout.refresh(self, cols, rows);
            }
        }
    }

    // Render real category headings separately from selectable rows. Use
    // OpenTUI's retained widgets, layout, mouse dispatch and scroll clipping.
    fn filter(state: &Rc<RefCell<Self>>, app: &App, query: &str, list: &ScrollBox, content: &View) {
        let needle = query.trim().to_ascii_lowercase();
        let mut browser = state.borrow_mut();
        let previous = if browser.query == needle {
            browser.selected_target.clone()
        } else {
            None
        };
        browser.query = needle.clone();
        browser.generation = browser.generation.wrapping_add(1);
        let generation = browser.generation;
        browser.full_fit = full_notice_fits(app.size().0, app.size().1);
        let full_fit = browser.full_fit;
        let mut ranked: Vec<_> = browser
            .rows
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                full_fit || row.target != Target::SandboxScope(TuiSandboxScope::DangerFullAccess)
            })
            .filter_map(|(index, row)| row_score(row, &needle).map(|score| (index, score)))
            .collect();
        if !needle.is_empty() {
            ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        }
        browser.matches = ranked.into_iter().map(|(index, _)| index).collect();
        let selected = previous
            .and_then(|target| {
                browser
                    .matches
                    .iter()
                    .position(|&index| browser.rows[index].target == target)
            })
            .unwrap_or(0);
        browser.items.clear();
        browser.selected_index = 0;
        browser.selected_target = None;
        content.clear();
        let theme = app.theme();
        let mut previous = String::new();
        let mut line = 0;
        let matches = browser.matches.clone();
        for (index, row_index) in matches.into_iter().enumerate() {
            let row = &browser.rows[row_index];
            if needle.is_empty() && row.category != previous {
                if !row.category.is_empty() {
                    if line != 0 {
                        content.add(&Text::new(app, "").height(1).shrink(0.0));
                        line += 1;
                    }
                    content.add(
                        &Text::new(app, row.category.clone())
                            .fg(theme.muted)
                            .bold()
                            .height(1)
                            .shrink(0.0)
                            .truncate(true),
                    );
                    line += 1;
                }
                previous = row.category.clone();
            }
            let slash = browser.slash_popup;
            let setting = row.target == Target::FollowUpSettings;
            let label = Text::new(app, row.label.clone())
                .min_width(0)
                .max_width(Length::percent(100.0))
                .grow(if slash { 1.0 } else { 0.0 })
                .shrink(if slash { 1.0 } else { 0.0 })
                .truncate(true);
            let inline_detail = if slash || setting {
                row.description.as_str()
            } else {
                row.selection_explanation()
            };
            let detail = Text::new(app, inline_detail)
                .fg(crate::RejenttDark::SECONDARY)
                .min_width(0)
                .grow(if slash { 0.0 } else { 1.0 })
                .truncate(true);
            if slash {
                detail
                    .max_width(Length::percent(45.0))
                    .margin_edge(Edge::Right, 2);
            } else if setting {
                detail.align(Alignment::Right).margin_edge(Edge::Right, 2);
            }
            let item = View::new(app)
                .row()
                .height(1)
                .shrink(0.0)
                .width(Length::percent(100.0))
                .gap(1)
                .padding_edge(Edge::Left, 2)
                .child(&label)
                .child(&detail);
            let weak = Rc::downgrade(state);
            let scroll = list.clone();
            item.on_hover(move |cx, hovered| {
                if hovered {
                    if let Some(state) = weak.upgrade() {
                        if let Ok(mut browser) = state.try_borrow_mut() {
                            if browser.generation == generation {
                                browser.select(cx.app(), &scroll, index);
                            }
                        }
                    }
                }
            });
            let weak = Rc::downgrade(state);
            let scroll = list.clone();
            item.on_click(move |cx, _event| {
                cx.stop_propagation();
                let Some(state) = weak.upgrade() else {
                    return;
                };
                let activation = {
                    let mut browser = state.borrow_mut();
                    if browser.generation != generation {
                        return;
                    }
                    // Clicking directly on Danger Full Access first reveals the disclosure
                    // rather than activating an option still unseen.
                    let reveal_first = browser.selected(index)
                        == Some(Target::SandboxScope(TuiSandboxScope::DangerFullAccess))
                        && !browser.show_full_notice(cx.app().size().0, cx.app().size().1);
                    browser.select(cx.app(), &scroll, index);
                    (!reveal_first)
                        .then(|| browser.on_activate.clone())
                        .flatten()
                };
                if let Some(activate) = activation {
                    let weak = Rc::downgrade(&state);
                    cx.app().defer(move |cx| {
                        if weak.upgrade().is_some_and(|state| {
                            let browser = state.borrow();
                            browser.generation == generation && browser.selected_index == index
                        }) {
                            activate(cx.app());
                        }
                    });
                }
            });
            content.add(&item);
            browser.items.push(RowWidgets {
                line,
                container: item,
                label,
                detail,
                is_setting_value: setting,
            });
            line += 1;
        }
        if browser.items.is_empty() {
            let empty = if needle.is_empty() {
                "No items available"
            } else {
                "No results found"
            };
            content.add(&Text::new(app, empty).fg(theme.muted).height(1).shrink(0.0));
        }
        list.scroll_to(0.0, 0.0);
        browser.select(app, list, selected);
    }

    fn select(&mut self, app: &App, list: &ScrollBox, index: usize) {
        if index >= self.items.len() {
            self.refresh_browse_layout(app);
            return;
        }
        let theme = app.theme();
        self.selected_index = index;
        self.selected_target = self.selected(index);
        for (position, item) in self.items.iter().enumerate() {
            let active = position == index;
            let background = if active {
                crate::RejenttDark::MENU_HIGHLIGHT
            } else {
                theme.surface
            };
            let foreground = if active {
                theme.highlight_fg
            } else {
                theme.foreground
            };
            item.label.attributes(Attributes::NONE);
            item.detail.attributes(Attributes::NONE);
            item.container.bg(background);
            item.label.fg(foreground).bg(background);
            item.detail
                .visible(active || item.is_setting_value)
                .fg(if active && !item.is_setting_value {
                    crate::RejenttDark::MENU_ACTIVE_DESCRIPTION
                } else if active {
                    foreground
                } else {
                    crate::RejenttDark::SECONDARY
                })
                .bg(background);
        }
        self.refresh_browse_layout(app);
        self.keep_selection_visible(list);
    }

    fn keep_selection_visible(&self, list: &ScrollBox) {
        let Some(selected) = self.items.get(self.selected_index) else {
            return;
        };
        let (_, offset) = list.scroll_position();
        let height = f64::from(list.rect().height);
        if height < 1.0 {
            return;
        }
        let line = selected.line as f64;
        if line < offset {
            list.scroll_to(0.0, line);
        } else if line + 1.0 > offset + height {
            list.scroll_to(0.0, (line + 1.0 - height).max(0.0));
        }
    }

    fn selected_row(&self, index: usize) -> Option<&Row> {
        self.matches
            .get(index)
            .and_then(|&index| self.rows.get(index))
    }

    fn selected(&self, index: usize) -> Option<Target> {
        self.selected_row(index).map(|row| row.target.clone())
    }
}

// Rank title matches twice as strongly as category and supplemental text.
// This dependency-free scorer reproduces the ordering intent, not fuzzysort's
// exact numerical scores.
fn match_score(text: &str, needle: &str) -> Option<u32> {
    let folded = text.to_ascii_lowercase();
    if needle.is_empty() || folded == needle {
        return Some(1000);
    }
    if folded.starts_with(needle) {
        return Some(800);
    }
    if folded.contains(needle) {
        return Some(600);
    }
    let mut chars = folded.chars().enumerate();
    let mut previous = None;
    let mut gaps = 0usize;
    for wanted in needle.chars() {
        let (index, _) = chars.find(|&(_, ch)| ch == wanted)?;
        if let Some(previous) = previous {
            gaps = gaps.saturating_add(index - previous - 1);
        }
        previous = Some(index);
    }
    Some(400u32.saturating_sub(gaps.min(399) as u32))
}

fn row_score(row: &Row, needle: &str) -> Option<u32> {
    if needle.is_empty() {
        return Some(0);
    }
    let query = needle.strip_prefix('/').unwrap_or(needle);
    if let Target::Command(command) = &row.target {
        let alias = command.slash().trim_start_matches('/');
        // An exact command alias must beat words matched in another row's
        // description, even when the search field omits the leading slash.
        if query == alias {
            return Some(10_000);
        }
        if needle.starts_with('/') {
            if let Some(score) = match_score(alias, query) {
                return Some(2000 + score);
            }
            return match_score(command.title(), query)
                .or_else(|| match_score(&row.description, query));
        }
    }
    let title = match_score(row.label.trim_start_matches("✓ "), needle);
    let category = match_score(&row.category, needle);
    let detail = match_score(&row.description, needle);
    if title.is_none() && category.is_none() && detail.is_none() {
        return None;
    }
    Some(title.unwrap_or(0) * 2 + category.unwrap_or(0) + detail.unwrap_or(0))
}

#[cfg(test)]
fn matches_query(text: &str, needle: &str) -> bool {
    match_score(text, needle).is_some()
}

fn provider_priority(id: &str) -> usize {
    match id {
        "google-ai-plan" => 2,
        "openai" => 3,
        "anthropic" => 4,
        "claude-agent" => 5,
        "github-copilot" => 6,
        "google" | "gemini" => 7,
        _ => 99,
    }
}

fn provider_category(id: &str) -> &'static str {
    if provider_priority(id) < 99 {
        "Popular"
    } else {
        "Services"
    }
}

/// Composer-attached completion uses the same command registry and row renderer
/// as the central palette; it never moves editor focus or sends a prompt.
pub(crate) struct SlashMenu {
    shell: Shell,
    list: ScrollBox,
    content: View,
    browser: Rc<RefCell<Browser>>,
    open: bool,
}

impl SlashMenu {
    pub(crate) fn mount(app: &App, shell: &Shell) -> Self {
        let content = View::new(app).column().width(Length::percent(100.0));
        let list = ScrollBox::new(app)
            .axes(false, true)
            .scrollbars(false)
            .min_height(0)
            .grow(1.0);
        list.add(&content);
        shell.slash_slot.child(&list);
        Self {
            shell: shell.clone(),
            list,
            content,
            browser: Rc::new(RefCell::new(Browser {
                slash_popup: true,
                ..Browser::default()
            })),
            open: false,
        }
    }

    pub(crate) fn refresh(&mut self, app: &App, draft: &str, busy: bool) {
        let Some(query) = slash_query(draft) else {
            self.close(app);
            return;
        };
        self.browser.borrow_mut().rows = command_rows(busy, true);
        let query = format!("/{query}");
        Browser::filter(&self.browser, app, &query, &self.list, &self.content);
        let count = self.browser.borrow().matches.len().clamp(1, 10) as u16;
        self.open = true;
        self.shell.set_slash_rows(app, count);
    }

    pub(crate) fn is_open(&self) -> bool {
        self.open
    }

    pub(crate) fn is_visible(&self, app: &App) -> bool {
        let (_, rows) = app.size();
        self.open
            && slash_query(&self.shell.draft.text()).is_some()
            && self
                .shell
                .slash_geometry
                .get()
                .is_some_and(|(_, top, _, height)| rows > 1 && top < rows && height > 0)
            && self.list.rect().height >= 1.0
    }

    pub(crate) fn keep_selection_visible(&self, app: &App) {
        if self.is_visible(app) {
            self.browser.borrow().keep_selection_visible(&self.list);
        }
    }

    pub(crate) fn close(&mut self, app: &App) {
        if self.open {
            self.open = false;
            let mut browser = self.browser.borrow_mut();
            browser.generation = browser.generation.wrapping_add(1);
            browser.selected_target = None;
            self.shell.set_slash_rows(app, 0);
        }
    }

    pub(crate) fn on_activate(&self, callback: impl Fn(&App) + 'static) {
        self.browser.borrow_mut().on_activate = Some(Rc::new(callback));
    }

    pub(crate) fn move_selection(&self, app: &App, down: bool) {
        move_browser_selection(&self.browser, app, &self.list, down);
    }

    pub(crate) fn selected(&self) -> Option<Command> {
        let browser = self.browser.borrow();
        match browser.selected(browser.selected_index) {
            Some(Target::Command(command)) => Some(command),
            _ => None,
        }
    }
}

fn move_browser_selection(browser: &Rc<RefCell<Browser>>, app: &App, list: &ScrollBox, down: bool) {
    let mut browser = browser.borrow_mut();
    let count = browser.matches.len();
    if count == 0 {
        return;
    }
    let selected = browser.selected_index;
    let next = if down {
        (selected + 1) % count
    } else {
        (selected + count - 1) % count
    };
    browser.select(app, list, next);
}

enum Page {
    Closed,
    Browse,
    Endpoint(String),
    AzureMapping(String),
    Review(Box<PendingCatalogProfile>),
    Info,
    BuildApproval,
    ReasoningWait,
}

pub(crate) enum MenuAction {
    Stay,
    Close,
    Select(SessionModelRoute),
    SetFollowUp(FollowUpBehavior),
    SetMode(TuiWorkMode),
    ApproveBuild(bool),
    #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
    ApproveQualifiedNetwork(bool),
    OpenReasoning,
    SetReasoning(TuiReasoning),
    SetApprovalMode(TuiApprovalMode),
    SetSandboxScope(TuiSandboxScope),
    SetNetworkScope(TuiNetworkScope),
    OpenBackground,
    CloseBackground(i32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrowseView {
    Commands,
    Providers,
    Models,
    Settings,
    FollowUp,
    Mode,
    Reasoning,
    Permissions,
    Sandbox,
    Network,
    Background,
}

impl BrowseView {
    fn search_prompt(self) -> &'static str {
        match self {
            Self::Commands => "Search commands",
            Self::Providers => "Search providers",
            Self::Models => "Search models",
            Self::Settings => "Search settings",
            Self::FollowUp => "Search follow-up options",
            Self::Mode => "Search modes",
            Self::Reasoning => "Search reasoning options",
            Self::Permissions => "Search permissions",
            Self::Sandbox => "Search sandbox scopes",
            Self::Network => "Search network policies",
            Self::Background => "Search background processes",
        }
    }
}

struct BrowseSnapshot {
    view: BrowseView,
    query: String,
    rows: Vec<Row>,
    selected: Option<Target>,
    follow_up_submenu: bool,
}

pub(crate) struct ProviderMenu {
    shell: Shell,
    backdrop: View,
    panel: View,
    header: View,
    heading: Text,
    escape: Text,
    input: Input,
    list: ScrollBox,
    content: View,
    details: Text,
    full_disclosure: Text,
    browse_layout: Rc<BrowseLayout>,
    key_hints: Text,
    browser: Rc<RefCell<Browser>>,
    page: Page,
    #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
    qualified_network_challenge: Option<String>,
    browse_view: BrowseView,
    active_model: Option<SessionModelRoute>,
    follow_up: FollowUpBehavior,
    work_mode: TuiWorkMode,
    build_approval: TuiApprovalMode,
    build_sandbox: TuiSandboxScope,
    build_network: TuiNetworkScope,
    full_access_available: bool,
    follow_up_capabilities: FollowUpCapabilities,
    follow_up_submenu: bool,
    history: Vec<BrowseSnapshot>,
    busy: bool,
}

impl ProviderMenu {
    pub(crate) fn mount(app: &App, shell: &Shell) -> Self {
        let theme = app.theme();
        let heading = Text::new(app, "")
            .bold()
            .height(1)
            .shrink(0.0)
            .truncate(true);
        let input = Input::new(app)
            .height(1)
            .shrink(0.0)
            .grow(1.0)
            .min_width(0)
            .max_length(2048)
            .colors(theme.foreground, theme.surface)
            .focused_colors(theme.foreground, theme.surface)
            .placeholder_color(crate::RejenttDark::SECONDARY);
        let escape = Text::new(app, "esc")
            .fg(crate::RejenttDark::SHORTCUT_KEY)
            .bold()
            .width(3)
            .shrink(0.0);
        let search = View::new(app)
            .row()
            .height(1)
            .shrink(0.0)
            .gap(1)
            .child(&input)
            .child(&escape);
        let header = View::new(app)
            .column()
            .shrink(0.0)
            .child(&heading)
            .child(&search);
        let content = View::new(app).column().width(Length::percent(100.0));
        let list = ScrollBox::new(app)
            .axes(false, true)
            .scrollbars(false)
            .min_height(0)
            .grow(1.0);
        list.add(&content);
        let details = Text::new(app, "")
            .fg(theme.muted)
            .wrap(WrapMode::Word)
            .min_height(0)
            .grow(1.0)
            .visible(false);
        let full_disclosure = Text::new(app, FULL_NOTICE)
            .fg(theme.foreground)
            .wrap(WrapMode::Word)
            .height(FULL_NOTICE_ROWS)
            .shrink(0.0)
            .visible(false);
        let key_hints = Text::new(app, "")
            .height(1)
            .shrink(0.0)
            .truncate(true)
            .align(Alignment::Right)
            .visible(false);
        let backdrop = View::new(app)
            .absolute()
            .position(Edge::Top, 0)
            .position(Edge::Left, 0)
            .z_index(2999)
            .bg(crate::RejenttDark::MENU_OVERLAY)
            .visible(false);
        let panel = View::new(app)
            .column()
            .absolute()
            .z_index(3000)
            .bg(theme.surface)
            .border(BorderStyle::Rounded)
            .border_color(theme.border)
            .min_height(0)
            .child(&header)
            .child(&list)
            .child(&full_disclosure)
            .child(&key_hints)
            .child(&details)
            .visible(false);
        shell.root.child(&backdrop).child(&panel);
        let browse_layout = Rc::new(BrowseLayout {
            panel: panel.clone(),
            heading: heading.clone(),
            list: list.clone(),
            full_notice: full_disclosure.clone(),
        });
        let browser = Rc::new(RefCell::new(Browser {
            browse_layout: Rc::downgrade(&browse_layout),
            ..Browser::default()
        }));
        let filter = browser.clone();
        let results = list.clone();
        let entries = content.clone();
        input.on_change(move |cx, value| {
            Browser::filter(&filter, cx.app(), value, &results, &entries);
        });
        Self {
            shell: shell.clone(),
            backdrop,
            panel,
            header,
            heading,
            escape,
            input,
            list,
            content,
            details,
            full_disclosure,
            browse_layout,
            key_hints,
            browser,
            page: Page::Closed,
            #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
            qualified_network_challenge: None,
            browse_view: BrowseView::Commands,
            active_model: None,
            follow_up: FollowUpBehavior::default(),
            work_mode: TuiWorkMode::Plan,
            build_approval: TuiApprovalMode::OnRequest,
            build_sandbox: TuiSandboxScope::Workspace,
            build_network: TuiNetworkScope::Default,
            full_access_available: false,
            follow_up_capabilities: FollowUpCapabilities::default(),
            follow_up_submenu: false,
            history: Vec::new(),
            busy: false,
        }
    }

    pub(crate) fn on_activate(&self, callback: impl Fn(&App) + 'static) {
        self.browser.borrow_mut().on_activate = Some(Rc::new(callback));
    }

    pub(crate) fn on_dismiss(&self, callback: impl Fn(&App) + 'static) {
        let callback: Activation = Rc::new(callback);
        self.backdrop.on_click(move |cx, _event| {
            cx.stop_propagation();
            let dismiss = callback.clone();
            cx.app().defer(move |cx| dismiss(cx.app()));
        });
    }

    pub(crate) fn on_escape(&self, callback: impl Fn(&App) + 'static) {
        let callback: Activation = Rc::new(callback);
        self.escape.on_click(move |cx, _event| {
            cx.stop_propagation();
            let escape = callback.clone();
            cx.app().defer(move |cx| escape(cx.app()));
        });
    }

    pub(crate) fn keep_selection_visible(&self) {
        if matches!(self.page, Page::Browse) {
            self.browser.borrow().keep_selection_visible(&self.list);
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        !matches!(self.page, Page::Closed)
    }

    pub(crate) fn resize_with_app(&self, app: &App, cols: u16, rows: u16) {
        let refresh = {
            let browser = self.browser.borrow();
            browser.full_disclosure && browser.full_fit != full_notice_fits(cols, rows)
        };
        if matches!(self.page, Page::Browse) && refresh {
            Browser::filter(
                &self.browser,
                app,
                &self.input.value(),
                &self.list,
                &self.content,
            );
        }
        self.resize(cols, rows);
    }

    pub(crate) fn resize(&self, cols: u16, rows: u16) {
        if !self.is_open() {
            return;
        }
        self.backdrop.width(cols).height(rows);
        let show_keys = matches!(self.page, Page::Browse) && menu_hints_fit(cols, rows);
        self.key_hints.visible(show_keys);
        if show_keys {
            let mut hints = crate::RejenttDark::shortcut("", "↑/↓", " move  ");
            hints.extend(crate::RejenttDark::shortcut("", "Enter", " select"));
            self.key_hints.set_text(hints);
        }
        if matches!(self.page, Page::Browse) {
            self.browse_layout
                .refresh(&self.browser.borrow(), cols, rows);
            return;
        }
        self.full_disclosure.visible(false);
        let width = dialog_width(DIALOG_WIDTH, cols);
        let (top, height) = if matches!(self.page, Page::BuildApproval) {
            let height = rows.saturating_sub(2).clamp(1, 16);
            (rows.saturating_sub(height) / 2, height)
        } else {
            let inset = DIALOG_INSET.min(width.saturating_sub(1) / 2);
            let inner = width.saturating_sub(2 + 2 * inset).max(1);
            let body = wrapped_info_rows(&self.details.text(), inner);
            let height = body.saturating_add(6).clamp(1, rows.max(1));
            ((rows / 4).min(rows.saturating_sub(height)), height)
        };
        self.panel
            .position(Edge::Left, cols.saturating_sub(width) / 2)
            .position(Edge::Top, top)
            .width(width)
            .height(height);
        crate::RejenttDark::menu_insets(
            &self.panel,
            DIALOG_INSET.min(width.saturating_sub(1) / 2),
            u16::from(height >= 3),
        );
        if let Page::Review(pending) = &self.page {
            self.details.set_text(review_text(pending, cols, rows));
        }
    }

    fn show(&mut self, app: &App) {
        self.backdrop.visible(true);
        self.panel.visible(true);
        let (cols, rows) = app.size();
        self.resize(cols, rows);
        self.input.focus();
    }

    pub(crate) fn close(&mut self, app: &App) {
        self.page = Page::Closed;
        #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
        {
            self.qualified_network_challenge = None;
        }
        self.follow_up_submenu = false;
        self.history.clear();
        self.panel.visible(false);
        self.backdrop.visible(false);
        self.input.set_value("");
        self.browser.borrow_mut().rows.clear();
        Browser::filter(&self.browser, app, "", &self.list, &self.content);
        let (cols, rows) = app.size();
        self.shell.resize(cols, rows);
        self.shell.draft.focus();
    }

    fn show_rows(&mut self, app: &App, view: BrowseView, rows: Vec<Row>) {
        self.page = Page::Browse;
        #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
        {
            self.qualified_network_challenge = None;
        }
        self.browse_view = view;
        self.header.direction(FlexDirection::ColumnReverse);
        self.follow_up_submenu = false;
        self.heading.set_text("").visible(false);
        self.input.set_value("").placeholder(view.search_prompt());
        self.list.visible(true).margin_edge(Edge::Top, 1);
        self.details.visible(false);
        {
            let mut browser = self.browser.borrow_mut();
            browser.rows = rows;
            browser.full_disclosure = false;
            browser.selected_target = None;
            browser.query.clear();
        }
        Browser::filter(&self.browser, app, "", &self.list, &self.content);
        self.show(app);
    }

    fn show_form(&mut self, app: &App, page: Page, title: &str, hint: &str, placeholder: &str) {
        self.page = page;
        #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
        {
            self.qualified_network_challenge = None;
        }
        self.header.column();
        self.follow_up_submenu = false;
        self.heading.set_text(title).visible(true);
        self.input.set_value("").placeholder(placeholder);
        self.list.visible(false);
        self.details
            .wrap(if matches!(self.page, Page::BuildApproval) {
                WrapMode::Char
            } else {
                WrapMode::Word
            });
        self.details.set_text(hint);
        self.details.visible(true);
        self.browser.borrow_mut().rows.clear();
        Browser::filter(&self.browser, app, "", &self.list, &self.content);
        self.show(app);
    }

    fn info(&mut self, app: &App, message: &str) {
        self.show_form(
            app,
            Page::Info,
            "Connection information",
            message,
            "Enter / Esc to close",
        );
    }

    #[cfg(windows)]
    pub(crate) fn open_preview_viewport(&mut self, app: &App) {
        self.history.clear();
        let rows = [
            ("Ctrl+Home", "Jump to first transcript row", false),
            ("Ctrl+End", "Jump to latest transcript row", true),
        ]
        .into_iter()
        .map(|(label, description, end)| Row {
            label: label.into(),
            description: description.into(),
            category: String::new(),
            target: Target::PreviewScroll(end),
        })
        .collect();
        self.show_rows(app, BrowseView::Commands, rows);
    }

    pub(crate) fn open_commands(
        &mut self,
        app: &App,
        behavior: FollowUpBehavior,
        capabilities: FollowUpCapabilities,
        busy: bool,
    ) {
        self.follow_up = behavior;
        self.follow_up_capabilities = capabilities;
        self.busy = busy;
        self.history.clear();
        self.show_rows(app, BrowseView::Commands, command_rows(busy, false));
    }

    pub(crate) fn refresh_commands(&mut self, app: &App, busy: bool) {
        if self.busy == busy {
            return;
        }
        self.busy = busy;
        for snapshot in &mut self.history {
            if snapshot.view == BrowseView::Commands {
                snapshot.rows = command_rows(busy, false);
            }
        }
        if matches!(self.page, Page::Browse) && self.browse_view == BrowseView::Commands {
            self.browser.borrow_mut().rows = command_rows(busy, false);
            Browser::filter(
                &self.browser,
                app,
                &self.input.value(),
                &self.list,
                &self.content,
            );
            self.resize(app.size().0, app.size().1);
        }
    }

    pub(crate) fn open_command(
        &mut self,
        app: &App,
        command: Command,
        behavior: FollowUpBehavior,
        capabilities: FollowUpCapabilities,
        busy: bool,
    ) -> bool {
        if !command.allowed(busy) {
            return false;
        }
        self.busy = busy;
        match command {
            Command::Connect => self.open_providers(app),
            Command::Models => self.open_models(app, None),
            Command::Mode => self.open_mode(app),
            Command::Permissions => self.open_permissions(app),
            Command::Sandbox => self.open_sandbox(app),
            Command::Network => self.open_network(app),
            Command::Reasoning | Command::Background => return false,
            Command::Settings => self.open_settings(app, behavior, capabilities),
        }
        true
    }

    pub(crate) fn set_active_model(&mut self, route: Option<SessionModelRoute>) {
        self.active_model = route;
    }

    pub(crate) fn set_mode(&mut self, mode: TuiWorkMode) {
        self.work_mode = mode;
    }

    pub(crate) fn set_build_approval(&mut self, approval: TuiApprovalMode) {
        self.build_approval = approval;
    }

    pub(crate) fn set_build_sandbox(&mut self, sandbox: TuiSandboxScope) {
        self.build_sandbox = sandbox;
    }

    pub(crate) fn set_build_network(&mut self, network: TuiNetworkScope) {
        self.build_network = network;
    }

    pub(crate) fn set_full_access_available(&mut self, available: bool) {
        self.full_access_available = available;
    }

    fn open_permissions(&mut self, app: &App) {
        let choices = [
            TuiApprovalMode::Untrusted,
            TuiApprovalMode::OnRequest,
            TuiApprovalMode::Granular,
            TuiApprovalMode::Never,
        ];
        let current_categories = match self.build_approval {
            TuiApprovalMode::Granular => TuiGranularApprovals {
                sandbox_approval: true,
                rules: true,
                skill_approval: true,
                request_permissions: true,
                mcp_elicitations: true,
            },
            TuiApprovalMode::GranularCategories(settings) => settings,
            _ => TuiGranularApprovals::default(),
        };
        let mut rows: Vec<_> = choices
            .iter()
            .copied()
            .map(|approval| Row {
                label: if approval == self.build_approval {
                    format!("✓ {}", approval.label())
                } else {
                    approval.label().into()
                },
                description: match approval {
                    TuiApprovalMode::Untrusted => "Ask before each effect unless allowed by a rule",
                    TuiApprovalMode::OnRequest => {
                        "Ask before commands in restricted filesystem sandboxes"
                    }
                    TuiApprovalMode::Granular => "Enable each granular approval category",
                    TuiApprovalMode::GranularCategories(_) => {
                        unreachable!("granular category switches are appended separately")
                    }
                    TuiApprovalMode::Never => "Never prompt; sandbox restrictions remain",
                }
                .into(),
                category: "Approval".into(),
                target: Target::ApprovalMode(approval),
            })
            .collect();
        if matches!(self.build_approval, TuiApprovalMode::GranularCategories(_)) {
            rows.push(Row {
                label: "✓ Granular categories".into(),
                description: "Use the category switches below.".into(),
                category: "Approval".into(),
                target: Target::ApprovalMode(TuiApprovalMode::GranularCategories(
                    current_categories,
                )),
            });
        }
        for (name, enabled, mut next) in [
            (
                "Sandbox approval",
                current_categories.sandbox_approval,
                current_categories,
            ),
            ("Rules", current_categories.rules, current_categories),
            (
                "Skill approval",
                current_categories.skill_approval,
                current_categories,
            ),
            (
                "Permission requests",
                current_categories.request_permissions,
                current_categories,
            ),
            (
                "MCP elicitations",
                current_categories.mcp_elicitations,
                current_categories,
            ),
        ] {
            match name {
                "Sandbox approval" => next.sandbox_approval = !enabled,
                "Rules" => next.rules = !enabled,
                "Skill approval" => next.skill_approval = !enabled,
                "Permission requests" => next.request_permissions = !enabled,
                "MCP elicitations" => next.mcp_elicitations = !enabled,
                _ => unreachable!("all granular categories are listed above"),
            }
            rows.push(Row {
                label: format!("{} {name}", if enabled { "✓" } else { "□" }),
                description: if enabled {
                    "Disable this approval category"
                } else {
                    "Enable this approval category"
                }
                .into(),
                category: "Granular approval".into(),
                target: Target::ApprovalMode(TuiApprovalMode::GranularCategories(next)),
            });
        }
        self.show_rows(app, BrowseView::Permissions, rows);
        let mut browser = self.browser.borrow_mut();
        if let Some(chosen) = browser.matches.iter().position(|&index| {
            browser.rows[index].target == Target::ApprovalMode(self.build_approval)
        }) {
            browser.select(app, &self.list, chosen);
        }
    }

    fn open_sandbox(&mut self, app: &App) {
        let choices = [
            TuiSandboxScope::ReadOnly,
            TuiSandboxScope::Workspace,
            TuiSandboxScope::ExternalSandbox,
            TuiSandboxScope::DangerFullAccess,
        ];
        let (cols, height) = app.size();
        let show_full = self.full_access_available;
        let rows = choices
            .into_iter()
            .filter(|scope| *scope != TuiSandboxScope::DangerFullAccess || show_full)
            .map(|scope| Row {
                label: if scope == self.build_sandbox {
                    format!("✓ {}", scope.label())
                } else {
                    scope.label().into()
                },
                description: match scope {
                    TuiSandboxScope::ReadOnly => "Read files without changes",
                    TuiSandboxScope::Workspace => "Write inside the workspace sandbox",
                    TuiSandboxScope::ExternalSandbox => {
                        "Caller must enforce the outer sandbox; Rejentt does not verify it"
                    }
                    TuiSandboxScope::DangerFullAccess => "Disable sandbox for this session",
                }
                .into(),
                category: "Sandbox".into(),
                target: Target::SandboxScope(scope),
            })
            .collect();
        self.show_rows(app, BrowseView::Sandbox, rows);
        self.browser.borrow_mut().full_disclosure = show_full;
        self.resize(cols, height);
        let mut browser = self.browser.borrow_mut();
        if let Some(chosen) = browser.matches.iter().position(|&index| {
            browser.rows[index].target == Target::SandboxScope(self.build_sandbox)
        }) {
            browser.select(app, &self.list, chosen);
        }
    }

    pub(crate) fn show_background(
        &mut self,
        app: &App,
        processes: &[rejentt::cli::ChatBackgroundProcess],
    ) {
        if matches!(self.page, Page::Browse) && self.browse_view == BrowseView::Commands {
            self.remember_browse();
        }
        if processes.is_empty() {
            self.show_form(
                app,
                Page::Info,
                "Background",
                "No retained processes.",
                "Enter / Esc to close",
            );
            return;
        }
        let rows = processes
            .iter()
            .take(64)
            .map(|process| Row {
                label: format!(
                    "{} #{}",
                    if process.exited { "Collect" } else { "Stop" },
                    process.process_id
                ),
                description: if !process.interaction_allowed {
                    "Cleanup pending · verify and close"
                } else if process.exited {
                    "Exited · collect retained result"
                } else {
                    "Running · stop and collect result"
                }
                .into(),
                category: "Session processes".into(),
                target: Target::CloseBackground(process.process_id),
            })
            .collect();
        self.show_rows(app, BrowseView::Background, rows);
    }

    fn open_network(&mut self, app: &App) {
        let choices = [
            TuiNetworkScope::Default,
            TuiNetworkScope::Restricted,
            TuiNetworkScope::Enabled,
        ];
        let rows = choices
            .into_iter()
            .filter(|scope| {
                *scope != TuiNetworkScope::Restricted
                    || self.build_sandbox != TuiSandboxScope::DangerFullAccess
            })
            .map(|scope| Row {
                label: if scope == self.build_network {
                    format!("✓ {}", scope.label())
                } else {
                    scope.label().into()
                },
                description: match scope {
                    TuiNetworkScope::Default => {
                        "Use the network default for the selected sandbox scope"
                    }
                    TuiNetworkScope::Restricted => "Deny network access in the selected sandbox",
                    TuiNetworkScope::Enabled => "Allow network access through the selected policy",
                }
                .into(),
                category: "Network".into(),
                target: Target::NetworkScope(scope),
            })
            .collect();
        self.show_rows(app, BrowseView::Network, rows);
        let mut browser = self.browser.borrow_mut();
        if let Some(chosen) = browser.matches.iter().position(|&index| {
            browser.rows[index].target == Target::NetworkScope(self.build_network)
        }) {
            browser.select(app, &self.list, chosen);
        }
    }

    fn open_mode(&mut self, app: &App) {
        let rows = [TuiWorkMode::Build, TuiWorkMode::Plan]
            .into_iter()
            .map(|mode| Row {
                label: if mode == self.work_mode {
                    format!("✓ {}", mode.label())
                } else {
                    mode.label().into()
                },
                description: match mode {
                    TuiWorkMode::Build => "Use Build permissions",
                    TuiWorkMode::Plan => "No file edits",
                }
                .into(),
                category: String::new(),
                target: Target::WorkMode(mode),
            })
            .collect();
        self.show_rows(app, BrowseView::Mode, rows);
        let mut browser = self.browser.borrow_mut();
        let chosen = if self.work_mode == TuiWorkMode::Plan {
            1
        } else {
            0
        };
        browser.select(app, &self.list, chosen);
    }

    pub(crate) fn open_reasoning_wait(&mut self, app: &App, message: &str) {
        // The runtime still checks that the async result belongs to this
        // form. Keep the palette's query so Escape can return there.
        self.remember_reasoning_parent();
        self.show_form(app, Page::ReasoningWait, "Reasoning", message, "");
    }

    fn remember_reasoning_parent(&mut self) {
        if matches!(self.page, Page::Browse) && self.browse_view == BrowseView::Commands {
            self.remember_browse();
        }
    }

    pub(crate) fn reasoning_information(&mut self, app: &App, message: &str) {
        self.remember_reasoning_parent();
        self.show_form(
            app,
            Page::Info,
            "Reasoning",
            message,
            "Enter / Esc to close",
        );
    }

    pub(crate) fn waiting_for_reasoning(&self) -> bool {
        matches!(self.page, Page::ReasoningWait)
    }

    pub(crate) fn show_reasoning(
        &mut self,
        app: &App,
        choices: Vec<TuiReasoning>,
        selected: TuiReasoning,
    ) {
        if !choices
            .iter()
            .any(|choice| *choice != TuiReasoning::Default)
        {
            self.show_form(
                app,
                Page::Info,
                "Reasoning",
                "No adjustable reasoning for this model.",
                "Enter / Esc to close",
            );
            return;
        }
        let index = choices.iter().position(|choice| *choice == selected);
        let rows = choices
            .into_iter()
            .map(|choice| Row {
                label: if choice == selected {
                    format!("✓ {}", choice.label())
                } else {
                    choice.label().into()
                },
                description: String::new(),
                category: String::new(),
                target: Target::Reasoning(choice),
            })
            .collect();
        self.show_rows(app, BrowseView::Reasoning, rows);
        if let Some(index) = index {
            self.browser.borrow_mut().select(app, &self.list, index);
        }
    }

    pub(crate) fn open_build_approval(&mut self, app: &App, preview: &str) -> bool {
        let (cols, rows) = app.size();
        if cols < 36
            || rows < 14
            || preview.is_empty()
            || preview.len() > 100
            || !preview.is_ascii()
            || preview.bytes().any(|b| b.is_ascii_control())
        {
            return false;
        }
        self.history.clear();
        self.show_form(
            app,
            Page::BuildApproval,
            "Approve this action?",
            preview,
            "Type approve · Esc denies",
        );
        true
    }

    /// Controlled typed network prompt in the existing exclusive approval
    /// menu. Every material field must fit; never truncate or scroll past
    /// an unseen destination or request identity and then approve it.
    #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
    pub(crate) fn open_qualified_network_approval(
        &mut self,
        app: &App,
        view: &crate::qualified_network_approval::NetworkApprovalView,
    ) -> bool {
        use crate::qualified_network_approval::NetworkApprovalProtocol;
        if view.host.is_empty()
            || !view.host.is_ascii()
            || view
                .host
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            || view.port == 0
        {
            return false;
        }
        // The opaque linked view does not expose the internal execution ID;
        // Core checks its attribution before delivering the held request.
        // Detached malformed-view fixtures retain the original local guard.
        #[cfg(not(all(target_os = "linux", feature = "managed-network-runtime")))]
        if view.execution_id.is_empty() {
            return false;
        }
        let protocol = match view.protocol {
            NetworkApprovalProtocol::Http => "HTTP",
            NetworkApprovalProtocol::HttpsConnect => "HTTPS CONNECT",
            NetworkApprovalProtocol::Socks5Tcp => "SOCKS5 TCP",
        };
        let target = if view.host.contains(':') {
            if view.host.parse::<std::net::Ipv6Addr>().is_err() {
                return false;
            }
            format!("[{}]:{}", view.host, view.port)
        } else {
            if view.host.contains(['[', ']']) {
                return false;
            }
            format!("{}:{}", view.host, view.port)
        };
        let id = view.identity;
        // The execution ID is an internal composite of origin task, turn,
        // generation and run. The opaque pending object retains it; display
        // every correlated UUID and the exact destination instead of an
        // unrenderable or truncated duplicate transport identifier.
        let preview = format!(
            "{protocol} {target}\nSession: {}\nTask: {}\nTurn: {}\nOrigin task: {}\nOrigin turn: {}\nRun: {}\nRequest: {}\nOne attempt only; policy unchanged.",
            id.session_id, id.current_task, id.current_turn,
            id.origin_task, id.origin_turn, id.run_id, id.request_id,
        );
        let (cols, rows) = app.size();
        if !qualified_network_preview_fits(&preview, cols, rows) {
            return false;
        }
        self.history.clear();
        self.show_form(
            app,
            Page::BuildApproval,
            "Approve one network attempt?",
            &preview,
            "Type approve + request ID · Esc denies",
        );
        self.qualified_network_challenge = Some(format!("approve {}", id.request_id));
        true
    }

    pub(crate) fn open_settings(
        &mut self,
        app: &App,
        behavior: FollowUpBehavior,
        capabilities: FollowUpCapabilities,
    ) {
        self.follow_up = behavior;
        self.follow_up_capabilities = capabilities;
        self.show_rows(
            app,
            BrowseView::Settings,
            vec![Row {
                label: "Follow-up behavior".into(),
                description: if capabilities.supports(behavior) {
                    format!("{} ↵", behavior.label())
                } else {
                    "Unavailable in this runtime ↵".into()
                },
                category: String::new(),
                target: Target::FollowUpSettings,
            }],
        );
    }

    fn remember_browse(&mut self) {
        let browser = self.browser.borrow();
        // Keep only non-secret browse state. Endpoint input and confirmation
        // are discarded on back, never replayed.
        self.history.push(BrowseSnapshot {
            view: self.browse_view,
            query: self.input.value(),
            rows: browser.rows.clone(),
            selected: browser.selected_target.clone(),
            follow_up_submenu: self.follow_up_submenu,
        });
    }

    pub(crate) fn back(&mut self, app: &App) -> bool {
        let Some(snapshot) = self.history.pop() else {
            return false;
        };
        self.show_rows(app, snapshot.view, snapshot.rows);
        self.follow_up_submenu = snapshot.follow_up_submenu;
        self.input.set_value(&snapshot.query);
        Browser::filter(
            &self.browser,
            app,
            &snapshot.query,
            &self.list,
            &self.content,
        );
        let mut browser = self.browser.borrow_mut();
        if let Some(target) = snapshot.selected {
            if let Some(index) = browser
                .matches
                .iter()
                .position(|&index| browser.rows[index].target == target)
            {
                browser.select(app, &self.list, index);
            }
        }
        drop(browser);
        self.resize(app.size().0, app.size().1);
        true
    }

    fn open_follow_up(&mut self, app: &App) {
        let rows = [FollowUpBehavior::Steering, FollowUpBehavior::Queue]
            .into_iter()
            .map(|behavior| {
                let available = self.follow_up_capabilities.supports(behavior);
                let selected = available && self.follow_up == behavior;
                let description = if !available {
                    "Unavailable in this runtime"
                } else {
                    match behavior {
                        FollowUpBehavior::Steering => "Redirect the current turn",
                        FollowUpBehavior::Queue => "Send after the current turn",
                    }
                };
                Row {
                    label: if selected {
                        format!("{} ✓", behavior.label())
                    } else {
                        behavior.label().to_owned()
                    },
                    description: description.into(),
                    category: "Follow-up behavior".into(),
                    target: Target::FollowUp(behavior),
                }
            })
            .collect();
        self.show_rows(app, BrowseView::FollowUp, rows);
        self.follow_up_submenu = true;
    }

    pub(crate) fn open_providers(&mut self, app: &App) {
        let Ok(directory) = browse() else {
            self.info(app, "Provider catalog unavailable.");
            return;
        };
        let configured = configured_session_model_groups_for_current_user().ok();
        let mut rows: Vec<_> = directory
            .iter()
            .filter(|entry| !excluded_provider(&entry.id))
            .map(|entry| provider_row(entry, configured.as_deref()))
            .collect();
        rows.sort_by(|a, b| {
            let priority = |row: &Row| match &row.target {
                Target::Provider(id) => provider_priority(id),
                _ => 99,
            };
            priority(a).cmp(&priority(b)).then_with(|| {
                a.label
                    .to_ascii_lowercase()
                    .cmp(&b.label.to_ascii_lowercase())
            })
        });
        self.show_rows(app, BrowseView::Providers, rows);
    }

    pub(crate) fn open_models(&mut self, app: &App, provider: Option<&str>) {
        let Ok(groups) = configured_session_model_groups_for_current_user() else {
            self.credential_settings_error(app);
            return;
        };
        let mut rows = model_rows(&groups, provider);
        rows.insert(
            0,
            Row {
                label: "Connect a provider".into(),
                description: "Browse connection methods".into(),
                category: String::new(),
                target: Target::Connect,
            },
        );
        let current = self.active_model.clone().map(Target::Model);
        for row in &mut rows {
            if current.as_ref() == Some(&row.target) {
                row.label = format!("✓ {}", row.label);
            }
        }
        self.show_rows(app, BrowseView::Models, rows);
        let mut browser = self.browser.borrow_mut();
        if let Some(chosen) = browser
            .matches
            .iter()
            .position(|&i| current.as_ref() == Some(&browser.rows[i].target))
        {
            browser.select(app, &self.list, chosen);
        }
    }

    fn browse_has_row_space(&self, app: &App) -> bool {
        let (cols, rows) = app.size();
        cols > 0 && browse_geometry(&self.heading, &self.browser.borrow(), cols, rows).list_rows > 0
    }

    pub(crate) fn clear_filter_or_input(&self, app: &App) -> bool {
        if !self.input.is_focused() || self.input.value().is_empty() {
            return false;
        }
        self.input.set_value("");
        if matches!(self.page, Page::Browse) {
            Browser::filter(&self.browser, app, "", &self.list, &self.content);
            self.resize(app.size().0, app.size().1);
        }
        true
    }

    pub(crate) fn navigate_list(&self, app: &App, action: &str) -> bool {
        if !matches!(self.page, Page::Browse) {
            return false;
        }
        if !self.browse_has_row_space(app) {
            return true;
        }
        let mut browser = self.browser.borrow_mut();
        let count = browser.matches.len();
        if count == 0 {
            return true;
        }
        let index = match action {
            "pageup" => (browser.selected_index + count - 10 % count) % count,
            "pagedown" => (browser.selected_index + 10) % count,
            "home" => 0,
            "end" => count - 1,
            _ => return false,
        };
        browser.select(app, &self.list, index);
        true
    }

    pub(crate) fn move_selection(&self, app: &App, down: bool) {
        if matches!(self.page, Page::Browse) && self.browse_has_row_space(app) {
            move_browser_selection(&self.browser, app, &self.list, down);
        }
    }

    /// Horizontal selection is reserved for value-choice pages, not search
    /// inputs or connection forms. Enter remains the commit boundary.
    pub(crate) fn cycle_choice(&self, app: &App, forward: bool) -> bool {
        if !self.follow_up_submenu || !self.input.value().is_empty() {
            return false;
        }
        if !self.browse_has_row_space(app) {
            return true;
        }
        let mut browser = self.browser.borrow_mut();
        let count = browser.matches.len();
        for step in 1..=count {
            let index = if forward {
                (browser.selected_index + step) % count
            } else {
                (browser.selected_index + count - step) % count
            };
            if matches!(
                browser.selected(index),
                Some(Target::FollowUp(behavior)) if self.follow_up_capabilities.supports(behavior)
            ) {
                browser.select(app, &self.list, index);
                break;
            }
        }
        true
    }

    pub(crate) fn activate(&mut self, app: &App) -> MenuAction {
        match &self.page {
            Page::Closed => MenuAction::Close,
            Page::Info => MenuAction::Close,
            Page::ReasoningWait => MenuAction::Stay,
            Page::BuildApproval => {
                let (cols, rows) = app.size();
                #[cfg(any(test, all(target_os = "linux", feature = "managed-network-runtime")))]
                if let Some(challenge) = self.qualified_network_challenge.as_ref() {
                    return MenuAction::ApproveQualifiedNetwork(
                        qualified_network_preview_fits(&self.details.text(), cols, rows)
                            && self.input.value() == *challenge,
                    );
                }
                MenuAction::ApproveBuild(
                    cols >= 36 && rows >= 14 && self.input.value() == "approve",
                )
            }
            Page::Browse => {
                if !self.browse_has_row_space(app) {
                    return MenuAction::Stay;
                }
                let target = {
                    let browser = self.browser.borrow();
                    browser.selected(browser.selected_index)
                };
                match target {
                    #[cfg(windows)]
                    Some(Target::PreviewScroll(end)) => {
                        if end {
                            self.shell.transcript.scroll_to_bottom();
                        } else {
                            self.shell.transcript.scroll_to(0.0, 0.0);
                        }
                        return MenuAction::Close;
                    }
                    Some(Target::Connect) => {
                        if !self.busy {
                            self.remember_browse();
                            self.open_providers(app);
                        }
                    }
                    Some(Target::Command(command)) => {
                        if command == Command::Reasoning && !self.busy {
                            return MenuAction::OpenReasoning;
                        }
                        if command == Command::Background && !self.busy {
                            return MenuAction::OpenBackground;
                        }
                        if command.allowed(self.busy) {
                            self.remember_browse();
                            self.open_command(
                                app,
                                command,
                                self.follow_up,
                                self.follow_up_capabilities,
                                self.busy,
                            );
                        }
                    }
                    Some(Target::CloseBackground(id)) => {
                        if !self.busy {
                            return MenuAction::CloseBackground(id);
                        }
                    }
                    Some(Target::Reasoning(choice)) => {
                        if !self.busy {
                            return MenuAction::SetReasoning(choice);
                        }
                    }
                    Some(Target::ApprovalMode(approval)) => {
                        if !self.busy {
                            return MenuAction::SetApprovalMode(approval);
                        }
                    }
                    Some(Target::SandboxScope(scope)) => {
                        if !self.busy
                            && (scope != TuiSandboxScope::DangerFullAccess
                                || (self.full_access_available
                                    && self.full_disclosure.is_visible()
                                    && self.full_disclosure.rect().height
                                        >= f32::from(FULL_NOTICE_ROWS)
                                    && full_notice_fits(app.size().0, app.size().1)))
                        {
                            return MenuAction::SetSandboxScope(scope);
                        }
                    }
                    Some(Target::NetworkScope(scope)) => {
                        if !(self.busy
                            || scope == TuiNetworkScope::Restricted
                                && self.build_sandbox == TuiSandboxScope::DangerFullAccess)
                        {
                            return MenuAction::SetNetworkScope(scope);
                        }
                    }
                    Some(Target::WorkMode(mode)) => {
                        if !self.busy {
                            return MenuAction::SetMode(mode);
                        }
                    }
                    Some(Target::FollowUpSettings) => {
                        self.remember_browse();
                        self.open_follow_up(app);
                    }
                    Some(Target::FollowUp(behavior)) => {
                        if self.follow_up_capabilities.supports(behavior) {
                            return MenuAction::SetFollowUp(behavior);
                        }
                        self.heading
                            .set_text("Unavailable in this runtime · Esc back")
                            .visible(true);
                        self.resize(app.size().0, app.size().1);
                    }
                    Some(Target::Provider(id)) => {
                        if !self.busy {
                            self.remember_browse();
                            self.select_provider(app, &id);
                        }
                    }
                    Some(Target::Model(route)) => {
                        if self.busy {
                            return MenuAction::Stay;
                        }
                        // Recheck the exact configured route, not just its label.
                        let Ok(groups) = configured_session_model_groups_for_current_user() else {
                            self.credential_settings_error(app);
                            return MenuAction::Stay;
                        };
                        if groups.iter().any(|group| {
                            group.provider_id == route.provider
                                && group.connection_binding == route.connection_binding
                                && group.models.iter().any(|model| model.id == route.model)
                        }) {
                            return MenuAction::Select(route);
                        }
                        self.info(app, "Model configuration changed. Reopen the model menu.");
                    }
                    None => {}
                }
                MenuAction::Stay
            }
            Page::Endpoint(catalog) => {
                let catalog = catalog.clone();
                let endpoint = self.input.value();
                if catalog == "azure" {
                    self.show_form(
                        app,
                        Page::AzureMapping(endpoint),
                        "Azure deployment mapping",
                        "Enter catalog-model deployment-name, or leave blank for catalog names.",
                        "e.g. gpt-5-mini production-gpt",
                    );
                } else {
                    self.prepare_profile(app, &catalog, Some(&endpoint));
                }
                MenuAction::Stay
            }
            Page::AzureMapping(endpoint) => {
                let endpoint = endpoint.clone();
                let value = self.input.value();
                let mut fields = value.split_whitespace();
                let pending = PendingCatalogProfile::prepare_fresh("azure", Some(&endpoint))
                    .and_then(
                        |pending| match (fields.next(), fields.next(), fields.next()) {
                            (None, None, None) => Ok(pending),
                            (Some(model), Some(deployment), None) => {
                                pending.with_azure_deployment(model, deployment)
                            }
                            _ => Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "expected model and deployment",
                            )),
                        },
                    );
                match pending {
                    Ok(pending) => self.show_form(
                        app,
                        Page::Review(Box::new(pending)),
                        "Trust this destination?",
                        "",
                        "Type YES and Enter to save",
                    ),
                    Err(_) => {
                        self.heading.set_text(
                            "Invalid Azure endpoint, catalog model or deployment · Esc back",
                        );
                    }
                }
                MenuAction::Stay
            }
            Page::Review(pending) => {
                let (cols, rows) = app.size();
                if self.input.value() != "YES" || !review_fits(pending, cols, rows) {
                    return MenuAction::Stay;
                }
                let area = self.details.rect();
                let expected = review_text(pending, cols, rows);
                if expected.lines().count() as f32 > area.height
                    || expected.lines().any(|line| line.len() as f32 > area.width)
                {
                    return MenuAction::Stay;
                }
                match pending.confirm() {
                    Ok(true) => {
                        let info = format!(
                            "Connection saved. Access not verified. Set {} in your shell, restart Rejentt and choose a model with /models.",
                            pending.credential_name(),
                        );
                        self.info(app, &info);
                    }
                    Ok(false) => {
                        self.heading
                            .set_text("Settings busy · Enter to retry · Esc cancel");
                    }
                    Err(_) => {
                        self.info(app, "Could not save profile. Check rejentt setup --status.")
                    }
                }
                MenuAction::Stay
            }
        }
    }

    fn credential_settings_error(&mut self, app: &App) {
        self.info(
            app,
            "Cannot read provider credentials or model settings. Run rejentt setup --status.",
        );
    }

    fn select_provider(&mut self, app: &App, id: &str) {
        let Ok(configured) = configured_session_model_groups_for_current_user() else {
            self.credential_settings_error(app);
            return;
        };
        if configured
            .iter()
            .any(|group| group_matches_provider(group, id))
        {
            self.open_models(app, Some(id));
        } else if let Some(reason) = unavailable_reason(id) {
            self.info(app, reason);
        } else if let Some(hint) = cloud_endpoint_hint(id) {
            self.show_form(
                app,
                Page::Endpoint(id.to_owned()),
                "Connection endpoint",
                hint,
                "Trusted HTTPS URL (no secrets)",
            );
        } else if catalog_endpoint(id).is_some() {
            self.prepare_profile(app, id, None);
        } else if let Some(entry) = browse().ok().into_iter().flatten().find(|entry| {
            entry.protocol.is_some() && (entry.id == id || entry.aliases.contains(&id))
        }) {
            self.info(
                app,
                &format!(
                    "Configure {} with rejentt setup, then reopen the model menu. No connection tested.",
                    entry.id
                ),
            );
        } else {
            self.info(
                app,
                &format!("Catalog entry only. Use rejentt setup --add-profile {id} for manual endpoint configuration."),
            );
        }
    }

    fn prepare_profile(&mut self, app: &App, catalog: &str, endpoint: Option<&str>) {
        match PendingCatalogProfile::prepare_fresh(catalog, endpoint) {
            Ok(pending) => self.show_form(
                app,
                Page::Review(Box::new(pending)),
                "Trust this destination?",
                "",
                "Type YES and Enter to save",
            ),
            Err(_) => self.info(app, "Invalid profile or endpoint. No profile was saved."),
        }
    }
}

// Product service exclusions for the standalone presentation. This is not a
// provider authorization check; the host remains the route authority.
fn excluded_provider(id: &str) -> bool {
    matches!(id, "opencode" | "opencode-zen" | "opencode-go")
}

fn provider_row(entry: &ProviderDirectoryEntry, groups: Option<&[SessionModelGroup<'_>]>) -> Row {
    let configured = groups.is_some_and(|groups| {
        groups
            .iter()
            .any(|group| group_matches_provider(group, &entry.id))
    });
    let method = if configured {
        "Configured · access unverified".to_owned()
    } else if let Some(reason) = unavailable_reason(&entry.id) {
        format!("Unavailable · {reason}")
    } else if catalog_endpoint(&entry.id).is_some() {
        "Set up · API key profile".into()
    } else if cloud_endpoint_hint(&entry.id).is_some() {
        "Set up · cloud endpoint and credential".into()
    } else if entry.protocol.is_some() {
        "Set up · CLI credential setup".into()
    } else {
        "Listed only · manual profile".into()
    };
    Row {
        label: if entry.label == entry.id {
            entry.id.clone()
        } else {
            format!("{} ({})", entry.label, entry.id)
        },
        description: format!("{method} · {} catalog models", entry.catalog_model_count),
        category: provider_category(&entry.id).into(),
        target: Target::Provider(entry.id.clone()),
    }
}

fn group_matches_provider(group: &SessionModelGroup<'_>, provider: &str) -> bool {
    group
        .catalog_provider_id
        .as_deref()
        .unwrap_or(&group.provider_id)
        == provider
}

fn model_rows(groups: &[SessionModelGroup<'_>], provider: Option<&str>) -> Vec<Row> {
    groups
        .iter()
        .filter(|group| provider.is_none_or(|provider| group_matches_provider(group, provider)))
        .flat_map(|group| {
            group.models.iter().filter_map(move |model| {
                if model.id.is_empty()
                    || model.id.chars().any(|ch| {
                        ch.is_control()
                            || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                    })
                {
                    return None;
                }
                Some(Row {
                    label: model.id.clone(),
                    description: {
                        let mut parts = vec!["Access unverified".to_owned()];
                        if let Some(context) = model.context_window.filter(|n| *n > 0) {
                            parts.push(format!("{context} context (catalog)"));
                        }
                        if model.reasoning == Some(true) {
                            parts.push("Reasoning (catalog)".into());
                        }
                        parts.join(" · ")
                    },
                    category: if let Some(catalog) = &group.catalog_provider_id {
                        if catalog == &group.provider_id {
                            catalog.clone()
                        } else {
                            format!("{catalog} ({})", group.provider_id)
                        }
                    } else {
                        group.label.clone()
                    },
                    target: Target::Model(SessionModelRoute {
                        provider: group.provider_id.clone(),
                        model: model.id.clone(),
                        connection_binding: group.connection_binding,
                    }),
                })
            })
        })
        .collect()
}

fn review_lines(pending: &PendingCatalogProfile, cols: u16) -> String {
    let width = usize::from(DIALOG_WIDTH.min(cols.saturating_sub(2)).saturating_sub(8)).max(1);
    let mapping = pending
        .azure_deployment()
        .map_or_else(String::new, |(catalog, name)| {
            format!("\nAzure catalog model: {catalog}\nAzure deployment: {name}")
        });
    let text = format!(
        "Profile: {}\nHTTPS destination:\n{}\nCredential environment variable:\n{}{mapping}\nNo test or credential write.",
        pending.profile_id(),
        pending.endpoint(),
        pending.credential_name()
    );
    text.lines()
        .flat_map(|line| line.as_bytes().chunks(width))
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

fn review_fits(pending: &PendingCatalogProfile, cols: u16, rows: u16) -> bool {
    cols >= 24 && review_lines(pending, cols).lines().count() <= usize::from(rows.saturating_sub(8))
}

fn review_text(pending: &PendingCatalogProfile, cols: u16, rows: u16) -> String {
    if review_fits(pending, cols, rows) {
        review_lines(pending, cols)
    } else {
        "Enlarge terminal to review the full destination. Esc cancels.".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentui::testing::TestApp;
    use std::path::Path;

    #[test]
    fn catalog_group_matches_link_not_its_custom_profile_alias() {
        let group = SessionModelGroup {
            provider_id: "cerebras".into(),
            label: "different connection".into(),
            catalog_provider_id: Some("digitalocean".into()),
            connection_binding: None,
            models: vec![],
        };
        assert!(group_matches_provider(&group, "digitalocean"));
        assert!(!group_matches_provider(&group, "cerebras"));
    }

    #[test]
    fn dialog_width_classes_depend_only_on_terminal_columns() {
        for preferred in DIALOG_WIDTHS {
            assert_eq!(dialog_width(preferred, 160), preferred);
            assert_eq!(dialog_width(preferred, 48), 46);
        }
        let wide = list_geometry(120, 40, DIALOG_WIDTH, 3, false);
        let wider = list_geometry(160, 40, DIALOG_WIDTH, 3, false);
        assert_eq!(wide.width, 60);
        assert_eq!(wider.width, wide.width);
        assert_eq!(wide.left, 30);
        assert_eq!(wider.left, 50);
        assert_eq!(wide.top, 10);
        assert_eq!(wide.height, 7);
    }

    #[test]
    fn list_height_is_content_bounded_and_respects_terminal_limit() {
        let few = list_geometry(80, 40, DIALOG_WIDTH, 2, true);
        let many = list_geometry(80, 40, DIALOG_WIDTH, 100, true);
        assert_eq!(few.list_rows, 2);
        assert_eq!(few.height, 7);
        assert_eq!(many.list_rows, 14);
        assert_eq!(many.height, 19);
        let tiny = list_geometry(12, 6, DIALOG_WIDTH, 100, true);
        assert!(tiny.width <= 12);
        assert!(tiny.top + tiny.height <= 6);
        assert_eq!(tiny.list_rows, 1);
        let compact = list_geometry(12, 4, DIALOG_WIDTH, 100, true);
        assert!(compact.tight);
        assert_eq!(compact.list_rows, 1);
        assert!(compact.top + compact.height <= 4);
    }

    #[test]
    fn search_filters_exact_rows_and_does_not_replace_the_chat_draft() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        shell.draft.set_text("retained draft");
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.show_rows(
            &app,
            BrowseView::Providers,
            vec![
                Row {
                    label: "Azure".into(),
                    description: "cloud endpoint".into(),
                    category: "Services".into(),
                    target: Target::Provider("azure".into()),
                },
                Row {
                    label: "OpenAI".into(),
                    description: "API key".into(),
                    category: "Popular".into(),
                    target: Target::Provider("openai".into()),
                },
            ],
        );
        app.render();
        assert!(shell.transcript.is_visible());
        assert!(shell.composer.is_visible());
        assert_eq!(menu.panel.rect().width, 60.0);
        menu.move_selection(&app, true);
        assert_eq!(menu.browser.borrow().selected_index, 1);
        app.paste("az");
        app.render();
        assert_eq!(menu.browser.borrow().matches.len(), 1);
        assert!(matches!(
            menu.browser.borrow().selected(0),
            Some(Target::Provider(id)) if id == "azure"
        ));
        menu.close(&app);
        assert_eq!(shell.draft.text(), "retained draft");
        assert!(shell.draft.is_focused());
        assert!(!menu.is_open());
    }

    #[test]
    fn follow_up_settings_reuse_dialog_and_require_runtime_support() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        shell.draft.set_text("retained draft");
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.open_settings(
            &app,
            FollowUpBehavior::Queue,
            FollowUpCapabilities {
                steering: false,
                queue: true,
            },
        );
        {
            let browser = menu.browser.borrow();
            assert_eq!(browser.rows.len(), 1);
            assert_eq!(browser.rows[0].label, "Follow-up behavior");
            assert_eq!(browser.rows[0].description, "Queue ↵");
        }
        assert!(matches!(menu.activate(&app), MenuAction::Stay));
        assert_eq!(menu.browser.borrow().rows.len(), 2);
        assert!(menu.back(&app));
        assert_eq!(menu.browser.borrow().rows.len(), 1);
        assert!(!menu.back(&app));
        assert!(matches!(menu.activate(&app), MenuAction::Stay));
        assert!(matches!(menu.activate(&app), MenuAction::Stay));
        menu.move_selection(&app, true);
        assert!(matches!(
            menu.activate(&app),
            MenuAction::SetFollowUp(FollowUpBehavior::Queue)
        ));
        menu.close(&app);
        assert_eq!(shell.draft.text(), "retained draft");
        assert!(shell.draft.is_focused());
    }

    #[test]
    fn centered_palette_searches_slash_aliases_without_showing_them() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.open_commands(
            &app,
            FollowUpBehavior::Queue,
            FollowUpCapabilities::default(),
            false,
        );
        let frame = app.render();
        assert!(frame.text().contains("Connect provider"));
        assert!(!frame.text().contains("/connect"));
        Browser::filter(&menu.browser, &app, "/models", &menu.list, &menu.content);
        assert_eq!(
            menu.browser.borrow().selected_target,
            Some(Target::Command(Command::Models))
        );
        assert!(!app.render().text().contains("/models"));
        menu.close(&app);

        let mut slash = SlashMenu::mount(&app, &shell);
        shell.draft.set_text("/");
        app.render();
        slash.refresh(&app, "/", false);
        assert!(app.render().text().contains("/connect"));
    }

    #[test]
    fn command_palette_opens_nested_settings_without_consuming_draft() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        shell.draft.set_text("retained draft");
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.open_commands(
            &app,
            FollowUpBehavior::Queue,
            FollowUpCapabilities::default(),
            false,
        );
        assert!(menu.backdrop.is_visible());
        assert_eq!(menu.browser.borrow().rows.len(), 9);
        menu.move_selection(&app, true);
        menu.move_selection(&app, true);
        assert!(matches!(menu.activate(&app), MenuAction::Stay));
        assert_eq!(menu.browser.borrow().rows[0].label, "Follow-up behavior");
        assert!(matches!(menu.activate(&app), MenuAction::Stay));
        assert_eq!(menu.browser.borrow().rows.len(), 2);
        assert!(menu.back(&app));
        assert_eq!(menu.browser.borrow().rows[0].label, "Follow-up behavior");
        assert!(menu.back(&app));
        assert_eq!(menu.browser.borrow().rows.len(), 9);
        assert_eq!(menu.browser.borrow().selected_index, 2);
        menu.close(&app);
        assert!(!menu.backdrop.is_visible());
        assert_eq!(shell.draft.text(), "retained draft");
    }

    #[test]
    fn work_mode_menu_shows_runtime_selection_and_can_select_build() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.set_mode(TuiWorkMode::Plan);
        assert!(menu.open_command(
            &app,
            Command::Mode,
            FollowUpBehavior::default(),
            FollowUpCapabilities::default(),
            false
        ));
        app.render();
        assert!(matches!(
            menu.activate(&app),
            MenuAction::SetMode(TuiWorkMode::Plan)
        ));
        menu.move_selection(&app, false);
        assert!(matches!(
            menu.activate(&app),
            MenuAction::SetMode(TuiWorkMode::Build)
        ));
        assert_eq!(Command::parse("/mode"), Some(Command::Mode));
        assert_eq!(Command::parse("draft /mode"), None);
        assert!(slash_query("draft /mode").is_none());
    }

    #[test]
    fn permissions_picker_exposes_the_selected_build_access() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.set_build_approval(TuiApprovalMode::Granular);
        menu.open_permissions(&app);
        let frame = app.render().text();
        assert!(frame.contains("✓ Granular"));
        assert!(frame.contains("Never"));
        assert!(!frame.contains("Danger Full Access"));
        assert!(matches!(
            menu.activate(&app),
            MenuAction::SetApprovalMode(TuiApprovalMode::Granular)
        ));
        menu.set_build_approval(TuiApprovalMode::Never);
        menu.open_permissions(&app);
        assert!(menu.browser.borrow().rows.iter().any(|row| {
            row.target == Target::ApprovalMode(TuiApprovalMode::Never)
                && row.description == "Never prompt; sandbox restrictions remain"
        }));
        assert_eq!(Command::parse("/permissions"), Some(Command::Permissions));
        assert_eq!(Command::parse("/sandbox"), Some(Command::Sandbox));
        assert!(command_rows(false, false)
            .iter()
            .any(|row| row.label == "Sandbox"));
    }

    #[test]
    fn permissions_picker_exposes_each_granular_category_switch() {
        let app = TestApp::new(88, 30);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.set_build_approval(TuiApprovalMode::Granular);
        menu.open_permissions(&app);

        let rows = menu.browser.borrow().rows.clone();
        let categories = [
            "Sandbox approval",
            "Rules",
            "Skill approval",
            "Permission requests",
            "MCP elicitations",
        ];
        for category in categories {
            assert!(rows.iter().any(|row| {
                row.label == format!("✓ {category}")
                    && row.category == "Granular approval"
                    && matches!(
                        row.target,
                        Target::ApprovalMode(TuiApprovalMode::GranularCategories(_))
                    )
            }));
        }

        let sandbox_disable = rows
            .iter()
            .find(|row| row.label == "✓ Sandbox approval")
            .expect("sandbox approval switch");
        assert_eq!(
            sandbox_disable.target,
            Target::ApprovalMode(TuiApprovalMode::GranularCategories(TuiGranularApprovals {
                sandbox_approval: false,
                rules: true,
                skill_approval: true,
                request_permissions: true,
                mcp_elicitations: true,
            }))
        );

        menu.set_build_approval(TuiApprovalMode::GranularCategories(TuiGranularApprovals {
            sandbox_approval: false,
            rules: true,
            skill_approval: false,
            request_permissions: false,
            mcp_elicitations: false,
        }));
        menu.open_permissions(&app);
        let rows = menu.browser.borrow().rows.clone();
        assert!(rows.iter().any(|row| row.label == "✓ Granular categories"));
        assert!(rows.iter().any(|row| row.label == "□ Sandbox approval"));
        assert!(rows.iter().any(|row| row.label == "✓ Rules"));
        assert!(rows.iter().any(|row| row.label == "□ Skill approval"));
    }

    #[test]
    fn approval_and_sandbox_pickers_change_separate_runtime_axes() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.set_build_approval(TuiApprovalMode::Untrusted);
        menu.set_build_sandbox(TuiSandboxScope::Workspace);
        menu.set_full_access_available(true);

        menu.open_permissions(&app);
        menu.move_selection(&app, true);
        assert!(matches!(
            menu.activate(&app),
            MenuAction::SetApprovalMode(TuiApprovalMode::OnRequest)
        ));
        assert_eq!(menu.build_sandbox, TuiSandboxScope::Workspace);
        menu.set_build_approval(TuiApprovalMode::OnRequest);

        menu.open_sandbox(&app);
        menu.navigate_list(&app, "end");
        app.render();
        assert!(matches!(
            menu.activate(&app),
            MenuAction::SetSandboxScope(TuiSandboxScope::DangerFullAccess)
        ));
        assert_eq!(menu.build_approval, TuiApprovalMode::OnRequest);
    }

    #[test]
    fn network_picker_is_independent_and_hides_unenforceable_full_access_restriction() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        assert_eq!(Command::parse("/network"), Some(Command::Network));

        menu.open_network(&app);
        let browser = menu.browser.borrow();
        assert!(browser
            .rows
            .iter()
            .any(|row| { row.target == Target::NetworkScope(TuiNetworkScope::Restricted) }));
        assert_eq!(
            browser.selected_target,
            Some(Target::NetworkScope(TuiNetworkScope::Default))
        );
        drop(browser);
        assert!(matches!(
            menu.activate(&app),
            MenuAction::SetNetworkScope(TuiNetworkScope::Default)
        ));

        menu.set_build_sandbox(TuiSandboxScope::DangerFullAccess);
        menu.open_network(&app);
        assert!(menu
            .browser
            .borrow()
            .rows
            .iter()
            .all(|row| { row.target != Target::NetworkScope(TuiNetworkScope::Restricted) }));
        assert!(menu
            .browser
            .borrow()
            .rows
            .iter()
            .any(|row| { row.target == Target::NetworkScope(TuiNetworkScope::Enabled) }));
    }

    #[test]
    fn external_sandbox_choice_discloses_the_caller_owned_boundary() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.set_build_sandbox(TuiSandboxScope::ExternalSandbox);

        menu.open_sandbox(&app);
        menu.navigate_list(&app, "end");
        let frame = app.render().text();
        assert!(frame.contains("✓ External Sandbox"));
        let browser = menu.browser.borrow();
        assert_eq!(
            browser.selected_target,
            Some(Target::SandboxScope(TuiSandboxScope::ExternalSandbox))
        );
        assert!(browser.rows.iter().any(|row| {
            row.target == Target::SandboxScope(TuiSandboxScope::ExternalSandbox)
                && row.description
                    == "Caller must enforce the outer sandbox; Rejentt does not verify it"
        }));
        assert!(browser.items[browser.selected_index].detail.is_visible());
        assert_eq!(
            browser.items[browser.selected_index].detail.text(),
            "Use caller-enforced outer sandbox; Rejentt does not verify it."
        );
        drop(browser);
        assert!(matches!(
            menu.activate(&app),
            MenuAction::SetSandboxScope(TuiSandboxScope::ExternalSandbox)
        ));
    }

    #[test]
    fn reasoning_picker_shows_only_verified_choices_and_preserves_the_draft() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        shell.draft.set_text("keep me");
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.show_reasoning(&app, vec![TuiReasoning::Default], TuiReasoning::Default);
        assert!(matches!(menu.activate(&app), MenuAction::Close));
        menu.show_reasoning(
            &app,
            vec![TuiReasoning::Default, TuiReasoning::Thinking],
            TuiReasoning::Thinking,
        );
        app.render();
        assert_eq!(menu.browser.borrow().rows.len(), 2);
        assert!(matches!(
            menu.activate(&app),
            MenuAction::SetReasoning(TuiReasoning::Thinking)
        ));
        menu.close(&app);
        assert_eq!(shell.draft.text(), "keep me");
        assert_eq!(Command::parse("/reasoning"), Some(Command::Reasoning));
        assert!(slash_query("draft /reasoning").is_none());
        assert!(!Command::Reasoning.allowed(true));
    }

    #[test]
    fn palette_descriptions_keys_and_slash_aliases_have_distinct_roles() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.open_commands(
            &app,
            FollowUpBehavior::Queue,
            FollowUpCapabilities::default(),
            false,
        );
        let frame = app.render().text();
        assert!(frame.contains("Switch model"));
        assert!(frame.contains("Choose a configured model."));
        assert!(!frame.contains("Check provider setup options."));
        assert!(!frame.contains("PgUp/PgDn"));
        assert!(frame.contains("Enter select"));
        assert!(!frame.contains("/models"));
        {
            let browser = menu.browser.borrow();
            assert!(browser.items[0].detail.is_visible());
            assert!(browser
                .items
                .iter()
                .skip(1)
                .all(|item| !item.detail.is_visible()));
            let first = &browser.items[0];
            let cells = app.render();
            let description = first.detail.rect();
            let title = first.label.rect();
            assert_eq!(description.screen_y, title.screen_y);
            assert_eq!(
                cells
                    .cell(description.screen_x as u32, description.screen_y as u32)
                    .unwrap()
                    .fg,
                crate::RejenttDark::MENU_ACTIVE_DESCRIPTION
            );
            assert_eq!(
                cells
                    .cell(title.screen_x as u32, title.screen_y as u32)
                    .unwrap()
                    .fg,
                app.theme().highlight_fg
            );
            assert_eq!(
                cells
                    .cell(title.screen_x as u32, title.screen_y as u32)
                    .unwrap()
                    .bg,
                crate::RejenttDark::MENU_HIGHLIGHT
            );
        }
        menu.move_selection(&app, true);
        let frame = app.render().text();
        assert!(frame.contains("Check provider setup options."));
        assert!(!frame.contains("Choose a configured model."));
    }

    #[test]
    fn searchable_dialogs_hide_redundant_titles_but_keep_options_and_disclosures() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.open_permissions(&app);
        app.render();
        let search = menu.input.rect().screen_y;
        assert!(!menu.heading.is_visible());
        assert!(search < menu.list.rect().screen_y);
        let frame = app.render().text();
        assert!(!frame.contains("Permissions"));
        assert_eq!(
            menu.browser.borrow().selected_target,
            Some(Target::ApprovalMode(TuiApprovalMode::OnRequest))
        );
        assert!(!menu.full_disclosure.is_visible());
        menu.move_selection(&app, false);
        app.render();
        assert_eq!(
            menu.browser.borrow().selected_target,
            Some(Target::ApprovalMode(TuiApprovalMode::Untrusted))
        );
        assert!(!menu.full_disclosure.is_visible());
        assert!(menu.input.is_focused());
        menu.open_mode(&app);
        app.render();
        assert!(!menu.heading.is_visible());
        assert!(menu.input.rect().screen_y < menu.list.rect().screen_y);
        assert!(menu.open_build_approval(&app, "example pending edit"));
        app.render();
        assert!(menu.heading.rect().screen_y < menu.input.rect().screen_y);
    }

    #[test]
    fn compact_permissions_put_only_one_description_on_the_highlighted_row() {
        let app = TestApp::new(47, 16);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.set_full_access_available(true);
        menu.open_permissions(&app);
        let frame = app.render().text();
        assert_eq!(
            menu.browser.borrow().selected_target,
            Some(Target::ApprovalMode(TuiApprovalMode::OnRequest))
        );
        assert!(!frame.contains("Danger Full Access"));
        assert_eq!(
            menu.browser
                .borrow()
                .items
                .iter()
                .filter(|row| row.detail.is_visible())
                .count(),
            1
        );
        menu.move_selection(&app, true);
        app.render();
        assert_eq!(
            menu.browser.borrow().selected_target,
            Some(Target::ApprovalMode(TuiApprovalMode::Granular))
        );
        assert_eq!(
            menu.browser
                .borrow()
                .items
                .iter()
                .filter(|row| row.detail.is_visible())
                .count(),
            1
        );
    }

    #[test]
    fn palette_command_alias_beats_fuzzy_description_without_slash() {
        let rows = command_rows(false, false);
        for query in ["models", "/models"] {
            let found = rows
                .iter()
                .filter_map(|row| row_score(row, query).map(|score| (row, score)))
                .max_by_key(|(_, score)| *score)
                .unwrap();
            assert_eq!(found.0.target, Target::Command(Command::Models));
        }
    }

    #[test]
    fn short_information_panel_keeps_the_full_notice_in_a_compact_frame() {
        let app = TestApp::new(80, 28);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.info(
            &app,
            "Run rejentt setup to configure a provider. No connection was tested.",
        );
        let frame = app.render().text();
        assert!(frame.contains("Run rejentt setup"));
        assert!(frame.contains("tested."));
        assert!(menu.panel.rect().height < 12.0);
    }

    #[test]
    fn contextual_search_and_preview_track_menu_focus_without_committing() {
        let app = TestApp::new(100, 30);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.open_commands(
            &app,
            FollowUpBehavior::Queue,
            FollowUpCapabilities::default(),
            false,
        );
        app.paste("permissions");
        app.render();
        assert!(matches!(menu.activate(&app), MenuAction::Stay));
        let frame = app.render().text();
        assert!(frame.contains("Search permissions"));
        assert!(!frame.contains("Search commands"));
        assert_eq!(
            menu.browser.borrow().selected_target,
            Some(Target::ApprovalMode(TuiApprovalMode::OnRequest))
        );

        menu.move_selection(&app, true);
        let frame = app.render().text();
        assert!(frame.contains("Use the granular approval categories."));
        assert_eq!(menu.build_approval, TuiApprovalMode::OnRequest);

        app.paste("zzzz");
        let frame = app.render().text();
        assert!(frame.contains("No results found"));
        assert!(
            menu.browser
                .borrow()
                .items
                .iter()
                .filter(|row| row.detail.is_visible())
                .count()
                <= 1
        );
        assert!(matches!(menu.activate(&app), MenuAction::Stay));

        assert!(menu.back(&app));
        app.render();
        assert_eq!(menu.input.value(), "permissions");
        assert_eq!(menu.browse_view, BrowseView::Commands);
        assert!(matches!(
            menu.browser.borrow().selected(0),
            Some(Target::Command(Command::Permissions))
        ));
    }

    #[test]
    fn async_reasoning_menu_restores_command_search_on_escape() {
        let app = TestApp::new(100, 30);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.open_commands(
            &app,
            FollowUpBehavior::Queue,
            FollowUpCapabilities::default(),
            false,
        );
        app.paste("reasoning");
        app.render();
        assert!(matches!(menu.activate(&app), MenuAction::OpenReasoning));
        menu.open_reasoning_wait(&app, "Checking model options…");
        menu.show_reasoning(
            &app,
            vec![TuiReasoning::Default, TuiReasoning::Thinking],
            TuiReasoning::Default,
        );
        assert!(menu.back(&app));
        assert_eq!(menu.browse_view, BrowseView::Commands);
        assert_eq!(menu.input.value(), "reasoning");
    }

    #[test]
    fn reasoning_only_shows_choices_reported_by_the_runtime() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.show_reasoning(
            &app,
            vec![TuiReasoning::Default, TuiReasoning::Thinking],
            TuiReasoning::Thinking,
        );
        let frame = app.render().text();
        assert!(frame.contains("Search reasoning options"));
        assert!(frame.contains("✓ Thinking"));
        assert!(frame.contains("Enable model reasoning."));
        assert!(!frame.contains("Off"));
    }

    #[test]
    fn danger_full_access_choice_discloses_scope_and_refuses_hidden_disclosure() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.open_sandbox(&app);
        assert!(!app.render().text().contains("Danger Full Access"));
        menu.set_full_access_available(true);
        menu.set_build_sandbox(TuiSandboxScope::DangerFullAccess);
        menu.open_sandbox(&app);
        let frame = app.render().text();
        assert!(frame.contains("Danger Full Access"));
        assert!(frame.contains("Danger Full Access: no sandbox."));
        assert!(frame.contains("changes, or this session closes."));
        app.resize(44, 15);
        menu.resize_with_app(&app, 44, 15);
        assert!(!app
            .render()
            .text()
            .contains("Danger Full Access: no sandbox."));
        assert!(menu.browser.borrow().matches.iter().all(|&index| {
            menu.browser.borrow().rows[index].target
                != Target::SandboxScope(TuiSandboxScope::DangerFullAccess)
        }));
        app.resize(44, 16);
        menu.resize_with_app(&app, 44, 16);
        menu.navigate_list(&app, "end");
        let frame = app.render().text();
        assert!(frame.contains("Danger Full Access: no sandbox."));
        assert!(frame.contains("changes, or this session closes."));
        assert!(matches!(
            menu.activate(&app),
            MenuAction::SetSandboxScope(TuiSandboxScope::DangerFullAccess)
        ));
    }

    #[test]
    fn build_approval_requires_explicit_input_and_resets_for_each_request() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.open_build_approval(&app, "Create notes.txt");
        app.render();
        assert!(matches!(
            menu.activate(&app),
            MenuAction::ApproveBuild(false)
        ));
        menu.input.set_value("approve");
        assert!(matches!(
            menu.activate(&app),
            MenuAction::ApproveBuild(true)
        ));
        menu.open_build_approval(&app, "Modify README.md");
        app.render();
        assert!(matches!(
            menu.activate(&app),
            MenuAction::ApproveBuild(false)
        ));
    }

    #[test]
    fn smallest_actionable_build_dialog_shows_the_whole_bounded_preview() {
        let app = TestApp::new(36, 14);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        let preview = format!("START{}END", "x".repeat(92));
        assert!(menu.open_build_approval(&app, &preview));
        let frame = app.render();
        let all_rows = (0..14).map(|y| frame.row(y)).collect::<Vec<_>>().join("\n");
        assert!(all_rows.contains("START") && all_rows.contains("END"));
        assert_eq!(all_rows.bytes().filter(|b| *b == b'x').count(), 92);
        menu.input.set_value("approve");
        app.resize(35, 14);
        menu.resize(35, 14);
        assert!(matches!(
            menu.activate(&app),
            MenuAction::ApproveBuild(false)
        ));
    }

    #[test]
    fn clickable_escape_backs_out_of_nested_menu() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let menu = Rc::new(RefCell::new(ProviderMenu::mount(&app, &shell)));
        menu.borrow_mut().open_settings(
            &app,
            FollowUpBehavior::default(),
            FollowUpCapabilities::default(),
        );
        menu.borrow_mut().activate(&app);
        let weak = Rc::downgrade(&menu);
        menu.borrow().on_escape(move |app| {
            let menu = weak.upgrade().unwrap();
            assert!(menu.borrow_mut().back(app));
        });
        app.render();
        let escape = menu.borrow().escape.rect();
        app.click(escape.screen_x as u16, escape.screen_y as u16);
        app.render();
        assert_eq!(menu.borrow().browse_view, BrowseView::Settings);
        assert!(!menu.borrow().heading.is_visible());
        assert!(menu.borrow().is_open());
    }

    #[test]
    fn slash_completion_shares_commands_and_keeps_editor_focus() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut slash = SlashMenu::mount(&app, &shell);
        shell.draft.set_text("/");
        slash.refresh(&app, "/", false);
        assert!(slash.is_open());
        assert_eq!(slash.selected(), Some(Command::Connect));
        slash.move_selection(&app, true);
        assert_eq!(slash.selected(), Some(Command::Models));
        assert_eq!(
            slash
                .browser
                .borrow()
                .items
                .iter()
                .enumerate()
                .filter(|(_, row)| row.detail.is_visible())
                .map(|(index, _)| index)
                .collect::<Vec<_>>(),
            vec![1]
        );
        shell.draft.set_text("/set");
        slash.refresh(&app, "/set", false);
        assert_eq!(slash.selected(), Some(Command::Settings));
        assert!(shell.draft.is_focused());
        slash.refresh(&app, "/connect", true);
        assert_eq!(slash.selected(), None);
        slash.close(&app);
        assert_eq!(shell.draft.text(), "/set");
        assert_eq!(Command::parse("/model"), Some(Command::Models));
        for literal in [" /settings", "\t/settings", "\n/settings"] {
            assert_eq!(Command::parse(literal), None, "{literal:?}");
        }
        assert_eq!(Command::parse("/settings "), Some(Command::Settings));
        assert!(slash_query("/tmp/path").is_none());
        assert!(slash_query("read /settings").is_none());
    }

    #[test]
    fn slash_selection_has_gray_background_and_blue_active_description() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut slash = SlashMenu::mount(&app, &shell);
        app.render();
        shell.draft.set_text("/");
        slash.refresh(&app, "/", false);
        for active in 0..=1 {
            let frame = app.render();
            let browser = slash.browser.borrow();
            for (index, row) in browser.items.iter().take(2).enumerate() {
                let rect = row.container.rect();
                let first = frame
                    .cell(rect.screen_x as u32, rect.screen_y as u32)
                    .unwrap();
                assert_eq!(
                    first.bg,
                    if index == active {
                        crate::RejenttDark::MENU_HIGHLIGHT
                    } else {
                        app.theme().surface
                    }
                );
                assert_eq!(row.label.rect().screen_x - rect.screen_x, 2.0);
                assert_eq!(row.detail.is_visible(), index == active);
                if index == active {
                    let detail = row.detail.rect();
                    let cell = frame
                        .cell(detail.screen_x as u32, detail.screen_y as u32)
                        .unwrap();
                    assert_eq!(cell.fg, crate::RejenttDark::MENU_ACTIVE_DESCRIPTION);
                    assert!(!cell.attributes.contains(Attributes::BOLD));
                }
                for widget in [&row.label, &row.detail] {
                    let rect = widget.rect();
                    let cell = frame
                        .cell(rect.screen_x as u32, rect.screen_y as u32)
                        .unwrap();
                    assert!(!cell.attributes.contains(Attributes::BOLD));
                }
            }
            drop(browser);
            if active == 0 {
                slash.move_selection(&app, true);
            }
        }
        assert_eq!(shell.draft.text(), "/");
        assert!(shell.draft.is_focused());
    }

    #[test]
    fn centered_menu_uses_the_same_gray_background_and_active_description() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.open_commands(
            &app,
            FollowUpBehavior::Queue,
            FollowUpCapabilities::default(),
            false,
        );
        for active in 0..=1 {
            let frame = app.render();
            let browser = menu.browser.borrow();
            assert!(browser.items.len() >= 2);
            for (index, row) in browser.items.iter().take(2).enumerate() {
                let rect = row.container.rect();
                let first = frame
                    .cell(rect.screen_x as u32, rect.screen_y as u32)
                    .unwrap();
                assert_eq!(
                    first.bg,
                    if index == active {
                        crate::RejenttDark::MENU_HIGHLIGHT
                    } else {
                        app.theme().surface
                    }
                );
                assert_eq!(row.label.rect().screen_x - rect.screen_x, 2.0);
                assert_eq!(row.detail.is_visible(), index == active);
                if index == active {
                    let detail = row.detail.rect();
                    let cell = frame
                        .cell(detail.screen_x as u32, detail.screen_y as u32)
                        .unwrap();
                    assert_eq!(cell.fg, crate::RejenttDark::MENU_ACTIVE_DESCRIPTION);
                    assert!(!cell.attributes.contains(Attributes::BOLD));
                }
                let rect = row.label.rect();
                let cell = frame
                    .cell(rect.screen_x as u32, rect.screen_y as u32)
                    .unwrap();
                assert!(!cell.attributes.contains(Attributes::BOLD));
            }
            drop(browser);
            if active == 0 {
                menu.move_selection(&app, true);
            }
        }
    }

    #[test]
    fn slash_detail_leaves_two_cells_at_the_right_edge() {
        for (cols, rows) in [(140, 36), (47, 16)] {
            let app = TestApp::new(cols, rows);
            let shell = Shell::mount(&app, Path::new("/workspace"), None);
            app.render();
            let mut slash = SlashMenu::mount(&app, &shell);
            shell.draft.set_text("/");
            slash.refresh(&app, "/", false);
            app.render();
            let browser = slash.browser.borrow();
            let row = browser.items.first().unwrap();
            let item = row.container.rect();
            let detail = row.detail.rect();
            assert!(detail.width > 0.0);
            assert_eq!(
                item.screen_x + f64::from(item.width) - detail.screen_x - f64::from(detail.width),
                2.0
            );
            assert_eq!(shell.draft.text(), "/");
            assert!(shell.draft.is_focused());
        }
    }

    #[test]
    fn slash_overlay_does_not_reflow_the_composer_or_transcript() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut slash = SlashMenu::mount(&app, &shell);
        app.render();
        let before_composer = shell.composer.rect();
        let before_transcript = shell.transcript.rect();
        shell.draft.set_text("/");
        slash.refresh(&app, "/", false);
        app.render();
        shell.layout_slash(app.size().1);
        app.render();
        let anchor = shell.composer.rect();
        let popup = shell.slash_slot.rect();
        assert_eq!(anchor.screen_y, before_composer.screen_y);
        assert_eq!(anchor.width, before_composer.width);
        assert_eq!(shell.transcript.rect().height, before_transcript.height);
        assert_eq!(popup.width, anchor.width);
        assert_eq!(popup.screen_y + f64::from(popup.height), anchor.screen_y);
        assert_eq!(popup.screen_x, anchor.screen_x);
        assert!(popup.height <= 10.0);
        slash.close(&app);
        assert!(!shell.slash_slot.is_visible());
    }

    #[test]
    fn same_query_preserves_target_when_rows_change() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut slash = SlashMenu::mount(&app, &shell);
        slash.refresh(&app, "/", false);
        slash.move_selection(&app, true);
        assert_eq!(slash.selected(), Some(Command::Models));
        slash.browser.borrow_mut().rows.reverse();
        Browser::filter(&slash.browser, &app, "/", &slash.list, &slash.content);
        assert_eq!(slash.selected(), Some(Command::Models));
    }

    #[test]
    fn model_picker_preserves_profile_route_instead_of_catalog_id() {
        let index = rejentt::catalog_data::embedded_model_index().unwrap();
        let models = index.for_catalog_provider("cerebras").iter().collect();
        let groups = [SessionModelGroup {
            provider_id: "my-cerebras".into(),
            label: "Cerebras".into(),
            catalog_provider_id: Some("cerebras".into()),
            connection_binding: None,
            models,
        }];
        let rows = model_rows(&groups, Some("cerebras"));
        assert!(!rows.is_empty());
        assert!(rows.iter().all(|row| matches!(&row.target,
            Target::Model(route) if route.provider == "my-cerebras"
                && index.get("cerebras", &route.model).is_some()
        )));
        assert!(model_rows(&groups, Some("openai")).is_empty());
    }

    #[test]
    fn weighted_search_prefers_titles_and_accepts_slash_aliases() {
        let rows = command_rows(false, false);
        assert!(row_score(&rows[0], "model").unwrap() > 0);
        assert_eq!(Command::parse("/model"), Some(Command::Models));
        assert!(row_score(&rows[0], "/model").is_some());
        assert!(
            match_score("OpenRouter", "open").unwrap() > match_score("OpenRouter", "opr").unwrap()
        );
        let title = Row {
            label: "Settings".into(),
            category: String::new(),
            description: String::new(),
            target: Target::Command(Command::Settings),
        };
        let supplemental = Row {
            label: "Other".into(),
            category: "Settings".into(),
            description: String::new(),
            target: Target::Command(Command::Connect),
        };
        assert!(row_score(&title, "settings") > row_score(&supplemental, "settings"));
    }

    #[test]
    fn provider_grouping_and_search_are_based_on_identity() {
        assert_eq!(provider_category("gemini"), "Popular");
        assert_eq!(provider_category("openai"), "Popular");
        assert_eq!(provider_category("azure"), "Services");
        assert!(matches_query("OpenRouter", "opr"));
        assert!(!matches_query("Azure", "op"));
    }
}
