//! Tab shell. The caller owns worker dispatch and applies its replies to updates.
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::{Frame, layout::{Constraint, Layout}, style::{Modifier, Style}, text::{Line, Span}, widgets::Paragraph};
use super::{help, Screen, theme::Theme, loader::{Loader, LoadReply}, tabs::{self, Action, Tab, TabView}};
use crate::catalog;

// Titles are ASCII; separators occupy three terminal columns.
fn tab_positions() -> Vec<(Tab, u16, u16)> {
    let mut x = 0u16;
    Tab::ALL.into_iter().map(|tab| {
        let start = x;
        let end = start.saturating_add(tab.title().len() as u16);
        x = end.saturating_add(3);
        (tab, start, end)
    }).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Overlay { Help, More, Settings, History, UpdateAll }

pub struct TabApp {
    pub tab: Tab,
    loader: Loader,
    pub browse: tabs::tab_browse::BrowseView,
    pub search: tabs::tab_search::SearchView,
    pub installed: tabs::tab_installed::InstalledView,
    pub categories: tabs::tab_categories::CategoriesView,
    pub updates: tabs::UpdatesView,
    pub sources: tabs::tab_sources::SourcesView,
    more: help::More,
    settings: tabs::settings::Settings,
    history: tabs::history::History,
    update_all: tabs::update_all::UpdateAll,
    overlay: Option<Overlay>,
    previous_overlay: Option<Overlay>,
}
impl TabApp {
    pub fn new(theme: &Theme, demo: bool) -> Self {
        Self {
            tab: Tab::Updates, loader: Loader::new(demo),
            browse: Default::default(), search: Default::default(), installed: { let mut view = tabs::tab_installed::InstalledView::default(); view.demo = demo; view },
            categories: Default::default(), sources: Default::default(),
            updates: tabs::UpdatesView { app: Default::default(), foreground: theme.fg, background: theme.bg, accent: theme.accent, primary: theme.primary },
            more: Default::default(), settings: Default::default(), history: Default::default(),
            update_all: Default::default(), overlay: None, previous_overlay: None,
        }
    }
    fn enter_tab(&mut self, tab: Tab) {
        self.tab = tab;
        match tab {
            Tab::Browse | Tab::Search | Tab::Categories => self.loader.request_catalog(),
            Tab::Installed => self.loader.request_installed(),
            Tab::Sources => self.loader.request_sources(),
            Tab::Updates => {},
        }
    }
    pub fn poll(&mut self) -> bool {
        let replies = self.loader.poll();
        let changed = !replies.is_empty();
        for reply in replies {
            match reply {
                LoadReply::Catalog(result) => {
                    self.categories.categories = catalog::categories_from(&result.apps);
                    self.categories.cursor = self.categories.cursor.min(self.categories.categories.len().saturating_sub(1));
                    let count = self.categories.categories.get(self.categories.cursor).map_or(0, |c| c.apps.len());
                    self.categories.app_cursor = self.categories.app_cursor.min(count.saturating_sub(1));
                    if self.categories.categories.is_empty() { self.categories.opened = false; }
                    self.categories.failed_sources = result.failed_sources.clone();
                    self.categories.error = None;
                    let entries: Vec<_> = result.apps.into_iter().map(|app| app.entry).collect();
                    self.browse.entries = entries.clone();
                    self.browse.failed_sources = result.failed_sources.clone();
                    self.browse.error = None;
                    self.browse.selected = self.browse.selected.min(self.browse.entries.len().saturating_sub(1));
                    self.search.browse.entries = entries;
                    self.search.browse.failed_sources = result.failed_sources;
                    self.search.browse.error = None;
                    let query = self.search.query.to_lowercase();
                    let matches = self.search.browse.entries.iter().filter(|e| e.name.to_lowercase().contains(&query) || e.summary.to_lowercase().contains(&query) || e.id.to_lowercase().contains(&query)).count();
                    self.search.browse.selected = self.search.browse.selected.min(matches.saturating_sub(1));
                }
                LoadReply::Installed(result) => {
                    self.installed.items = result.items;
                    self.installed.failed_sources = result.failed_sources;
                    self.installed.error = None;
                    self.installed.cursor = self.installed.cursor.min(self.installed.items.len().saturating_sub(1));
                    self.installed.plan = None;
                }
                LoadReply::Sources(result) => {
                    self.sources = tabs::tab_sources::SourcesView::new(result.sources);
                    self.sources.failed_sources = result.failed;
                }
            }
        }
        changed
    }
    pub fn apply_update_effect_target(&mut self) -> &mut super::App { &mut self.updates.app }
    pub fn updates_mouse_active(&self) -> bool { self.tab == Tab::Updates && self.overlay.is_none() }
    pub fn handle_mouse(&mut self, ev: MouseEvent, width: u16, height: u16) -> Action {
        if ev.column >= width || ev.row >= height { return Action::None; }
        match ev.kind {
            MouseEventKind::Down(MouseButton::Left) if ev.row == 0 && self.overlay.is_none() => {
                if let Some((tab, _, _)) = tab_positions().into_iter().find(|(_, start, end)| ev.column >= *start && ev.column < *end) {
                    if tab != self.tab { self.enter_tab(tab); }
                }
                Action::None
            }
            MouseEventKind::ScrollUp if ev.row > 0 => self.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE)),
            MouseEventKind::ScrollDown if ev.row > 0 => self.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)),
            _ => Action::None,
        }
    }
    fn view(&self) -> &dyn TabView {
        match self.tab { Tab::Browse => &self.browse, Tab::Search => &self.search,
            Tab::Installed => &self.installed, Tab::Categories => &self.categories,
            Tab::Updates => &self.updates, Tab::Sources => &self.sources }
    }
    fn view_mut(&mut self) -> &mut dyn TabView {
        match self.tab { Tab::Browse => &mut self.browse, Tab::Search => &mut self.search,
            Tab::Installed => &mut self.installed, Tab::Categories => &mut self.categories,
            Tab::Updates => &mut self.updates, Tab::Sources => &mut self.sources }
    }
    fn navigating_view(&self) -> bool {
        match self.tab {
            Tab::Browse => self.browse.details.is_none(),
            Tab::Search => !self.search.editing && self.search.browse.details.is_none(),
            Tab::Installed => self.installed.is_list(),
            Tab::Categories => !self.categories.opened,
            Tab::Updates => matches!(self.updates.app.screen, Screen::Main),
            Tab::Sources => self.sources.is_list(),
        }
    }
    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        if key.kind == KeyEventKind::Release { return Action::None; }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) { return Action::Quit; }
        let action = match self.overlay {
            Some(Overlay::Help) => help::help_key(key),
            Some(Overlay::More) => self.more.handle_key(key),
            Some(Overlay::Settings) => self.settings.handle_key(key),
            Some(Overlay::History) => self.history.handle_key(key),
            Some(Overlay::UpdateAll) => self.update_all.handle_key(key),
            None => {
                if self.navigating_view() && matches!(key.code, KeyCode::Tab | KeyCode::BackTab | KeyCode::Left | KeyCode::Right) {
                    let next = self.tab.switch(key);
                    if next != self.tab { self.enter_tab(next); }
                    return Action::None;
                }
                if self.tab == Tab::Updates && self.navigating_view() && key.code == KeyCode::Char('U') {
                    self.update_all.load(); self.overlay = Some(Overlay::UpdateAll); return Action::None;
                }
                self.view_mut().handle_key(key)
            }
        };
        match action {
            Action::Close => { self.overlay = self.previous_overlay.take(); Action::None },
            Action::OpenHelp => { self.previous_overlay = self.overlay; self.overlay = Some(Overlay::Help); Action::None },
            Action::OpenMore => { self.overlay = Some(Overlay::More); Action::None },
            Action::OpenSettings => { self.settings.load(); self.overlay = Some(Overlay::Settings); Action::None },
            Action::OpenHistory => { self.history.load(); self.overlay = Some(Overlay::History); Action::None },
            other => other,
        }
    }
    pub fn render(&self, frame: &mut Frame<'_>) {
        let areas = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).split(frame.area());
        let mut spans = Vec::new();
        for (index, (tab, _, _)) in tab_positions().into_iter().enumerate() {
            if index > 0 { spans.push(Span::raw(" │ ")); }
            let style = if tab == self.tab { Style::default().fg(self.updates.accent).add_modifier(Modifier::BOLD) } else { Style::default() };
            spans.push(Span::styled(tab.title(), style));
        }
        frame.render_widget(Paragraph::new(Line::from(spans)), areas[0]);
        match self.overlay {
            Some(Overlay::Help) => help::render_help(frame, areas[1]),
            Some(Overlay::More) => self.more.render(frame, areas[1]),
            Some(Overlay::Settings) => self.settings.render(frame, areas[1]),
            Some(Overlay::History) => self.history.render(frame, areas[1]),
            Some(Overlay::UpdateAll) => self.update_all.render(frame, areas[1]),
            None => {
                let loading_empty = match self.tab {
                    Tab::Browse => self.loader.is_pending(0) && self.browse.entries.is_empty(),
                    Tab::Search => self.loader.is_pending(0) && self.search.browse.entries.is_empty(),
                    Tab::Categories => self.loader.is_pending(0) && self.categories.categories.is_empty(),
                    Tab::Installed => self.loader.is_pending(1) && self.installed.items.is_empty(),
                    Tab::Sources => self.loader.is_pending(2) && self.sources.sources.is_empty(),
                    Tab::Updates => false,
                };
                if loading_empty { frame.render_widget(Paragraph::new("Loading..."), areas[1]); }
                else { self.view().render(frame, areas[1]); }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::style::Color;
    fn app() -> TabApp { TabApp::new(&Theme { fg: Color::White, bg: Color::Black, accent: Color::Cyan, primary: Color::Green, warning: None }, true) }
    fn key(code: KeyCode) -> KeyEvent { KeyEvent::new(code, KeyModifiers::NONE) }
    #[test]
    fn all_tabs_have_views_and_switch_in_order() {
        let mut app = app();
        for tab in Tab::ALL { app.tab = tab; assert_eq!(app.view().title(), tab.title()); app.handle_key(key(KeyCode::Right)); assert_eq!(app.tab, tab.switch(key(KeyCode::Right))); }
        app.tab = Tab::Browse; app.handle_key(key(KeyCode::BackTab)); assert_eq!(app.tab, Tab::Sources);
    }
    #[test]
    fn help_closes_and_quit_works_in_overlay() {
        let mut app = app(); app.handle_key(key(KeyCode::Char('?'))); assert_eq!(app.overlay, Some(Overlay::Help));
        assert_eq!(app.handle_key(key(KeyCode::Char('q'))), Action::Quit);
        app.handle_key(key(KeyCode::Esc)); assert_eq!(app.overlay, None);
        assert_eq!(app.handle_key(key(KeyCode::Char('q'))), Action::Update(super::super::Effect::Quit));
    }
    fn wait_for_reply(app: &mut TabApp) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !app.poll() {
            assert!(std::time::Instant::now() < deadline, "loader timed out");
            std::thread::yield_now();
        }
    }
    fn mouse(kind: MouseEventKind, column: u16, row: u16) -> MouseEvent {
        MouseEvent { kind, column, row, modifiers: KeyModifiers::NONE }
    }
    #[test]
    fn catalog_reply_populates_all_catalog_views_and_clamps_selection() {
        let mut app = app();
        app.browse.error = Some("old".into());
        app.search.browse.error = Some("old".into());
        app.categories.error = Some("old".into());
        app.browse.selected = 999; app.search.browse.selected = 999;
        app.categories.cursor = 999; app.categories.app_cursor = 999;
        app.enter_tab(Tab::Browse);
        wait_for_reply(&mut app);
        assert_eq!(app.browse.entries.len(), 6);
        assert_eq!(app.search.browse.entries.len(), 6);
        assert_eq!(app.categories.categories.len(), 3);
        assert_eq!(app.browse.selected, 5);
        assert_eq!(app.search.browse.selected, 5);
        assert!(app.categories.cursor < app.categories.categories.len());
        assert!(app.categories.app_cursor < app.categories.categories[app.categories.cursor].apps.len());
        assert!(app.browse.error.is_none() && app.search.browse.error.is_none() && app.categories.error.is_none());
        assert!(!app.browse.failed_sources.is_empty());
    }
    #[test]
    fn inventory_loads_on_entry() {
        let mut app = app();
        app.installed.error = Some("old".into());
        app.enter_tab(Tab::Installed); wait_for_reply(&mut app);
        assert!(!app.installed.items.is_empty());
        assert!(app.installed.error.is_none());
        app.sources.error = Some("old".into());
        app.enter_tab(Tab::Sources); wait_for_reply(&mut app);
        assert!(!app.sources.sources.is_empty());
        assert!(app.sources.error.is_none());
    }
    #[test]
    fn tab_clicks_and_scroll_route_to_views() {
        let mut tabs_app = app();
        for (tab, start, end) in tab_positions() {
            assert_eq!(tabs_app.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), start, 0), 100, 20), Action::None);
            assert_eq!(tabs_app.tab, tab);
            assert!(end > start);
        }
        let mut app = app();
        app.enter_tab(Tab::Browse); wait_for_reply(&mut app);
        app.handle_mouse(mouse(MouseEventKind::ScrollDown, 2, 2), 100, 20);
        assert_eq!(app.browse.selected, 1);
        app.handle_mouse(mouse(MouseEventKind::ScrollUp, 2, 2), 100, 20);
        assert_eq!(app.browse.selected, 0);
        app.enter_tab(Tab::Updates);
        assert!(app.updates_mouse_active());
        app.overlay = Some(Overlay::Help);
        assert!(!app.updates_mouse_active());
    }

}
