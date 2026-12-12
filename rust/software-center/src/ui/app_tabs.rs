//! Tab shell. The caller owns worker dispatch and applies its replies to updates.
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::{Frame, layout::{Constraint, Layout}, style::{Modifier, Style}, widgets::Tabs};
use super::{help, Screen, theme::Theme, tabs::{self, Action, Tab, TabView}};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Overlay { Help, More, Settings, History, UpdateAll }

pub struct TabApp {
    pub tab: Tab,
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
    pub fn new(theme: &Theme) -> Self {
        Self {
            tab: Tab::Updates,
            browse: Default::default(), search: Default::default(), installed: Default::default(),
            categories: Default::default(), sources: Default::default(),
            updates: tabs::UpdatesView { app: Default::default(), foreground: theme.fg, background: theme.bg, accent: theme.accent, primary: theme.primary },
            more: Default::default(), settings: Default::default(), history: Default::default(),
            update_all: Default::default(), overlay: None, previous_overlay: None,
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
                    self.tab = self.tab.switch(key);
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
        let selected = Tab::ALL.iter().position(|tab| *tab == self.tab).unwrap_or(0);
        let bar = Tabs::new(Tab::ALL.iter().map(|tab| tab.title()).collect::<Vec<_>>())
            .select(selected).highlight_style(Style::default().fg(self.updates.accent).add_modifier(Modifier::BOLD));
        frame.render_widget(bar, areas[0]);
        match self.overlay {
            Some(Overlay::Help) => help::render_help(frame, areas[1]),
            Some(Overlay::More) => self.more.render(frame, areas[1]),
            Some(Overlay::Settings) => self.settings.render(frame, areas[1]),
            Some(Overlay::History) => self.history.render(frame, areas[1]),
            Some(Overlay::UpdateAll) => self.update_all.render(frame, areas[1]),
            None => self.view().render(frame, areas[1]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::style::Color;
    fn app() -> TabApp { TabApp::new(&Theme { fg: Color::White, bg: Color::Black, accent: Color::Cyan, primary: Color::Green, warning: None }) }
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
}
