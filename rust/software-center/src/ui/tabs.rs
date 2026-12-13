//! Primary tab navigation and the interface implemented by each view.
#[path = "tab_sources.rs"] pub mod tab_sources;
#[path = "tab_installed.rs"] pub mod tab_installed;
#[path = "tab_categories.rs"] pub mod tab_categories;
#[path = "docs_dialog.rs"] pub mod docs_dialog;
#[path = "update_all.rs"] pub mod update_all;
#[path = "history.rs"] pub mod history;
#[path = "settings.rs"] pub mod settings;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{Frame, layout::Rect, style::Color};
use super::{hints, App, Effect, Event};
#[path = "tab_browse.rs"] pub mod tab_browse; #[path = "tab_search.rs"] pub mod tab_search; #[path = "details.rs"] pub mod details; #[path = "review.rs"] pub mod review;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tab { #[default] Browse, Search, Installed, Categories, Updates, Sources }
impl Tab {
    pub const ALL: [Self; 6] = [Self::Browse, Self::Search, Self::Installed, Self::Categories, Self::Updates, Self::Sources];
    pub fn title(self) -> &'static str { match self { Self::Browse => "Browse", Self::Search => "Search", Self::Installed => "Installed", Self::Categories => "Categories", Self::Updates => "Updates", Self::Sources => "Sources" } }
    pub fn switch(self, key: KeyEvent) -> Self {
        let index = Self::ALL.iter().position(|tab| *tab == self).unwrap_or(0);
        let previous = matches!(key.code, KeyCode::Left | KeyCode::BackTab) || (key.code == KeyCode::Tab && key.modifiers.contains(KeyModifiers::SHIFT));
        if previous { Self::ALL[(index + 5) % 6] }
        else if matches!(key.code, KeyCode::Right | KeyCode::Tab) { Self::ALL[(index + 1) % 6] }
        else { self }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action { None, Close, Quit, OpenHelp, OpenMore, OpenSettings, OpenHistory, Update(Effect) }
pub trait TabView {
    fn title(&self) -> &'static str;
    fn render(&self, f: &mut Frame<'_>, area: Rect);
    fn handle_key(&mut self, key: KeyEvent) -> Action;
    fn hints(&self) -> &'static str;
}
/// Adapter for the existing update state; callers dispatch returned effects to its worker.
pub struct UpdatesView { pub app: App, pub foreground: Color, pub background: Color, pub accent: Color, pub primary: Color }
impl TabView for UpdatesView {
    fn title(&self) -> &'static str { "Updates" }
    fn render(&self, f: &mut Frame<'_>, area: Rect) {
        // The legacy renderer uses the whole frame. Render into a viewport-sized
        // buffer so the adapter honors the rectangle supplied by the shell.
        let Ok(mut terminal) = ratatui::Terminal::new(ratatui::backend::TestBackend::new(area.width, area.height)) else { return; };
        if terminal.draw(|frame| super::draw(frame, &self.app, self.foreground, self.background, self.accent, self.primary)).is_err() { return; }
        let source = terminal.backend().buffer();
        let target = f.buffer_mut();
        let clipped = area.intersection(target.area);
        for y in clipped.y..clipped.y.saturating_add(clipped.height) {
            for x in clipped.x..clipped.x.saturating_add(clipped.width) {
                target[(x, y)].clone_from(&source[(x - area.x, y - area.y)]);
            }
        }
    }
    fn handle_key(&mut self, key: KeyEvent) -> Action {
        let modal = !matches!(self.app.screen, super::Screen::Main);
        let event = match key.code {
            KeyCode::Char('?') => return Action::OpenHelp,
            KeyCode::Char('m') if !modal => return Action::OpenMore,
            KeyCode::Up => Event::Up, KeyCode::Down => Event::Down,
            KeyCode::Tab | KeyCode::BackTab if modal => Event::Tab,
            KeyCode::Char(' ') => Event::Space, KeyCode::Char('a') => Event::All,
            KeyCode::Char('s') => Event::Security, KeyCode::Char('i') => Event::Info,
            KeyCode::Enter if modal => Event::Accept, KeyCode::Enter => Event::Info,
            KeyCode::Char('u') => Event::Update, KeyCode::Char('U') | KeyCode::Char('f') => Event::Full,
            KeyCode::Char('r') => Event::Refresh, KeyCode::Esc => Event::Cancel,
            KeyCode::Char('q') => Event::Quit, _ => return Action::None,
        };
        match self.app.event(event) { Effect::None => Action::None, effect => Action::Update(effect) }
    }
    fn hints(&self) -> &'static str { if matches!(self.app.screen, super::Screen::ConfirmFull | super::Screen::Preview(_)) { hints::REVIEW } else { hints::UPDATES } }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registered_views_implement_tab_view() {
        fn check<T: TabView>() {}
        check::<tab_browse::BrowseView>();
        check::<tab_search::SearchView>();
        check::<tab_installed::InstalledView>();
        check::<tab_categories::CategoriesView>();
        check::<UpdatesView>();
        check::<tab_sources::SourcesView>();
        check::<update_all::UpdateAll>();
        check::<history::History>();
        check::<settings::Settings>();
    }
    #[test]
    fn switches_in_both_directions_and_wraps() {
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
        assert_eq!(Tab::Browse.switch(key(KeyCode::Left)), Tab::Sources);
        assert_eq!(Tab::Sources.switch(key(KeyCode::Tab)), Tab::Browse);
        assert_eq!(Tab::Browse.switch(key(KeyCode::Down)), Tab::Browse);
        assert_eq!(Tab::Search.switch(KeyEvent::new(KeyCode::Tab, KeyModifiers::SHIFT)), Tab::Browse);
    }
}
