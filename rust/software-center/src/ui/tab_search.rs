//! Search over the host-provided catalog, preserving source variants.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use super::{Action, TabView, tab_browse::BrowseView};

#[derive(Default)]
pub struct SearchView { pub browse: BrowseView, pub query: String, pub editing: bool }
impl SearchView {
    fn matches(&self) -> Vec<usize> {
        let q = self.query.to_lowercase();
        self.browse.entries.iter().enumerate().filter(|(_, e)| e.name.to_lowercase().contains(&q) || e.summary.to_lowercase().contains(&q) || e.id.to_lowercase().contains(&q)).map(|(i, _)| i).collect()
    }
}
impl TabView for SearchView {
    fn title(&self) -> &'static str { "Search" }
    fn render(&self, f: &mut Frame<'_>, area: Rect) {
        if let Some(details) = &self.browse.details { details.render(f, area); return; }
        f.render_widget(Paragraph::new(format!("{}\n\n{}", self.browse.body(&self.matches(), Some(&self.query)), self.hints())).block(Block::default().title("Search").borders(Borders::ALL)).wrap(Wrap { trim: false }), area);
    }
    fn handle_key(&mut self, key: KeyEvent) -> Action {
        if self.browse.details.is_some() { return self.browse.handle_key(key); }
        if self.editing {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => self.editing = false,
                KeyCode::Backspace => { self.query.pop(); self.browse.selected = 0; },
                KeyCode::Char(c) if !c.is_control() && self.query.len().saturating_add(c.len_utf8()) <= 256 => { self.query.push(c); self.browse.selected = 0; },
                _ => {}
            }
            return Action::None;
        }
        match key.code {
            KeyCode::Char('/') => self.editing = true,
            KeyCode::Up => self.browse.selected = self.browse.selected.saturating_sub(1),
            KeyCode::Down => self.browse.selected = self.browse.selected.saturating_add(1).min(self.matches().len().saturating_sub(1)),
            KeyCode::Enter => if let Some(index) = self.matches().get(self.browse.selected).copied() { if let Some(entry) = self.browse.entries.get(index) { self.browse.details = Some(super::details::Details::new(entry.clone())); } },
            KeyCode::Char('?') => return Action::OpenHelp,
            KeyCode::Char('m') => return Action::OpenMore,
            KeyCode::Char('q') => return Action::Quit,
            _ => {}
        }
        Action::None
    }
    fn hints(&self) -> &'static str { super::super::hints::SEARCH }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::tab_browse::{AppEntry, Kind};
    use crossterm::event::KeyModifiers;
    use ratatui::{backend::TestBackend, Terminal};
    fn key(code: KeyCode) -> KeyEvent { KeyEvent::new(code, KeyModifiers::NONE) }
    fn entry(kind: Kind, source: &str) -> AppEntry { AppEntry { name: "Image Studio".into(), id: "image-studio".into(), summary: "Edit images".into(), source: source.into(), kind, status: "Available".into(), version: "2.1".into(), download: "18 MB".into(), disk: "52 MB".into(), requirements: "64-bit".into(), components: vec![], docs_available: true } }
    fn render(view: &SearchView) -> String {
        let mut terminal = Terminal::new(TestBackend::new(110, 30)).unwrap();
        terminal.draw(|f| { let area = f.area(); view.render(f, area); }).unwrap();
        let b = terminal.backend().buffer();
        (0..b.area.height).map(|y| (0..b.area.width).map(|x| b[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n")
    }
    #[test]
    fn search_selects_the_matching_variant_and_reports_incomplete_checks() {
        let mut view = SearchView::default();
        view.browse.entries = vec![entry(Kind::Rpm, "Fedora"), entry(Kind::Flatpak, "Flathub")];
        view.browse.failed_sources.push("Fedora\u{1b}".into());
        view.browse.error = Some("failed\u{202e} check".into());
        view.handle_key(key(KeyCode::Char('/')));
        for c in "IMAGE".chars() { view.handle_key(key(KeyCode::Char(c))); }
        view.handle_key(key(KeyCode::Enter));
        let text = render(&view);
        for expected in ["2 results.", "Fedora", "Flathub", "Could not check Fedora.", "failed check"] { assert!(text.contains(expected), "{expected}"); }
        assert!(!text.contains('\u{1b}'));
        view.handle_key(key(KeyCode::Down));
        view.handle_key(key(KeyCode::Enter));
        assert_eq!(view.browse.details.as_ref().unwrap().entry.kind, Kind::Flatpak);
        view.handle_key(key(KeyCode::Esc));
        view.query = "unmatched".into();
        assert!(render(&view).contains("No results for \"unmatched\"."));
    }
    #[test]
    fn editing_is_bounded_and_resets_selection() {
        let mut view = SearchView::default();
        view.browse.selected = 10;
        view.handle_key(key(KeyCode::Char('/')));
        for _ in 0..300 { view.handle_key(key(KeyCode::Char('a'))); }
        assert_eq!(view.query.len(), 256);
        assert_eq!(view.browse.selected, 0);
        view.handle_key(key(KeyCode::Backspace));
        assert_eq!(view.query.len(), 255);
        view.handle_key(key(KeyCode::Esc));
        assert!(!view.editing);
    }
}
