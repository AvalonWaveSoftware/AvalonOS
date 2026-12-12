//! Browse model. Catalog acquisition is supplied by the host shell.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use super::{Action, TabView};
use software_center::sanitize::sanitize_text;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind { Rpm, Flatpak }
impl Kind {
    pub fn label(self) -> &'static str { match self { Self::Rpm => "RPM", Self::Flatpak => "Flatpak" } }
    pub fn request(self) -> &'static str { match self { Self::Rpm => "rpm", Self::Flatpak => "flatpak" } }
}
#[derive(Clone, Debug)]
pub struct AppEntry {
    pub name: String, pub id: String, pub summary: String, pub source: String,
    pub kind: Kind, pub status: String, pub version: String,
    pub download: String, pub disk: String, pub requirements: String,
    pub components: Vec<String>, pub docs_available: bool,
}
pub(crate) fn clean(s: &str) -> String { sanitize_text(s, false) }

#[derive(Default)]
pub struct BrowseView {
    pub entries: Vec<AppEntry>, pub failed_sources: Vec<String>, pub error: Option<String>,
    pub selected: usize, pub details: Option<super::details::Details>,
}
impl BrowseView {
    pub fn open_selected(&mut self) {
        if let Some(entry) = self.entries.get(self.selected) { self.details = Some(super::details::Details::new(entry.clone())); }
    }
    pub(crate) fn body(&self, indexes: &[usize], search: Option<&str>) -> String {
        let mut lines = vec![match search { Some(q) => format!("Search: [{}]", clean(q)), None => "Find apps: [                                        ] / focus".into() },
            " App                    Summary                         Source     Status".into()];
        for (position, &index) in indexes.iter().enumerate() {
            if let Some(e) = self.entries.get(index) {
                lines.push(format!("{}{}  {}  {}  {}", if position == self.selected { ">" } else { " " }, clean(&e.name), clean(&e.summary), clean(&e.source), clean(&e.status)));
            }
        }
        if let Some(q) = search {
            if indexes.is_empty() && !q.is_empty() { lines.push(format!("No results for \"{}\". Check the spelling or try another search.", clean(q))); }
            else { lines.push(format!("{} results. Search includes enabled software sources.", indexes.len())); }
        } else if indexes.is_empty() { lines.push("No apps available.".into()); }
        else { lines.push(format!("Showing {} apps. Select a row to see details and available actions.", indexes.len())); }
        for source in &self.failed_sources { lines.push(format!("Could not check {}. Some apps may be missing. Try again.", clean(source))); }
        if let Some(error) = &self.error { lines.push(format!("Could not finish checking for apps: {}", clean(error))); }
        lines.join("\n")
    }
}
impl TabView for BrowseView {
    fn title(&self) -> &'static str { "Browse" }
    fn render(&self, f: &mut Frame<'_>, area: Rect) {
        if let Some(details) = &self.details { details.render(f, area); return; }
        let indexes: Vec<_> = (0..self.entries.len()).collect();
        f.render_widget(Paragraph::new(format!("{}\n\n{}", self.body(&indexes, None), self.hints())).block(Block::default().title("Browse").borders(Borders::ALL)).wrap(Wrap { trim: false }), area);
    }
    fn handle_key(&mut self, key: KeyEvent) -> Action {
        if let Some(details) = &mut self.details {
            let action = details.handle_key(key);
            if action == Action::Close { self.details = None; return Action::None; }
            return action;
        }
        match key.code {
            KeyCode::Up => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down => self.selected = self.selected.saturating_add(1).min(self.entries.len().saturating_sub(1)),
            KeyCode::Enter => self.open_selected(),
            KeyCode::Char('?') => return Action::OpenHelp,
            KeyCode::Char('m') => return Action::OpenMore,
            KeyCode::Char('q') => return Action::Quit,
            _ => {}
        }
        Action::None
    }
    fn hints(&self) -> &'static str { super::super::hints::BROWSE }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;
    use ratatui::{backend::TestBackend, Terminal};
    use super::super::tab_search::SearchView;
    fn key(code: KeyCode) -> KeyEvent { KeyEvent::new(code, KeyModifiers::NONE) }
    fn entry(kind: Kind) -> AppEntry { AppEntry { name: "Image Studio".into(), id: "image-studio".into(), summary: "Edit images".into(), source: if kind == Kind::Rpm { "Fedora" } else { "Flathub" }.into(), kind, status: "Available".into(), version: "2.1".into(), download: "18 MB".into(), disk: "52 MB".into(), requirements: "64-bit system".into(), components: vec!["component-a".into(), "component-b".into()], docs_available: true } }
    fn render(view: &dyn TabView) -> String {
        let mut t = Terminal::new(TestBackend::new(100, 30)).unwrap();
        t.draw(|f| { let area = f.area(); view.render(f, area); }).unwrap();
        let b = t.backend().buffer();
        (0..b.area.height).map(|y| (0..b.area.width).map(|x| b[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n")
    }
    #[test]
    fn browse_and_search_render_sources_and_errors() {
        let mut b = BrowseView::default();
        assert!(render(&b).contains("No apps available."));
        b.entries = vec![entry(Kind::Rpm), entry(Kind::Flatpak)];
        b.failed_sources.push("Fedora\u{1b}".into());
        b.error = Some("failed\u{202e} check".into());
        let text = render(&b);
        assert!(text.contains("Fedora") && text.contains("Flathub"));
        assert!(text.contains("Could not check Fedora."));
        assert!(text.contains("failed check") && !text.contains('\u{1b}'));
        let mut s = SearchView { browse: b, ..Default::default() };
        s.handle_key(key(KeyCode::Char('/')));
        for c in "image".chars() { s.handle_key(key(KeyCode::Char(c))); }
        s.handle_key(key(KeyCode::Enter));
        assert!(render(&s).contains("2 results."));
        s.handle_key(key(KeyCode::Down));
        s.handle_key(key(KeyCode::Enter));
        assert_eq!(s.browse.details.as_ref().unwrap().entry.kind, Kind::Flatpak);
        s.handle_key(key(KeyCode::Esc));
        s.query = "unmatched".into();
        assert!(render(&s).contains("No results for \"unmatched\"."));
    }
    #[test]
    fn details_and_review_default_to_safe_choices() {
        let mut b = BrowseView { entries: vec![entry(Kind::Rpm)], ..Default::default() };
        b.handle_key(key(KeyCode::Enter));
        let text = render(&b);
        assert!(text.contains(">[Install]"));
        assert!(text.contains("Also needed: 2 other components"));
        assert!(text.contains("[ ] Also install documentation"));
        b.handle_key(key(KeyCode::Char('d')));
        assert!(render(&b).contains("[x] Also install documentation"));
        b.handle_key(key(KeyCode::Char('i')));
        let text = render(&b);
        assert!(text.contains("Review installation") && text.contains(">[Cancel]"));
        assert!(text.contains("Requires an administrator") && text.contains("RPM: 1"));
        b.handle_key(key(KeyCode::Enter));
        assert!(render(&b).contains("App details"));
        b.handle_key(key(KeyCode::Tab));
        b.handle_key(key(KeyCode::Enter));
        assert!(render(&b).contains("component-a"));
    }
}
