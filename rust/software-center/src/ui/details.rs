//! App details and per-install documentation choice.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use super::{Action, tab_browse::{AppEntry, Kind, clean}, review::Review};

pub struct Details { pub entry: AppEntry, pub with_docs: bool, pub focus: usize, pub expanded: bool, pub scroll: u16, pub review: Option<Review> }
impl Details {
    pub fn new(entry: AppEntry) -> Self { Self { entry, with_docs: false, focus: 0, expanded: false, scroll: 0, review: None } }
    pub fn render(&self, f: &mut Frame<'_>, area: Rect) {
        if let Some(review) = &self.review { review.render(f, area); return; }
        let e = &self.entry;
        let docs = if e.kind == Kind::Flatpak || !e.docs_available { "Documentation: Not available".to_string() } else { format!("[{}] Also install documentation (needs admin)", if self.with_docs { "x" } else { " " }) };
        let mut text = format!("{}\n{}\nVersion: {}       Download: {}       Disk after install: {}\nSource: {}     Kind: {}     Status: {}\n\n{}\nRequirements: {}\nAlso needed: {} other components; Enter on Details to see names.\nWhat will change: {} and {} components will be installed.\n", clean(&e.name), clean(&e.summary), clean(&e.version), clean(&e.download), clean(&e.disk), clean(&e.source), e.kind.label(), clean(&e.status), docs, clean(&e.requirements), e.components.len(), clean(&e.name), e.components.len());
        if self.expanded { text.push_str("Up/Down scroll; component versions and sizes are unavailable.\n"); for component in &e.components { text.push_str(&format!("  {}\n", clean(component))); } }
        text.push_str(&format!("\n{}[Install]  {}[Details]  {}[Back]\ni install  d documentation  Enter select  Space check  Esc back  ? help  q quit", if self.focus == 0 { ">" } else { " " }, if self.focus == 1 { ">" } else { " " }, if self.focus == 2 { ">" } else { " " }));
        f.render_widget(Paragraph::new(text).block(Block::default().title(format!("App details — {}", clean(&e.source))).borders(Borders::ALL)).wrap(Wrap { trim: false }).scroll((self.scroll, 0)), area);
    }
    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        if let Some(review) = &mut self.review {
            let action = review.handle_key(key);
            if action == Action::Close { self.review = None; return Action::None; }
            return action;
        }
        match key.code {
            KeyCode::Esc => return Action::Close,
            KeyCode::Char('?') => return Action::OpenHelp,
            KeyCode::Char('q') => return Action::Quit,
            KeyCode::Tab | KeyCode::Right => self.focus = (self.focus + 1) % 3,
            KeyCode::BackTab | KeyCode::Left => self.focus = (self.focus + 2) % 3,
            KeyCode::Down if self.expanded => self.scroll = self.scroll.saturating_add(1).min(u16::try_from(self.entry.components.len().saturating_add(10)).unwrap_or(u16::MAX)),
            KeyCode::Up if self.expanded => self.scroll = self.scroll.saturating_sub(1),
            KeyCode::Char('d') | KeyCode::Char(' ') if self.entry.kind == Kind::Rpm && self.entry.docs_available => self.with_docs = !self.with_docs,
            KeyCode::Char('i') => self.review = Some(Review::new(self.entry.clone(), self.with_docs)),
            KeyCode::Enter => match self.focus { 0 => self.review = Some(Review::new(self.entry.clone(), self.with_docs)), 1 => { self.expanded = !self.expanded; self.scroll = 0; }, _ => return Action::Close },
            _ => {}
        }
        Action::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;
    use ratatui::{backend::TestBackend, Terminal};
    fn key(code: KeyCode) -> KeyEvent { KeyEvent::new(code, KeyModifiers::NONE) }
    fn entry(kind: Kind) -> AppEntry { AppEntry { name: "Notes\u{1b}".into(), id: "notes".into(), summary: "Write notes".into(), source: "Fedora".into(), kind, status: "Available".into(), version: "2.1".into(), download: "18 MB".into(), disk: "52 MB".into(), requirements: "64-bit".into(), components: vec!["library".into(), "runtime".into()], docs_available: true } }
    fn render(details: &Details) -> String {
        let mut terminal = Terminal::new(TestBackend::new(110, 30)).unwrap();
        terminal.draw(|f| { let area = f.area(); details.render(f, area); }).unwrap();
        let b = terminal.backend().buffer();
        (0..b.area.height).map(|y| (0..b.area.width).map(|x| b[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n")
    }
    #[test]
    fn details_render_fields_and_handle_documentation_and_review() {
        let mut details = Details::new(entry(Kind::Rpm));
        let text = render(&details);
        for expected in ["App details", "Fedora", "Notes", "Write notes", "Version: 2.1", "18 MB", "52 MB", "Kind: RPM", "Status: Available", "[ ] Also install documentation", "Requirements: 64-bit", "Also needed: 2 other components", ">[Install]", "d documentation"] { assert!(text.contains(expected), "{expected}"); }
        assert!(!text.contains('\u{1b}'));
        details.handle_key(key(KeyCode::Char('d')));
        assert!(details.with_docs);
        details.handle_key(key(KeyCode::Tab));
        details.handle_key(key(KeyCode::Enter));
        assert!(render(&details).contains("library"));
        details.handle_key(key(KeyCode::Down));
        assert_eq!(details.scroll, 1);
        details.handle_key(key(KeyCode::Char('i')));
        assert!(render(&details).contains(">[Cancel]"));
        details.handle_key(key(KeyCode::Esc));
        assert!(details.review.is_none());
    }
    #[test]
    fn unavailable_documentation_cannot_be_selected() {
        let mut details = Details::new(entry(Kind::Flatpak));
        assert!(render(&details).contains("Documentation: Not available"));
        details.handle_key(key(KeyCode::Char('d')));
        assert!(!details.with_docs);
    }
}
