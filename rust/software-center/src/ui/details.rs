//! App details and per-install documentation choice.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use super::{Action, tab_browse::{AppEntry, Kind, clean}, review::Review};

pub struct Details { pub entry: AppEntry, pub with_docs: bool, pub focus: usize, pub expanded: bool, pub review: Option<Review> }
impl Details {
    pub fn new(entry: AppEntry) -> Self { Self { entry, with_docs: false, focus: 0, expanded: false, review: None } }
    pub fn render(&self, f: &mut Frame<'_>, area: Rect) {
        if let Some(review) = &self.review { review.render(f, area); return; }
        let e = &self.entry;
        let docs = if e.kind == Kind::Flatpak || !e.docs_available { "Documentation: Not available".to_string() } else { format!("[{}] Also install documentation (needs admin)", if self.with_docs { "x" } else { " " }) };
        let mut text = format!("{}\n{}\nVersion: {}       Download: {}       Disk after install: {}\nSource: {}     Kind: {}     Status: {}\n\n{}\nRequirements: {}\nAlso needed: {} other components; Enter on Details to see names.\nWhat will change: {} and {} components will be installed.\n", clean(&e.name), clean(&e.summary), clean(&e.version), clean(&e.download), clean(&e.disk), clean(&e.source), e.kind.label(), clean(&e.status), docs, clean(&e.requirements), e.components.len(), clean(&e.name), e.components.len());
        if self.expanded { for component in &e.components { text.push_str(&format!("  {}\n", clean(component))); } }
        text.push_str(&format!("\n{}[Install]  {}[Details]  {}[Back]\ni install  d documentation  Enter select  Space check  Esc back  ? help  q quit", if self.focus == 0 { ">" } else { " " }, if self.focus == 1 { ">" } else { " " }, if self.focus == 2 { ">" } else { " " }));
        f.render_widget(Paragraph::new(text).block(Block::default().title("App details").borders(Borders::ALL)).wrap(Wrap { trim: false }), area);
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
            KeyCode::Char('d') | KeyCode::Char(' ') if self.entry.kind == Kind::Rpm && self.entry.docs_available => self.with_docs = !self.with_docs,
            KeyCode::Char('i') => self.review = Some(Review::new(self.entry.clone(), self.with_docs)),
            KeyCode::Enter => match self.focus { 0 => self.review = Some(Review::new(self.entry.clone(), self.with_docs)), 1 => self.expanded = !self.expanded, _ => return Action::Close },
            _ => {}
        }
        Action::None
    }
}
