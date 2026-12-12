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
