//! Help and the keyboard-accessible More menu.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use super::{hints, tabs::Action};

pub fn render_help(f: &mut Frame<'_>, area: Rect) {
    let text = "Moving around\n  Left/Right or Tab  Switch tabs     Up/Down  Select a row\n  /  Search     Enter  Open     Esc  Back or cancel     q  Quit\nApps\n  i  Install    r  Remove    u  Update    U  Update all    d  Documentation\nSources\n  a  Add    e  Edit    o  Turn on/off    r  Remove\nOther\n  z  Review undo of the last change    m  More: Settings and History\n  ?  This help\n\nChanges need an administrator, who approves each change with the system\npassword. You can look at every screen without being an administrator.\n\nEsc close  q quit";
    f.render_widget(Paragraph::new(text).block(Block::default().title("Help: keys").borders(Borders::ALL)).wrap(Wrap { trim: false }), area);
}
pub fn help_key(key: KeyEvent) -> Action {
    match key.code { KeyCode::Esc | KeyCode::Char('?') => Action::Close, KeyCode::Char('q') => Action::Quit, _ => Action::None }
}
#[derive(Default)]
pub struct More { selected: usize }
impl More {
    pub fn render(&self, f: &mut Frame<'_>, area: Rect) {
        let items = ["Settings", "History", "Help"];
        let mut lines: Vec<String> = items.iter().enumerate().map(|(i, item)| format!("{}{}", if i == self.selected { ">" } else { " " }, item)).collect();
        lines.push(String::new()); lines.push(hints::MORE.into());
        f.render_widget(Paragraph::new(lines.join("\n")).block(Block::default().title("More").borders(Borders::ALL)).wrap(Wrap { trim: false }), area);
    }
    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        match key.code {
            KeyCode::Up => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down => self.selected = self.selected.saturating_add(1).min(2),
            KeyCode::Enter => return match self.selected {
                0 => Action::OpenSettings,
                1 => Action::OpenHistory,
                2 => Action::OpenHelp,
                _ => Action::None,
            },
            KeyCode::Esc => return Action::Close,
            KeyCode::Char('?') => return Action::OpenHelp,
            KeyCode::Char('q') => return Action::Quit,
            _ => {}
        }
        Action::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;

    fn key(code: KeyCode) -> KeyEvent { KeyEvent::new(code, KeyModifiers::NONE) }

    #[test]
    fn more_selects_each_item_and_stops_at_the_ends() {
        let mut more = More::default();
        assert_eq!(more.handle_key(key(KeyCode::Up)), Action::None);
        assert_eq!(more.handle_key(key(KeyCode::Enter)), Action::OpenSettings);
        assert_eq!(more.handle_key(key(KeyCode::Down)), Action::None);
        assert_eq!(more.handle_key(key(KeyCode::Enter)), Action::OpenHistory);
        assert_eq!(more.handle_key(key(KeyCode::Down)), Action::None);
        assert_eq!(more.handle_key(key(KeyCode::Down)), Action::None);
        assert_eq!(more.handle_key(key(KeyCode::Enter)), Action::OpenHelp);
        assert_eq!(more.handle_key(key(KeyCode::Up)), Action::None);
        assert_eq!(more.handle_key(key(KeyCode::Enter)), Action::OpenHistory);
    }

    #[test]
    fn help_and_more_handle_shortcuts() {
        assert_eq!(help_key(key(KeyCode::Esc)), Action::Close);
        assert_eq!(help_key(key(KeyCode::Char('?'))), Action::Close);
        assert_eq!(help_key(key(KeyCode::Char('q'))), Action::Quit);
        assert_eq!(help_key(key(KeyCode::Enter)), Action::None);
        let mut more = More::default();
        assert_eq!(more.handle_key(key(KeyCode::Esc)), Action::Close);
        assert_eq!(more.handle_key(key(KeyCode::Char('?'))), Action::OpenHelp);
        assert_eq!(more.handle_key(key(KeyCode::Char('q'))), Action::Quit);
    }
}
