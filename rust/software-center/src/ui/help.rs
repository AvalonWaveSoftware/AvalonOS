//! Help and the keyboard-accessible More menu.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use super::{hints, tabs::Action};

pub fn render_help(f: &mut Frame<'_>, area: Rect) {
    let text = "Moving around\n  Left/Right or Tab  Switch tabs     Up/Down  Select a row\n  /  Search     Enter  Open     Esc  Back or cancel     q  Quit\nApps\n  i  Install    r  Remove    u  Update    U  Update all    d  Documentation\nSources\n  a  Add    e  Edit    o  Turn on/off    r  Remove\nSettings (More > Settings)\n  Up/Down  Select setting    Space/Enter  Change    a  Apply    r  Restore defaults\n  Automatic updates: Off (default), Security updates only, or All updates;\n  AvalonOS never restarts automatically.\nOther\n  z  Review undo of the last change    m  More: Settings and History    ?  This help\nCommand line\n  System upgrades: sudo dnf upgrade --refresh\n  Running pkexec sc-autoupdate autoupdate-set as root via sudo is refused by design\n  (unauthorized from=unknown); use More > Settings or pkexec as a wheel user.\n\nChanges need an administrator, who approves each change with the system password.\nYou can look at every screen without being an administrator.\nEsc close  q quit";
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

    #[test]
    fn help_renders_settings_and_autoupdate_guidance() {
        let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(90, 24)).unwrap();
        terminal.draw(|f| {
            let area = f.area();
            render_help(f, area);
        }).unwrap();
        let buffer = terminal.backend().buffer();
        let rendered: String = (0..buffer.area.height)
            .map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(rendered.contains("Settings (More > Settings)"));
        assert!(rendered.contains("Space/Enter  Change"));
        assert!(rendered.contains("a  Apply"));
        assert!(rendered.contains("Restore defaults"));
        assert!(rendered.contains("Automatic updates: Off (default)"));
        assert!(rendered.contains("never restarts automatically"));
        assert!(rendered.contains("sudo dnf upgrade --refresh"));
        assert!(rendered.contains("unauthorized from=unknown"));
    }
}
