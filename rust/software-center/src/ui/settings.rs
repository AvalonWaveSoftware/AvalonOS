//! System documentation preference.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use serde_json::json;
use software_center::helper_client::{self, Wrapper};
use super::{Action, TabView};

#[derive(Default)]
pub struct Settings { enabled: Option<bool>, message: String }
impl Settings {
    pub fn load(&mut self) {
        self.enabled = match helper_client::call(Wrapper::Docs, "docs-state", &json!({})) {
            Ok(out) if out.success => out.result["detail"]["enabled"].as_bool(), _ => None,
        };
        if self.enabled.is_none() { self.message = "Could not check documentation settings.".into(); } else { self.message.clear(); }
    }
    fn set(&mut self, enabled: bool) {
        match helper_client::call(Wrapper::Docs, "docs-default", &json!({"always": enabled})) {
            Ok(out) if out.success && out.result["detail"]["always"].as_bool() == Some(enabled) => { self.enabled = Some(enabled); self.message = "Setting updated.".into(); }
            _ => { self.enabled = None; self.message = "Could not change documentation settings. Reload to check the current setting.".into(); }
        }
    }
}
impl TabView for Settings {
    fn title(&self) -> &'static str { "Settings" }
    fn render(&self, f: &mut Frame<'_>, area: Rect) {
        let state = match self.enabled { Some(true) => "x", Some(false) => " ", None => "?" };
        let body = format!(">[{state}] Always install documentation (whole system, admin)\nOff: new installs skip manuals and other documentation to save space.\nOn: new installs include them. Software already installed is not changed;\nuse Installed > Add documentation for that.\n\nChanging this asks for the system password and affects every user.\nSpace change  r Restore default  Esc back\n{}", self.message);
        f.render_widget(Paragraph::new(body).block(Block::default().title("Settings").borders(Borders::ALL)).wrap(Wrap { trim: false }), area);
    }
    fn handle_key(&mut self, key: KeyEvent) -> Action {
        match key.code { KeyCode::Char(' ') => if let Some(on) = self.enabled { self.set(!on); }, KeyCode::Char('r') => self.set(false), KeyCode::Esc => return Action::Close, KeyCode::Char('?') => return Action::OpenHelp, KeyCode::Char('q') => return Action::Quit, _ => {} } Action::None
    }
    fn hints(&self) -> &'static str { "Space change  r Restore default  Esc back  ? help  q quit" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};
    #[test]
    fn displays_unknown_and_enabled_state() {
        let mut view = Settings::default();
        let mut terminal = Terminal::new(TestBackend::new(100, 14)).unwrap();
        terminal.draw(|f| { let area = f.area(); view.render(f, area); }).unwrap();
        assert_eq!(terminal.backend().buffer()[(2, 1)].symbol(), "[");
        view.enabled = Some(true);
        terminal.draw(|f| { let area = f.area(); view.render(f, area); }).unwrap();
        assert_eq!(terminal.backend().buffer()[(3, 1)].symbol(), "x");
        assert_eq!(view.handle_key(KeyEvent::new(KeyCode::Esc, crossterm::event::KeyModifiers::NONE)), Action::Close);
    }
}
