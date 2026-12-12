//! System documentation preference.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use serde_json::json;
use crate::helper_client::{self, Wrapper, HelperOutcome, ClientError};
use super::{Action, TabView};

#[derive(Default)]
pub struct Settings { enabled: Option<bool>, message: String }
impl Settings {
    pub fn load(&mut self) { self.load_with(helper_client::call); }
    fn load_with(&mut self, call: fn(Wrapper, &str, &serde_json::Value) -> Result<HelperOutcome, ClientError>) {
        match call(Wrapper::Docs, "docs-state", &json!({})) {
            Ok(out) => {
                self.enabled = if out.success { out.result["detail"]["enabled"].as_bool() } else { None };
                if self.enabled.is_none() { self.message = "Could not check documentation settings.".into(); } else { self.message.clear(); }
            }
            Err(error) => { self.enabled = None; self.message = helper_client::describe("Settings change", &error); }
        }
    }
    fn set(&mut self, enabled: bool) { self.set_with(enabled, helper_client::call); }
    fn set_with(&mut self, enabled: bool, call: fn(Wrapper, &str, &serde_json::Value) -> Result<HelperOutcome, ClientError>) {
        match call(Wrapper::Docs, "docs-default", &json!({"always": enabled})) {
            Ok(out) if out.success && out.result["detail"]["always"].as_bool() == Some(enabled) => { self.enabled = Some(enabled); self.message = "Setting updated.".into(); }
            Ok(_) => { self.enabled = None; self.message = "Could not change documentation settings. Reload to check the current setting.".into(); }
            Err(error) => { self.enabled = None; self.message = helper_client::describe("Settings change", &error); }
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
    fn timeout(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::Timeout) }
    fn cancelled(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::AuthCancelled) }
    fn invalid(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::InvalidInput) }
    #[test] fn both_helper_calls_describe_errors() {
        let mut v = Settings::default();
        for (call, expected) in [(timeout as fn(Wrapper, &str, &serde_json::Value) -> Result<HelperOutcome, ClientError>, "may still be running"), (cancelled, "authentication was cancelled"), (invalid, "Settings change failed: Invalid helper request.")] {
            v.load_with(call); assert!(v.message.contains(expected)); assert!(v.enabled.is_none());
            if expected == "may still be running" { assert!(!v.message.contains("failed")); }
            v.set_with(true, call); assert!(v.message.contains(expected)); assert!(v.enabled.is_none());
            if expected == "may still be running" { assert!(!v.message.contains("failed")); }
        }
    }
    use ratatui::{backend::TestBackend, Terminal};
    #[test]
    fn fake_helper_reads_and_changes_default() {
        fn fake(wrapper: Wrapper, verb: &str, request: &serde_json::Value) -> Result<HelperOutcome, ClientError> {
            assert!(matches!(wrapper, Wrapper::Docs));
            let detail = match verb {
                "docs-state" => { assert_eq!(request, &json!({})); json!({"enabled":false}) },
                "docs-default" => { assert_eq!(request, &json!({"always":true})); json!({"always":true}) },
                _ => panic!("unexpected verb"),
            };
            Ok(HelperOutcome { progress: vec![], result: json!({"detail":detail}), success: true })
        }
        let mut view = Settings::default();
        view.load_with(fake);
        assert_eq!(view.enabled, Some(false));
        view.set_with(true, fake);
        assert_eq!(view.enabled, Some(true));
    }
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
