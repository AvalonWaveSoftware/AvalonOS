//! Review before invoking the privileged install wrapper.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use crate::helper_client::{self, Wrapper, HelperOutcome, ClientError};
use super::{Action, tab_browse::{AppEntry, Kind, clean}};

pub struct Review {
    pub entry: AppEntry, pub with_docs: bool, pub install_focused: bool,
    pub message: Option<String>, show_focused: bool, expanded: bool, scroll: u16,
}
impl Review {
    pub fn new(entry: AppEntry, with_docs: bool) -> Self {
        let with_docs = with_docs && entry.kind == Kind::Rpm && entry.docs_available;
        Self { entry, with_docs, install_focused: false, message: None, show_focused: false, expanded: false, scroll: 0 }
    }
    fn focus(&mut self, forward: bool) {
        let index = if self.show_focused { 2 } else if self.install_focused { 1 } else { 0 };
        let next = if forward { (index + 1) % 3 } else { (index + 2) % 3 };
        self.install_focused = next == 1;
        self.show_focused = next == 2;
    }
    fn request(&self) -> serde_json::Value {
        serde_json::json!({"names": [self.entry.id], "kind": self.entry.kind.request(), "with_docs": self.with_docs})
    }
    fn install_with(&mut self, call: fn(Wrapper, &str, &serde_json::Value) -> Result<HelperOutcome, ClientError>) {
        self.message = Some(match call(Wrapper::Apps, "install", &self.request()) {
            Ok(outcome) if outcome.success => "Installation completed.".into(),
            Ok(outcome) => format!("Installation failed: {}", super::docs_dialog::refusal(&outcome.result)),
            Err(error) => super::docs_dialog::bounded_text(&helper_client::describe("Installation", &error)),
        });
    }
    pub fn render(&self, f: &mut Frame<'_>, area: Rect) {
        let e = &self.entry;
        // The catalog identifies only the selected app's source, not those of its dependencies.
        let mut text = format!("Install: {} {} from {}\nAlso install: {} required components{}\nDownload: {}        Additional space: {}        Free: Unknown\nYour files will be kept.\nRequires an administrator\nSelected apps: RPM: {}    Flatpak: {}\nSource: {}: 1; component sources unknown\n{}[Show all changes]\n", clean(&e.name), clean(&e.version), clean(&e.source), e.components.len(), if self.with_docs { "; documentation" } else { "" }, clean(&e.download), clean(&e.disk), usize::from(e.kind == Kind::Rpm), usize::from(e.kind == Kind::Flatpak), clean(&e.source), if self.show_focused { ">" } else { " " });
        if e.kind == Kind::Rpm && e.docs_available {
            text.push_str(&format!("[{}] Also install documentation (d to toggle)\n", if self.with_docs { "x" } else { " " }));
        }
        if self.expanded {
            text.push_str(&format!("  {} ({})\n", clean(&e.name), clean(&e.version)));
            for component in &e.components { text.push_str(&format!("  {}\n", clean(component))); }
            if self.with_docs { text.push_str("  Documentation\n"); }
            text.push_str("  Catalog changes only; the transaction is resolved during installation.\n  Component sources, versions and sizes are unavailable.\n");
        }
        text.push_str(&format!("\n{}[Cancel]  {}[Install]\n{}", if !self.install_focused && !self.show_focused { ">" } else { " " }, if self.install_focused { ">" } else { " " }, super::super::hints::REVIEW));
        if self.expanded { text.push_str("  Up/Down scroll"); }
        if let Some(message) = &self.message { text.push_str(&format!("\n{}", clean(message))); }
        f.render_widget(Paragraph::new(text).block(Block::default().title("Review installation").borders(Borders::ALL)).wrap(Wrap { trim: false }).scroll((self.scroll, 0)), area);
    }
    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        match key.code {
            KeyCode::Esc => return Action::Close,
            KeyCode::Char('?') => return Action::OpenHelp,
            KeyCode::Char('q') => return Action::Quit,
            KeyCode::Char('d') | KeyCode::Char(' ') if self.entry.kind == Kind::Rpm && self.entry.docs_available && self.message.is_none() => self.with_docs = !self.with_docs,
            KeyCode::Tab | KeyCode::Right => self.focus(true),
            KeyCode::BackTab | KeyCode::Left => self.focus(false),
            KeyCode::Down if self.expanded => self.scroll = self.scroll.saturating_add(1).min(u16::try_from(self.entry.components.len().saturating_add(10)).unwrap_or(u16::MAX)),
            KeyCode::Up if self.expanded => self.scroll = self.scroll.saturating_sub(1),
            KeyCode::Enter if self.show_focused => { self.expanded = !self.expanded; self.scroll = 0; },
            KeyCode::Enter if !self.install_focused => return Action::Close,
            KeyCode::Enter if self.message.is_none() => {
                self.install_with(helper_client::call);
            },
            _ => {}
        }
        Action::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn timeout(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::Timeout) }
    fn cancelled(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::AuthCancelled) }
    fn invalid(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::InvalidInput) }
    #[test] fn helper_errors_are_described() {
        let mut v = Review::new(entry(Kind::Rpm), false);
        for (call, expected) in [(timeout as fn(Wrapper, &str, &serde_json::Value) -> Result<HelperOutcome, ClientError>, "may still be running"), (cancelled, "authentication was cancelled"), (invalid, "Installation failed: Invalid helper request.")] {
            v.install_with(call); let message = v.message.as_deref().unwrap();
            assert!(message.contains(expected)); if expected == "may still be running" { assert!(!message.contains("failed")); }
        }
    }
    use crossterm::event::KeyModifiers;
    use ratatui::{backend::TestBackend, Terminal};
    fn key(code: KeyCode) -> KeyEvent { KeyEvent::new(code, KeyModifiers::NONE) }
    fn entry(kind: Kind) -> AppEntry { AppEntry { name: "Notes".into(), id: "notes".into(), summary: "Write notes".into(), source: "Fedora\u{1b}".into(), kind, status: "Available".into(), version: "2.1".into(), download: "18 MB".into(), disk: "52 MB".into(), requirements: "64-bit".into(), components: vec!["library".into(), "runtime".into()], docs_available: true } }
    fn render(review: &Review) -> String {
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|f| { let area = f.area(); review.render(f, area); }).unwrap();
        let b = terminal.backend().buffer();
        (0..b.area.height).map(|y| (0..b.area.width).map(|x| b[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n")
    }
    #[test]
    fn review_defaults_to_cancel_and_exposes_changes() {
        let mut review = Review::new(entry(Kind::Rpm), true);
        let text = render(&review);
        for expected in [">[Cancel]", "Requires an administrator", "RPM: 1", "Fedora: 1", "2 required components; documentation", "Free: Unknown", "[Show all changes]"] { assert!(text.contains(expected), "{expected}"); }
        assert!(!text.contains('\u{1b}'));
        assert_eq!(review.request(), serde_json::json!({"names": ["notes"], "kind": "rpm", "with_docs": true}));
        review.handle_key(key(KeyCode::BackTab));
        review.handle_key(key(KeyCode::Enter));
        assert!(render(&review).contains("library"));
        review.handle_key(key(KeyCode::Down));
        assert_eq!(review.scroll, 1);
        review.handle_key(key(KeyCode::Enter));
        assert_eq!(review.scroll, 0);
        review.handle_key(key(KeyCode::Tab));
        assert_eq!(review.handle_key(key(KeyCode::Enter)), Action::Close);
    }
    #[test]
    fn review_toggle_and_fake_install_refusal() {
        fn fake(wrapper: Wrapper, verb: &str, request: &serde_json::Value) -> Result<HelperOutcome, ClientError> {
            assert!(matches!(wrapper, Wrapper::Apps));
            assert_eq!(verb, "install");
            assert_eq!(request, &serde_json::json!({"names":["notes"],"kind":"rpm","with_docs":true}));
            Ok(HelperOutcome { progress: vec![], success: false, result: serde_json::json!({"detail":{"message":"Denied\u{1b}\u{202e} by policy"}}) })
        }
        let mut review = Review::new(entry(Kind::Rpm), false);
        assert!(!review.with_docs);
        assert!(render(&review).contains("[ ] Also install documentation"));
        review.handle_key(key(KeyCode::Char('d')));
        assert!(review.with_docs);
        review.install_with(fake);
        let message = review.message.as_deref().unwrap();
        assert!(message.contains("Denied by policy"));
        assert!(!message.contains('\u{1b}') && !message.contains('\u{202e}'));
        const PHRASE: &str = "repository key not yet trusted: fedora aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        fn string_detail(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> {
            Ok(HelperOutcome { progress: vec![], success: false, result: serde_json::json!({"detail": PHRASE}) })
        }
        review.install_with(string_detail);
        let message = review.message.as_deref().unwrap();
        assert!(message.contains(PHRASE));
        let mut terminal = Terminal::new(TestBackend::new(180, 24)).unwrap();
        terminal.draw(|f| { let area = f.area(); review.render(f, area); }).unwrap();
        let buffer = terminal.backend().buffer();
        let output = (0..buffer.area.height).map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n");
        assert!(output.contains(PHRASE));
    }
    #[test]
    fn flatpak_never_requests_separate_docs() {
        let review = Review::new(entry(Kind::Flatpak), true);
        assert_eq!(review.request()["with_docs"], false);
        assert!(render(&review).contains("Flatpak: 1"));
    }
}
