//! Documentation scope selection and confirmation.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use crate::{helper_client::{self, Wrapper, HelperOutcome, ClientError}, sanitize};

const HINT: &str = "Up/Down move  Space choose  Tab buttons  Enter activate  Esc cancel";
#[derive(Clone, Debug)]
pub struct DocPackage { pub name: String, pub source: String, pub nevras: Vec<String>, pub eligible: bool, pub space: Option<u64>, pub download: Option<u64> }
#[derive(Clone, Copy, PartialEq, Eq)]
enum Page { Scope, Choose, Review }
pub struct DocsDialog { pub packages: Vec<DocPackage>, pub selected_app: usize, page: Page, cursor: usize, scope: usize, checked: Vec<bool>, buttons: bool, confirm: bool, pub closed: bool, pub status: String }
fn clean(s: &str) -> String { sanitize::sanitize_text(s, false) }
pub(crate) fn bounded_text(s: &str) -> String {
    let end = s.char_indices().map(|(i, _)| i).take_while(|&i| i < 512).last().unwrap_or(0);
    let end = if s.len() <= 512 { s.len() } else { end };
    let mut text = clean(&s[..end]);
    if end < s.len() { text.push_str(" [truncated]"); }
    text
}
pub(crate) fn refusal(result: &serde_json::Value) -> String {
    let detail = result.get("detail");
    let text = detail.and_then(|v| v.as_str())
        .or_else(|| detail.and_then(|v| v.get("message")).and_then(|v| v.as_str()))
        .unwrap_or("The helper refused the request.");
    bounded_text(text)
}
fn size(n: Option<u64>) -> String { n.map(|v| format!("{v} bytes")).unwrap_or_else(|| "Unknown".into()) }
impl DocsDialog {
    pub fn new(packages: Vec<DocPackage>, selected_app: usize) -> Self {
        let mut checked = vec![false; packages.len()];
        if let Some(value) = checked.get_mut(selected_app) { *value = true; }
        Self { packages, selected_app, page: Page::Scope, cursor: 0, scope: 0, checked, buttons: false, confirm: false, closed: false, status: String::new() }
    }
    fn chosen(&self) -> Vec<&DocPackage> { self.packages.iter().enumerate().filter(|(i, p)| p.eligible && match self.scope { 0 => *i == self.selected_app, 1 => self.checked.get(*i).copied().unwrap_or(false), _ => true }).map(|(_, p)| p).collect() }
    fn totals(&self) -> (Option<u64>, Option<u64>) { self.chosen().iter().fold((Some(0u64), Some(0u64)), |(d, s), p| (d.and_then(|n| p.download.and_then(|v| n.checked_add(v))), s.and_then(|n| p.space.and_then(|v| n.checked_add(v))))) }
    pub fn render(&self, f: &mut Frame<'_>, area: Rect) {
        let marker = |active: bool| if active { ">" } else { " " };
        let mut lines = Vec::new();
        let title = match self.page {
            Page::Scope => { lines.push("Choose installed apps that have documentation available.".into());
                let name = self.packages.get(self.selected_app).map(|p| clean(&p.name)).unwrap_or_else(|| "None".into());
                for (i, label) in [format!("Selected app: {name}"), "Choose apps...".into(), "All eligible installed apps".into()].iter().enumerate() { lines.push(format!("{}({}) {}", marker(!self.buttons && self.cursor == i), if self.scope == i { "o" } else { " " }, label)); }
                let (d,s) = self.totals(); lines.push(format!("Estimated download: {}     Additional space: {}", size(d), size(s))); lines.push(format!("Already included or unavailable: {} app(s)", self.packages.iter().filter(|p| !p.eligible).count())); "Add documentation" },
            Page::Choose => { if self.packages.is_empty() { lines.push("No eligible installed apps.".into()); } for (i,p) in self.packages.iter().enumerate() { lines.push(format!("{}[{}] {}  {}  {}", marker(!self.buttons && self.cursor == i), if !p.eligible { "-" } else if self.checked[i] { "x" } else { " " }, clean(&p.name), clean(&p.source), if p.eligible { size(p.space) } else { "Included or unavailable".into() })); } let (_,s) = self.totals(); lines.push(format!("Selected: {}    Estimated additional space: {}", self.chosen().len(), size(s))); "Choose apps for documentation" },
            Page::Review => { for p in self.chosen() { for n in &p.nevras { lines.push(clean(n)); } } let (d,s) = self.totals(); lines.push(format!("Estimated download: {}     Additional space: {}", size(d), size(s))); lines.push("An administrator must approve this change each time.".into()); "Review documentation" }
        };
        if !self.status.is_empty() { lines.push(clean(&self.status)); }
        let labels = if self.page == Page::Choose { ["Back", "Continue"] } else if self.page == Page::Scope { ["Cancel", "Review"] } else { ["Cancel", "Add documentation"] };
        lines.push(format!("{}[{}]  {}[{}]", marker(self.buttons && !self.confirm), labels[0], marker(self.buttons && self.confirm), labels[1])); lines.push(HINT.into());
        f.render_widget(Paragraph::new(lines.join("\n")).block(Block::default().title(title).borders(Borders::ALL)).wrap(Wrap { trim: false }), area);
    }
    fn restore_with(&mut self, call: fn(Wrapper, &str, &serde_json::Value) -> Result<HelperOutcome, ClientError>) {
        let mut nevras = Vec::new();
        let mut invalid = false;
        'packages: for package in self.chosen() {
            for name in &package.nevras {
                if nevras.len() >= 200 || name.len() > 255 {
                    invalid = true;
                    break 'packages;
                }
                nevras.push(name.clone());
            }
        }
        if invalid {
            self.status = "Too many packages or an invalid package version; narrow the selection.".into();
            return;
        }
        match call(Wrapper::Docs, "docs-restore", &serde_json::json!({"nevras": nevras})) {
            Ok(out) if out.success => { self.status = "Documentation added.".into(); self.closed = true; },
            Ok(out) => self.status = format!("Could not add documentation: {}", refusal(&out.result)),
            Err(e) => self.status = bounded_text(&helper_client::describe("Documentation change", &e)),
        }
    }
    pub fn handle_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.closed = true,
            KeyCode::Tab | KeyCode::BackTab => { if self.page == Page::Review || (self.page == Page::Choose && self.packages.is_empty()) { self.buttons = true; self.confirm = !self.confirm; } else if !self.buttons { self.buttons = true; self.confirm = false; } else if !self.confirm { self.confirm = true; } else { self.buttons = false; self.confirm = false; } },
            KeyCode::Up if !self.buttons => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Down if !self.buttons => { let count = if self.page == Page::Scope { 3 } else if self.page == Page::Choose { self.packages.len() } else { 0 }; self.cursor = self.cursor.saturating_add(1).min(count.saturating_sub(1)); },
            KeyCode::Char(' ') if !self.buttons => match self.page { Page::Scope => self.scope = self.cursor, Page::Choose => if let Some(p) = self.packages.get(self.cursor) { if p.eligible { self.checked[self.cursor] = !self.checked[self.cursor]; } }, Page::Review => {} },
            KeyCode::Enter if self.buttons => { if !self.confirm { if self.page == Page::Choose { self.page = Page::Scope; self.buttons = false; self.cursor = 1; } else { self.closed = true; } } else if self.page == Page::Scope && self.scope == 1 { self.page = Page::Choose; self.cursor = 0; self.buttons = self.packages.is_empty(); self.confirm = false; } else if self.page != Page::Review { if self.chosen().is_empty() || self.chosen().iter().any(|p| p.nevras.is_empty() || p.nevras.iter().any(|n| n.is_empty())) { self.status = "Choose eligible packages with known installed versions.".into(); } else { self.page = Page::Review; self.buttons = true; self.confirm = false; self.status.clear(); } } else { self.restore_with(helper_client::call); } },
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn timeout(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::Timeout) }
    fn cancelled(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::AuthCancelled) }
    fn invalid(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::InvalidInput) }
    #[test] fn helper_errors_are_described() {
        let mut v = DocsDialog::new(vec![], 0);
        for (call, expected) in [(timeout as fn(Wrapper, &str, &serde_json::Value) -> Result<HelperOutcome, ClientError>, "may still be running"), (cancelled, "authentication was cancelled"), (invalid, "Documentation change failed: Invalid helper request.")] {
            v.restore_with(call); assert!(v.status.contains(expected));
            if expected == "may still be running" { assert!(!v.status.contains("failed")); }
        }
    }
    use crossterm::event::KeyModifiers;
    use ratatui::{backend::TestBackend, Terminal};
    fn key(code: KeyCode) -> KeyEvent { KeyEvent::new(code, KeyModifiers::NONE) }
    fn render(v: &DocsDialog) -> String { let mut t = Terminal::new(TestBackend::new(120, 25)).unwrap(); t.draw(|f| { let area = f.area(); v.render(f, area); }).unwrap(); let b = t.backend().buffer(); (0..b.area.height).map(|y| (0..b.area.width).map(|x| b[(x,y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n") }
    #[test] fn scope_choose_review_and_cancel() { let p = DocPackage { name: "Notes".into(), source: "Fedora".into(), nevras: vec!["notes-2-1.x86_64".into()], eligible: true, space: None, download: Some(4) }; let mut d = DocsDialog::new(vec![p], 0); let s = render(&d); assert!(s.contains("Choose installed apps that have documentation available.")); assert!(s.contains(">(o) Selected app: Notes")); assert!(s.contains("Unknown")); assert_eq!(s.matches('>').count(), 1); d.handle_key(key(KeyCode::Tab)); d.handle_key(key(KeyCode::Tab)); d.handle_key(key(KeyCode::Enter)); let s = render(&d); assert!(s.contains("notes-2-1.x86_64")); assert!(s.contains(">[Cancel]")); d.handle_key(key(KeyCode::Enter)); assert!(d.closed); }
    #[test] fn choose_scope_has_one_focus_and_counts_only_eligible_apps() {
        let package = |name: &str, eligible: bool, space| DocPackage { name: name.into(), source: "Fedora".into(), nevras: vec![format!("{name}-1-1.x86_64")], eligible, space, download: Some(4) };
        let mut d = DocsDialog::new(vec![package("Notes", true, Some(12)), package("Calendar", true, None), package("Image", false, Some(2))], 0);
        d.handle_key(key(KeyCode::Down)); d.handle_key(key(KeyCode::Char(' ')));
        d.handle_key(key(KeyCode::Tab)); d.handle_key(key(KeyCode::Tab)); d.handle_key(key(KeyCode::Enter));
        assert_eq!(render(&d).matches('>').count(), 1);
        d.handle_key(key(KeyCode::Down)); d.handle_key(key(KeyCode::Char(' ')));
        let screen = render(&d); assert!(screen.contains("Selected: 2")); assert!(screen.contains("Unknown"));
        d.handle_key(key(KeyCode::Down)); d.handle_key(key(KeyCode::Char(' ')));
        assert_eq!(d.chosen().len(), 2);
        d.handle_key(key(KeyCode::Tab)); d.handle_key(key(KeyCode::Tab)); d.handle_key(key(KeyCode::Enter));
        let screen = render(&d); assert_eq!(screen.matches('>').count(), 1); assert!(screen.contains("notes-1-1.x86_64") || screen.contains("Notes-1-1.x86_64")); assert!(!screen.contains("Image-1-1.x86_64"));
    }
    #[test] fn restore_uses_exact_versions_and_sanitizes_refusal() {
        fn fake(wrapper: Wrapper, verb: &str, request: &serde_json::Value) -> Result<HelperOutcome, ClientError> {
            assert!(matches!(wrapper, Wrapper::Docs));
            assert_eq!(verb, "docs-restore");
            assert_eq!(request, &serde_json::json!({"nevras":["notes-2-1.x86_64"]}));
            Ok(HelperOutcome { progress: vec![], success: false, result: serde_json::json!({"detail":{"message":"Denied\u{1b}\u{202e}"}}) })
        }
        let p = DocPackage { name: "Notes".into(), source: "Fedora".into(), nevras: vec!["notes-2-1.x86_64".into()], eligible: true, space: None, download: None };
        let mut d = DocsDialog::new(vec![p], 0);
        d.handle_key(key(KeyCode::Tab)); d.handle_key(key(KeyCode::Tab)); d.handle_key(key(KeyCode::Enter));
        assert!(matches!(d.page, Page::Review));
        d.restore_with(fake);
        assert!(!d.closed);
        assert!(d.status.contains("Denied"));
        assert!(!d.status.contains('\u{1b}') && !d.status.contains('\u{202e}'));
        let phrase = "repository key not yet trusted: fedora aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(refusal(&serde_json::json!({"detail": phrase})), phrase);
        assert_eq!(refusal(&serde_json::json!({"detail": {"message": phrase}})), phrase);
        let long = "a".repeat(1000);
        assert!(bounded_text(&long).ends_with("[truncated]"));
    }
    #[test] fn empty_choose_keeps_focus_on_buttons() {
        let mut d = DocsDialog::new(vec![], 0);
        d.handle_key(key(KeyCode::Down)); d.handle_key(key(KeyCode::Char(' ')));
        d.handle_key(key(KeyCode::Tab)); d.handle_key(key(KeyCode::Tab)); d.handle_key(key(KeyCode::Enter));
        let screen = render(&d); assert!(screen.contains("No eligible installed apps.")); assert!(screen.contains(">[Back]")); assert_eq!(screen.matches('>').count(), 1);
        d.handle_key(key(KeyCode::Tab)); d.handle_key(key(KeyCode::Enter)); assert!(render(&d).contains("Choose eligible packages"));
    }
    #[test] fn restore_rejects_oversized_selection_before_calling_helper() {
        fn unexpected(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> {
            panic!("helper must not be called");
        }
        let package = DocPackage { name: "Notes".into(), source: "Fedora".into(), nevras: vec!["x".repeat(256)], eligible: true, space: None, download: None };
        let mut dialog = DocsDialog::new(vec![package], 0);
        dialog.restore_with(unexpected);
        assert!(dialog.status.contains("invalid package version"));
        assert!(!dialog.closed);
    }

}
