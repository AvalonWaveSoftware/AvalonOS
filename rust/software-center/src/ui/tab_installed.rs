//! Installed-app view. The caller supplies installed records and resolved plans.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use crate::{helper_client::{self, Wrapper, HelperOutcome, ClientError}, sanitize};
use super::{Action, TabView};
use super::docs_dialog::{DocPackage, DocsDialog};

fn clean(s: &str) -> String { sanitize::sanitize_text(s, false) }
#[derive(Clone, Debug)]
pub struct InstalledItem { pub name: String, pub version: String, pub source: Option<String>, pub documentation: String, pub kind: String, pub key: String, pub protected_reason: Option<String>, pub docs: DocPackage }
/// A plan must come from a trusted resolver for the selected item, including
/// all personal-file exceptions and dependency effects.
#[derive(Clone, Debug)]
pub struct RemovalPlan { pub key: String, pub effects: Vec<String>, pub exceptions: Vec<String>, pub download: Option<u64>, pub freed: Option<u64> }
#[derive(Default)]
pub struct InstalledView { pub demo: bool, pub items: Vec<InstalledItem>, pub failed_sources: Vec<String>, pub error: Option<String>, pub plan: Option<RemovalPlan>, pub cursor: usize, pub status: String, review: bool, confirm: bool, pub docs: Option<DocsDialog> }
impl InstalledView {
    pub fn is_list(&self) -> bool { !self.review && self.docs.is_none() }
    fn remove_with(&mut self, call: fn(Wrapper, &str, &serde_json::Value) -> Result<HelperOutcome, ClientError>) {
        if let (Some(item), Some(plan)) = (self.items.get(self.cursor), self.plan.as_ref()) {
            if item.protected_reason.is_none() && plan.key == item.key && ["rpm", "flatpak"].contains(&item.kind.as_str()) {
                self.status = match call(Wrapper::Apps, "remove", &serde_json::json!({"names": [item.key], "kind": item.kind})) {
                    Ok(out) if out.success => "Removal completed. Refresh installed apps.".into(),
                    Ok(out) => format!("Removal failed: {}", super::docs_dialog::refusal(&out.result)),
                    Err(error) => clean(&helper_client::describe("Removal", &error)),
                };
            }
        }
        self.review = false;
    }
    fn review_with(&mut self, resolve: &dyn Fn(bool, &str, &str) -> Result<RemovalPlan, String>) {
        if let Some(item) = self.items.get(self.cursor) {
            if let Some(reason) = &item.protected_reason { self.status = format!("Cannot remove: {}", clean(reason)); return; }
            if !self.plan.as_ref().is_some_and(|p| p.key == item.key) {
                match resolve(self.demo, &item.key, &item.kind) {
                    Ok(plan) if plan.key == item.key => self.plan = Some(plan),
                    Ok(_) => { self.plan = None; self.status = "Cannot remove: Removal plan unavailable".into(); return; },
                    Err(error) => { self.plan = None; self.status = format!("Cannot remove: {}", clean(&error)); return; }
                }
            }
            self.review = true; self.confirm = false; self.status.clear();
        }
    }
}
impl TabView for InstalledView {
    fn title(&self) -> &'static str { "Installed" }
    fn hints(&self) -> &'static str { if self.review { super::super::hints::REVIEW } else { super::super::hints::INSTALLED } }
    fn render(&self, f: &mut Frame<'_>, area: Rect) {
        if let Some(dialog) = &self.docs { dialog.render(f, area); return; }
        let mut lines = Vec::new();
        if self.review {
            if let (Some(item), Some(plan)) = (self.items.get(self.cursor), self.plan.as_ref()) {
                lines.push(format!("Remove: {} {} from {}", clean(&item.name), clean(&item.version), clean(item.source.as_deref().filter(|s| !s.is_empty()).unwrap_or("Source missing"))));
                for effect in &plan.effects { lines.push(format!("Also remove: {}", clean(effect))); }
                let size = |s: Option<u64>| s.map(|n| format!("{n} bytes")).unwrap_or_else(|| "Unknown".into());
                lines.push(format!("Download: {}    Space freed: {}", size(plan.download), size(plan.freed)));
                lines.push("Personal files: kept.".into());
                if plan.exceptions.is_empty() { lines.push("Exceptions: none.".into()); } else { lines.push("Exceptions:".into()); for exception in &plan.exceptions { lines.push(format!("  {}", clean(exception))); } }
                if plan.download.is_none() || plan.freed.is_none() { lines.push("Some sizes could not be determined.".into()); }
                lines.push(format!("{}[Cancel]  {}[Remove]", if !self.confirm { ">" } else { " " }, if self.confirm { ">" } else { " " }));
            }
        } else {
            lines.push("Find installed: [ ]".into()); lines.push("App  Source  Documentation  Status".into());
            if self.items.is_empty() && self.error.is_none() && self.failed_sources.is_empty() { lines.push("No apps are installed yet. [Browse apps]".into()); }
            for (i, item) in self.items.iter().enumerate() { lines.push(format!("{}{}  {}  {}  Installed", if i == self.cursor { ">" } else { " " }, clean(&item.name), clean(item.source.as_deref().filter(|s| !s.is_empty()).unwrap_or("Source missing")), clean(&item.documentation))); }
            lines.push("d Add documentation...    r Remove".into());
            lines.push("Skipped = left out on purpose to save space; Changed = a doc file was removed or altered by hand (shown separately; Add documentation repairs it).".into());
        }
        for source in &self.failed_sources { lines.push(format!("Could not check {}.", clean(source))); }
        if let Some(e) = &self.error { lines.push(clean(e)); } if !self.status.is_empty() { lines.push(clean(&self.status)); }
        lines.push(self.hints().into());
        f.render_widget(Paragraph::new(lines.join("\n")).block(Block::default().title(if self.review { "Review removal" } else { "Installed" }).borders(Borders::ALL)).wrap(Wrap { trim: false }), area);
    }
    fn handle_key(&mut self, key: KeyEvent) -> Action {
        if let Some(dialog) = &mut self.docs { dialog.handle_key(key); if dialog.closed { self.status = dialog.status.clone(); self.docs = None; } return Action::None; }
        if self.review { match key.code { KeyCode::Esc => self.review = false, KeyCode::Tab | KeyCode::BackTab => self.confirm = !self.confirm, KeyCode::Enter if !self.confirm => self.review = false, KeyCode::Char('?') => return Action::OpenHelp, KeyCode::Char('q') => return Action::Quit, KeyCode::Enter => {
            self.remove_with(helper_client::call);
        }, _ => {} } return Action::None; }
        match key.code {
            KeyCode::Up => self.cursor = self.cursor.saturating_sub(1), KeyCode::Down => self.cursor = self.cursor.saturating_add(1).min(self.items.len().saturating_sub(1)),
            KeyCode::Char('r') => self.review_with(&crate::inventory::removal_plan),
            KeyCode::Char('d') if !self.items.is_empty() => self.docs = Some(DocsDialog::new(self.items.iter().map(|i| i.docs.clone()).collect(), self.cursor)),
            KeyCode::Char('?') => return Action::OpenHelp, KeyCode::Char('m') => return Action::OpenMore, KeyCode::Char('q') => return Action::Quit, _ => {}
        } Action::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn timeout(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::Timeout) }
    fn cancelled(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::AuthCancelled) }
    fn invalid(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::InvalidInput) }
    #[test] fn removal_helper_errors_are_described() {
        let mut v = InstalledView::default(); v.items.push(item());
        v.plan = Some(RemovalPlan { key: "notes".into(), effects: vec![], exceptions: vec![], download: None, freed: None });
        for (call, expected) in [(timeout as fn(Wrapper, &str, &serde_json::Value) -> Result<HelperOutcome, ClientError>, "may still be running"), (cancelled, "authentication was cancelled"), (invalid, "Removal failed: Invalid helper request.")] {
            v.review = true; v.remove_with(call); assert!(!v.review); assert!(v.status.contains(expected));
            if expected == "may still be running" { assert!(!v.status.contains("failed")); }
        }
    }
    #[test]
    fn untrusted_repository_key_is_visible() {
        const PHRASE: &str = "repository key not yet trusted: fedora aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        fn refused(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> {
            Ok(HelperOutcome { progress: vec![], success: false, result: serde_json::json!({"detail": PHRASE}) })
        }
        let mut v = InstalledView::default();
        v.items.push(item());
        v.plan = Some(RemovalPlan { key: "notes".into(), effects: vec![], exceptions: vec![], download: None, freed: None });
        v.review = true;
        v.remove_with(refused);
        assert!(v.status.contains(PHRASE));
        assert!(render(&v).contains(PHRASE));
    }
    use crossterm::event::KeyModifiers;
    use ratatui::{backend::TestBackend, Terminal};
    fn key(code: KeyCode) -> KeyEvent { KeyEvent::new(code, KeyModifiers::NONE) }
    fn item() -> InstalledItem { InstalledItem { name: "Notes\u{1b}".into(), version: "2.0".into(), source: None, documentation: "Skipped".into(), kind: "rpm".into(), key: "notes".into(), protected_reason: None, docs: DocPackage { name: "Notes".into(), source: "Fedora".into(), nevras: vec!["notes-2-1.x86_64".into()], eligible: true, space: Some(12), download: Some(4) } } }
    fn render(view: &InstalledView) -> String { let mut t = Terminal::new(TestBackend::new(120, 30)).unwrap(); t.draw(|f| { let area = f.area(); view.render(f, area); }).unwrap(); let b = t.backend().buffer(); (0..b.area.height).map(|y| (0..b.area.width).map(|x| b[(x,y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n") }
    #[test] fn list_empty_offline_and_error() { let mut v = InstalledView::default(); assert!(render(&v).contains("No apps are installed yet")); v.items.push(item()); v.failed_sources.push("Fedora".into()); v.error = Some("Error\u{1b}".into()); let s = render(&v); for text in ["Notes", "Source missing", "Skipped", "Could not check Fedora.", "Error"] { assert!(s.contains(text)); } assert!(!s.contains('\u{1b}')); }
    #[test] fn review_cancel_and_protection() { let mut v = InstalledView::default(); v.items.push(item()); v.review_with(&|_, _, _| Err("unavailable".into())); assert!(v.status.contains("unavailable")); v.items[0].protected_reason = Some("required by system".into()); v.handle_key(key(KeyCode::Char('r'))); assert!(v.status.contains("required by system")); v.items[0].protected_reason = None; v.review_with(&|_, key, _| Ok(RemovalPlan { key: key.into(), effects: vec!["component".into()], exceptions: vec!["settings".into()], download: Some(0), freed: None })); let s = render(&v); for text in ["Review removal", "Personal files: kept.", "Exceptions:", "settings", ">[Cancel]", "Unknown"] { assert!(s.contains(text)); } v.handle_key(key(KeyCode::Enter)); assert!(!v.review); }
    #[test] fn resolve_review_and_recompute_wrong_key() {
        let mut v = InstalledView::default(); v.demo = true; v.items.push(item());
        let calls = std::cell::Cell::new(0);
        let resolve = |demo: bool, key: &str, kind: &str| { calls.set(calls.get() + 1); assert!(demo); assert_eq!(kind, "rpm"); Ok(RemovalPlan { key: key.into(), effects: vec![], exceptions: vec![], download: Some(0), freed: Some(1) }) };
        v.review_with(&resolve); assert!(v.review); assert_eq!(calls.get(), 1);
        v.handle_key(key(KeyCode::Esc)); v.plan.as_mut().unwrap().key = "other".into();
        v.review_with(&resolve); assert!(v.review); assert_eq!(calls.get(), 2); assert_eq!(v.plan.as_ref().unwrap().key, "notes");
    }
    #[test] fn failed_plan_refuses_review() {
        let mut v = InstalledView::default(); v.items.push(item());
        v.review_with(&|_, _, _| Err("bad\u{1b}query".into()));
        assert!(!v.review); assert!(v.plan.is_none()); assert_eq!(v.status, "Cannot remove: badquery");
    }

}
