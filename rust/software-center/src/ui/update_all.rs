//! Review and apply the exact plan returned by the update-all helper.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use crate::helper_client::{self, ClientError, HelperOutcome, Wrapper};
use super::{Action, TabView};

#[derive(Default)]
pub struct UpdateAll { plan: Option<Value>, screen: Screen, selected: usize, message: String, scroll: u16, source_names: BTreeMap<String, String>, pending_count: Option<usize> }
#[derive(Default, PartialEq, Eq)]
enum Screen { #[default] Review, Changes, Drift, Result, Error }
fn text(value: &str) -> String { crate::sanitize::strip_controls(value).replace(['\n', '\t'], " ") }
fn strings(value: &Value) -> impl Iterator<Item = &str> { value.as_array().into_iter().flatten().filter_map(Value::as_str) }
// DNF's dump is INI-like; retain names only for the exact source ID.
fn valid_plan(p: &Value) -> bool {
    p["rpm"].is_array() && p["flatpak"].is_array() && p["sources"].as_object().is_some_and(|s| s.values().all(|v| v.as_u64().is_some()))
        && p["third_party"].as_array().is_some_and(|s| s.iter().all(Value::is_string)) && p["components"].as_u64().is_some()
}
fn parse_source_names(output: &str) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    let mut id = "";
    for line in output.lines() {
        let line = line.trim();
        if let Some(section) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) { id = section; }
        else if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "name" && !id.is_empty() && !value.trim().is_empty() { names.insert(id.to_owned(), value.trim().to_owned()); }
        }
    }
    names
}
impl UpdateAll {
    pub fn load(&mut self) {
        self.load_with(helper_client::call);
        if self.plan.is_some() {
            match helper_client::query_update_list() {
                Ok(packages) => self.pending_count = Some(packages.len()),
                Err(error) => { self.plan = None; self.pending_count = None; self.message = error; self.screen = Screen::Error; }
            }
        }
    }
    fn load_with(&mut self, call: fn(Wrapper, &str, &Value) -> Result<HelperOutcome, ClientError>) {
        self.plan = None; self.pending_count = None; self.selected = 0; self.scroll = 0; self.message.clear(); self.source_names.clear();
        match call(Wrapper::UpdateAll, "update-all-plan", &json!({})) {
            Ok(out) if out.success && valid_plan(&out.result["detail"]) => { self.plan = Some(out.result["detail"].clone()); self.screen = Screen::Review;
                if self.plan.as_ref().is_some_and(|p| p["third_party"].as_array().is_some_and(|a| !a.is_empty())) {
                match call(Wrapper::Source, "repo-list", &json!({})) {
                    Ok(sources) if sources.success => {
                        if let Some(output) = sources.result["detail"]["output"].as_str() { self.source_names = parse_source_names(output); }
                    }
                    Ok(_) => {},
                    Err(error) => { self.message = helper_client::describe("Update all", &error); self.screen = Screen::Result; }
                } } }
            Err(error) => { self.message = helper_client::describe("Update all", &error); self.screen = Screen::Error; }
            _ => { self.message = "Could not check updates.".into(); self.screen = Screen::Error; }
        }
    }
    fn apply(&mut self) {
        self.apply_with(helper_client::call);
    }
    fn apply_with(&mut self, call: fn(Wrapper, &str, &Value) -> Result<HelperOutcome, ClientError>) {
        let Some(plan) = self.plan.as_ref() else { return };
        match call(Wrapper::UpdateAll, "update-all", plan) {
            Err(ClientError::PlanDrift) => { self.screen = Screen::Drift; self.selected = 0; }
            Ok(out) => {
                let detail = &out.result["detail"];
                if let Some(message) = detail.as_str() {
                    self.message = text(message);
                    self.screen = Screen::Result;
                    return;
                }
                let counts = |name: &str| format!("{}: updated {}, failed {}", name, detail[name.to_lowercase().as_str()]["updated"].as_u64().unwrap_or(0), detail[name.to_lowercase().as_str()]["failed"].as_u64().unwrap_or(0));
                let valid = ["rpm", "flatpak"].iter().all(|n| detail[*n]["updated"].as_u64().is_some() && detail[*n]["failed"].as_u64().is_some());
                let complete = out.success && valid && detail["rpm"]["failed"].as_u64() == Some(0) && detail["flatpak"]["failed"].as_u64() == Some(0);
                self.message = if valid { format!("{}\n{}\n{}", if complete { "Update complete" } else { "Partly updated or failed" }, counts("RPM"), counts("Flatpak")) } else { "Update failed; result details unavailable.".into() };
                self.screen = Screen::Result;
            }
            Err(error) => { self.message = helper_client::describe("Update all", &error); self.screen = Screen::Result; self.scroll = 0; }
        }
    }
    fn body(&self) -> String {
        match self.screen {
            Screen::Drift => "The updates changed after this review. No change was made.\nReview them again before you approve.\n\n[Back]  [Review again]".into(),
            Screen::Result | Screen::Error => self.message.clone(),
            Screen::Review | Screen::Changes => {
                let Some(p) = &self.plan else { return "Could not check updates.".into() };
                let rpm = self.pending_count.unwrap_or_else(|| p["rpm"].as_array().map_or(0, Vec::len));
                let flatpak = p["flatpak"].as_array().map_or(0, Vec::len);
                let mut lines = vec![format!("Update: {rpm} RPM packages, {flatpak} Flatpaks"), format!("Components: {}", p["components"].as_u64().unwrap_or(0))];
                if let Some(sources) = p["sources"].as_object() { for (name, count) in sources { lines.push(format!("{}: {}", text(name), count.as_u64().unwrap_or(0))); } }
                for source in strings(&p["third_party"]) { let name = self.source_names.get(source).map(String::as_str).unwrap_or("Name unavailable"); lines.push(format!("Third-party source: {} (ID: {})", text(name), text(source))); }
                if let Some(items) = p["flatpak"].as_array() { for item in items { for access in strings(&item["more_access"]) { lines.push(format!("{} asks for MORE access: {}", text(item["ref"].as_str().unwrap_or("Flatpak")), text(access))); } } }
                lines.push("Flatpak: system apps only.".into());
                if self.screen == Screen::Changes {
                    if let Some(items) = p["rpm"].as_array() { for item in items { lines.push(format!("{} {}", text(item["action"].as_str().unwrap_or("change")), format!("{}  Source: {}", text(item["nevra"].as_str().unwrap_or("")), text(item["repo"].as_str().unwrap_or("unknown"))))); } }
                    if let Some(items) = p["flatpak"].as_array() { for item in items { lines.push(format!("{}  {}", text(item["ref"].as_str().unwrap_or("")), format!("{} -> {}  Source: {}", text(item["current_commit"].as_str().unwrap_or("")), text(item["new_commit"].as_str().unwrap_or("")), text(item["remote"].as_str().unwrap_or("unknown"))))); } }
                    lines.push("Up/Down scroll  Esc back".into());
                } else { lines.push("[Show all changes] (s)".into()); lines.push(format!("{}[Cancel]  {}[Update all]", if self.selected == 0 { ">" } else { " " }, if self.selected == 1 { ">" } else { " " })); lines.push(format!("Up/Down scroll  s show all changes  {}", super::super::hints::REVIEW)); }
                lines.join("\n")
            }
        }
    }
}
impl TabView for UpdateAll {
    fn title(&self) -> &'static str { "Updates" }
    fn render(&self, f: &mut Frame<'_>, area: Rect) { let title = match self.screen { Screen::Review => "Review update all", Screen::Changes => "All changes", Screen::Drift => "Updates changed", Screen::Result => "Result", Screen::Error => "Updates" }; f.render_widget(Paragraph::new(self.body()).block(Block::default().title(title).borders(Borders::ALL)).wrap(Wrap { trim: false }).scroll((self.scroll, 0)), area); }
    fn handle_key(&mut self, key: KeyEvent) -> Action {
        match key.code {
            KeyCode::Char('?') => return Action::OpenHelp,
            KeyCode::Char('q') => return Action::Quit,
            KeyCode::Esc if self.screen == Screen::Changes => { self.screen = Screen::Review; self.scroll = 0; },
            KeyCode::Up if self.screen == Screen::Changes || self.screen == Screen::Review => self.scroll = self.scroll.saturating_sub(1),
            KeyCode::Down if self.screen == Screen::Changes || self.screen == Screen::Review => self.scroll = self.scroll.saturating_add(1).min(self.body().lines().count().saturating_sub(1).min(u16::MAX as usize) as u16),
            KeyCode::Esc => return Action::Close,
            KeyCode::Tab if self.screen == Screen::Review || self.screen == Screen::Drift => self.selected = 1 - self.selected,
            KeyCode::Char('s') if self.screen == Screen::Review => { self.screen = Screen::Changes; self.scroll = 0; },
            KeyCode::Enter if self.screen == Screen::Review && self.selected == 1 => self.apply(),
            KeyCode::Enter if self.screen == Screen::Drift && self.selected == 1 => self.load(),
            KeyCode::Enter if self.screen != Screen::Changes => return Action::Close,
            _ => {}
        } Action::None
    }
    fn hints(&self) -> &'static str { super::super::hints::REVIEW }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn timeout(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::Timeout) }
    fn cancelled(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::AuthCancelled) }
    fn invalid(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::InvalidInput) }
    #[test] fn plan_and_apply_describe_helper_errors() {
        let mut v = UpdateAll::default();
        for (call, expected) in [(timeout as fn(Wrapper, &str, &serde_json::Value) -> Result<HelperOutcome, ClientError>, "may still be running"), (cancelled, "authentication was cancelled"), (invalid, "Update all failed: Invalid helper request.")] {
            v.load_with(call); assert!(v.body().contains(expected));
            if expected == "may still be running" { assert!(!v.body().contains("failed")); }
            v.plan = Some(json!({})); v.apply_with(call);
            assert!(v.screen == Screen::Result); assert!(v.body().contains(expected));
            if expected == "may still be running" { assert!(!v.body().contains("failed")); assert!(!v.body().contains("Retry")); }
            assert_eq!(v.handle_key(KeyEvent::new(KeyCode::Enter, crossterm::event::KeyModifiers::NONE)), Action::Close);
        }
    }
    #[test] fn source_lookup_timeout_is_visible_and_closes() {
        fn source_timeout(_: Wrapper, verb: &str, _: &Value) -> Result<HelperOutcome, ClientError> {
            if verb == "repo-list" { Err(ClientError::Timeout) } else {
                Ok(HelperOutcome { progress: vec![], success: true, result: json!({"detail":{"rpm":[],"flatpak":[],"sources":{},"third_party":["example"],"components":0}}) })
            }
        }
        let mut v = UpdateAll::default(); v.load_with(source_timeout);
        assert!(v.screen == Screen::Result); assert!(v.body().contains("may still be running"));
        assert!(!v.body().contains("failed")); assert!(!v.body().contains("Retry"));
        assert_eq!(v.handle_key(KeyEvent::new(KeyCode::Enter, crossterm::event::KeyModifiers::NONE)), Action::Close);
    }
    #[test] fn plan_drift_still_requests_review() {
        fn drift(_: Wrapper, _: &str, _: &Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::PlanDrift) }
        let mut v = UpdateAll::default(); v.plan = Some(json!({})); v.apply_with(drift);
        assert!(v.screen == Screen::Drift); assert!(v.body().contains("Review again"));
    }
    use ratatui::{backend::TestBackend, Terminal};
    #[test]
    fn review_renders_permissions_and_defaults_to_cancel() {
        let mut view = UpdateAll::default();
        view.plan = Some(json!({"rpm":[],"flatpak":[{"ref":"app/example/x/stable","more_access":["filesystems=home"]}],"components":0,"sources":{"flathub":1},"third_party":[]}));
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
        terminal.draw(|f| { let area = f.area(); view.render(f, area); }).unwrap();
        let buffer = terminal.backend().buffer();
        let output = (0..buffer.area.height).map(|y| (0..buffer.area.width).map(|x| buffer[(x,y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n");
        assert!(output.contains("MORE access"));
        assert!(output.contains(">[Cancel]"));
        assert_eq!(view.handle_key(KeyEvent::new(KeyCode::Enter, crossterm::event::KeyModifiers::NONE)), Action::Close);
    }
    #[test]
    fn source_names_changes_and_navigation() {
        let mut view = UpdateAll::default();
        view.source_names = parse_source_names("[avalonos-sc-extra]\nname = Extra Repo\n");
        view.plan = Some(json!({"rpm":[{"action":"upgrade","nevra":"pkg-2.x86_64","repo":"avalonos-sc-extra"}],"flatpak":[{"ref":"app/example/x/stable","remote":"flathub","current_commit":"old","new_commit":"new","more_access":["filesystems=home"]}],"components":1,"sources":{"avalonos-sc-extra":1,"flathub":1},"third_party":["avalonos-sc-extra"]}));
        let body = view.body();
        for value in ["Components: 1", "avalonos-sc-extra: 1", "Extra Repo (ID: avalonos-sc-extra)", "MORE access", "system apps only", "[Show all changes]"] { assert!(body.contains(value), "{value}"); }
        let key = |code| KeyEvent::new(code, crossterm::event::KeyModifiers::NONE);
        view.handle_key(key(KeyCode::Char('s')));
        assert!(view.body().contains("old -> new"));
        assert!(view.body().contains("pkg-2.x86_64"));
        view.handle_key(key(KeyCode::Down));
        assert_eq!(view.scroll, 1);
        view.handle_key(key(KeyCode::Esc));
        assert!(view.screen == Screen::Review);
        assert_eq!(view.scroll, 0);
    }
    #[test]
    fn untrusted_repository_key_is_visible() {
        const PHRASE: &str = "repository key not yet trusted: fedora aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        fn refused(_: Wrapper, _: &str, _: &Value) -> Result<HelperOutcome, ClientError> {
            Ok(HelperOutcome { progress: vec![], success: false, result: json!({"detail": PHRASE}) })
        }
        let mut view = UpdateAll::default();
        view.plan = Some(json!({}));
        view.apply_with(refused);
        assert!(view.screen == Screen::Result);
        assert_eq!(view.body(), PHRASE);
        let mut terminal = Terminal::new(TestBackend::new(160, 8)).unwrap();
        terminal.draw(|f| { let area = f.area(); view.render(f, area); }).unwrap();
        let buffer = terminal.backend().buffer();
        let output = (0..buffer.area.height).map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n");
        assert!(output.contains(PHRASE));
    }

}
