//! Review and apply the exact plan returned by the update-all helper.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use serde_json::{Value, json};
use software_center::helper_client::{self, ClientError, Wrapper};
use super::{Action, TabView};

#[derive(Default)]
pub struct UpdateAll { plan: Option<Value>, screen: Screen, selected: usize, message: String }
#[derive(Default, PartialEq, Eq)]
enum Screen { #[default] Review, Changes, Drift, Result, Error }
fn text(value: &str) -> String { software_center::sanitize::strip_controls(value).replace(['\n', '\t'], " ") }
fn strings(value: &Value) -> impl Iterator<Item = &str> { value.as_array().into_iter().flatten().filter_map(Value::as_str) }
impl UpdateAll {
    pub fn load(&mut self) {
        self.plan = None; self.selected = 0;
        match helper_client::call(Wrapper::UpdateAll, "update-all-plan", &json!({})) {
            Ok(out) if out.success && out.result["detail"].is_object() => { self.plan = Some(out.result["detail"].clone()); self.screen = Screen::Review; }
            _ => { self.message = "Could not check updates.".into(); self.screen = Screen::Error; }
        }
    }
    fn apply(&mut self) {
        let Some(plan) = self.plan.as_ref() else { return };
        match helper_client::call(Wrapper::UpdateAll, "update-all", plan) {
            Err(ClientError::PlanDrift) => { self.screen = Screen::Drift; self.selected = 0; }
            Ok(out) => {
                let detail = &out.result["detail"];
                let counts = |name: &str| format!("{}: updated {}, failed {}", name, detail[name.to_lowercase().as_str()]["updated"].as_u64().unwrap_or(0), detail[name.to_lowercase().as_str()]["failed"].as_u64().unwrap_or(0));
                let valid = ["rpm", "flatpak"].iter().all(|n| detail[*n]["updated"].as_u64().is_some() && detail[*n]["failed"].as_u64().is_some());
                let complete = out.success && valid && detail["rpm"]["failed"].as_u64() == Some(0) && detail["flatpak"]["failed"].as_u64() == Some(0);
                self.message = if valid { format!("{}\n{}\n{}", if complete { "Update complete" } else { "Partly updated or failed" }, counts("RPM"), counts("Flatpak")) } else { "Update failed; result details unavailable.".into() };
                self.screen = Screen::Result;
            }
            Err(_) => { self.message = "Update failed.".into(); self.screen = Screen::Error; }
        }
    }
    fn body(&self) -> String {
        match self.screen {
            Screen::Drift => "The updates changed after this review. No change was made.\nReview them again before you approve.\n\n[Back]  [Review again]".into(),
            Screen::Result | Screen::Error => self.message.clone(),
            Screen::Review | Screen::Changes => {
                let Some(p) = &self.plan else { return "Could not check updates.".into() };
                let rpm = p["rpm"].as_array().map_or(0, Vec::len);
                let flatpak = p["flatpak"].as_array().map_or(0, Vec::len);
                let mut lines = vec![format!("Update: {rpm} RPM packages, {flatpak} Flatpaks"), format!("Components: {}", p["components"].as_u64().unwrap_or(0))];
                if let Some(sources) = p["sources"].as_object() { for (name, count) in sources { lines.push(format!("{}: {}", text(name), count.as_u64().unwrap_or(0))); } }
                for source in strings(&p["third_party"]) { lines.push(format!("Third-party source ID: {}", text(source))); }
                if let Some(items) = p["flatpak"].as_array() { for item in items { for access in strings(&item["more_access"]) { lines.push(format!("{} asks for MORE access: {}", text(item["ref"].as_str().unwrap_or("Flatpak")), text(access))); } } }
                lines.push("Flatpak: system apps only.".into());
                if self.screen == Screen::Changes {
                    if let Some(items) = p["rpm"].as_array() { for item in items { lines.push(format!("{} {}", text(item["action"].as_str().unwrap_or("change")), text(item["nevra"].as_str().unwrap_or("")))); } }
                    if let Some(items) = p["flatpak"].as_array() { for item in items { lines.push(format!("{}  {}", text(item["ref"].as_str().unwrap_or("")), text(item["new_commit"].as_str().unwrap_or("")))); } }
                    lines.push("Esc back".into());
                } else { lines.push("[Show all changes]".into()); lines.push(format!("{}[Cancel]  {}[Update all]", if self.selected == 0 { ">" } else { " " }, if self.selected == 1 { ">" } else { " " })); lines.push(super::super::hints::REVIEW.into()); }
                lines.join("\n")
            }
        }
    }
}
impl TabView for UpdateAll {
    fn title(&self) -> &'static str { "Updates" }
    fn render(&self, f: &mut Frame<'_>, area: Rect) { let title = match self.screen { Screen::Review => "Review update all", Screen::Changes => "All changes", Screen::Drift => "Updates changed", Screen::Result => "Result", Screen::Error => "Updates" }; f.render_widget(Paragraph::new(self.body()).block(Block::default().title(title).borders(Borders::ALL)).wrap(Wrap { trim: false }), area); }
    fn handle_key(&mut self, key: KeyEvent) -> Action {
        match key.code {
            KeyCode::Char('?') => return Action::OpenHelp,
            KeyCode::Char('q') => return Action::Quit,
            KeyCode::Esc if self.screen == Screen::Changes => self.screen = Screen::Review,
            KeyCode::Esc => return Action::Close,
            KeyCode::Tab if self.screen == Screen::Review || self.screen == Screen::Drift => self.selected = 1 - self.selected,
            KeyCode::Char('s') if self.screen == Screen::Review => self.screen = Screen::Changes,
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
}
