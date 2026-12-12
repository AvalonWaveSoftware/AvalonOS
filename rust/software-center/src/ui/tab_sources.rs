//! Sources view. Inventory is supplied by the host; no source state is invented.
#[path = "source_forms.rs"] mod source_forms;
use source_forms::{Form, Kind};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use super::{Action, TabView};
use crate::helper_client::{self, Wrapper, HelperOutcome, ClientError};
use serde_json::json;
use std::{io::Read, process::{Command, Stdio}};

const LIST_HINT: &str = "Left/Right or Tab switch tabs  Up/Down select  a add  e edit  o on/off  r remove  Enter details  ? help  q quit";
const DETAIL_HINT: &str = "o turn off  Esc back  ? help  q quit";
const FORM_HINT: &str = "Tab move  Enter select  Esc cancel  ? help  q quit";

/// Unknown trust and metadata must not be presented as successful verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust { Checked, NotChecked, Unknown }
#[derive(Clone, Debug)]
pub struct Source {
    pub name: String, pub id: String, pub host: String, pub address: String,
    pub enabled: bool, pub built_in: bool, pub flatpak: bool,
    pub trust: Trust, pub metadata_signed: Option<bool>, pub fingerprint: Option<String>,
}
impl Source {
    fn core(&self) -> bool { !self.flatpak && ["fedora", "updates", "avalonos"].contains(&self.id.as_str()) }
    fn identity(&self) -> String { format!("{}  |  Source ID: {}  |  Host: {}", safe(&self.name), safe(&self.id), safe(&self.host)) }
    fn trust(&self) -> &'static str { match self.trust { Trust::Checked => "Signatures checked", Trust::NotChecked => "Not checked", Trust::Unknown => "Unknown" } }
}
// Render security identifiers without allowing controls or invisible format characters to disguise them.
fn safe(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().take(2048) {
        if c.is_control() || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}') { out.push_str(&format!("\\u{{{:x}}}", c as u32)); } else { out.push(c); }
    }
    out
}
#[derive(Default)]
enum Screen { #[default] List, Details, Choice, Form, Review, TurnOff, Toggle, Remove, Message(String) }
#[derive(Default)]
pub struct SourcesView {
    pub sources: Vec<Source>, pub failed_sources: Vec<String>, pub error: Option<String>,
    cursor: usize, screen: Screen, choice: usize, focus: usize, form: Form, editing: bool, confirmation: String, preview: String,
}
impl SourcesView {
    pub fn is_list(&self) -> bool { matches!(self.screen, Screen::List) }
    pub fn new(sources: Vec<Source>) -> Self { Self { sources, ..Self::default() } }
    pub fn warnings(&self) -> Vec<String> { self.sources.iter().filter(|s| s.core() && !s.enabled).map(|s| format!("{} updates are turned off.  Turn on again: Sources > select {} > o", safe(&s.name), safe(&s.name))).collect() }
    fn selected(&self) -> Option<&Source> { self.sources.get(self.cursor) }
    fn kind(&self) -> Kind { if self.choice == 0 { Kind::Rpm } else { Kind::Flatpak } }
    fn start_action(&mut self, action: char) {
        let Some(source) = self.selected().cloned() else { return };
        self.focus = 0;
        match action {
            'e' if source.core() || source.flatpak => self.screen = Screen::Message("This source cannot be edited here.".into()),
            'e' => { self.choice = 0; self.editing = true; self.form = Form::default(); self.form.name = source.name; self.form.address = source.address; self.screen = Screen::Form; },
            'o' if source.flatpak => self.screen = Screen::Message("Changing the enabled state of Flatpak sources is not supported by the source helper.".into()),
            'o' if source.core() && source.enabled => { self.confirmation.clear(); self.screen = Screen::TurnOff; },
            'o' => self.screen = Screen::Toggle,
            'r' if source.core() => self.screen = Screen::Message("This system source cannot be removed.".into()),
            'r' => self.screen = Screen::Remove,
            _ => ()
        }
    }
    fn submit(&mut self, wrapper: Wrapper, verb: &str, request: serde_json::Value) {
        self.submit_with(wrapper, verb, request, helper_client::call);
    }
    fn submit_with(&mut self, wrapper: Wrapper, verb: &str, request: serde_json::Value, call: fn(Wrapper, &str, &serde_json::Value) -> Result<HelperOutcome, ClientError>) {
        let message = match call(wrapper, verb, &request) {
            Ok(out) if out.success => "Source change completed. Refresh the source list to see the result.".into(),
            Ok(out) => format!("Source change failed: {}", safe(&out.result.to_string())),
            Err(e) => safe(&helper_client::describe("Source change", &e)),
        };
        self.screen = Screen::Message(message);
    }
    fn content(&self) -> String {
        let mut lines = self.warnings();
        match &self.screen {
            Screen::List => {
                lines.push("Software sources".into());
                if let Some(e) = &self.error { lines.push(format!("Could not load software sources: {}", safe(e))); }
                for name in &self.failed_sources { lines.push(format!("Could not check {}.", safe(name))); }
                if self.sources.is_empty() && self.error.is_none() && self.failed_sources.is_empty() { lines.push("No software sources are configured. Add one to find apps and updates.".into()); }
                else {
                    lines.push("  Name  ID  Host  Status  Trust  From".into());
                    for (i, s) in self.sources.iter().enumerate() { lines.push(format!("{}{}  {}  {}  {}  {}  {}", if i == self.cursor { ">" } else { " " }, safe(&s.name), safe(&s.id), safe(&s.host), if s.enabled { "On" } else { "Off" }, s.trust(), if s.built_in { "Built in" } else { "Added by admin" })); }
                    lines.push("Signatures checked means checking is on and a key is on file; it does not guarantee safety.".into());
                }
            }
            Screen::Details => if let Some(s) = self.selected() {
                lines.push("Source details".into()); lines.push(s.identity());
                lines.push(format!("Kind: {}  Status: {}  Trust: {}  From: {}", if s.flatpak { "Flatpak" } else { "RPM" }, if s.enabled { "On" } else { "Off" }, s.trust(), if s.built_in { "Built in" } else { "Added by admin" }));
                lines.push(format!("Web address: {}", safe(&s.address)));
                lines.push(format!("Metadata signed: {}", match s.metadata_signed { Some(true) => "Yes", Some(false) => "No (Metadata not signed)", None => "Unknown" }));
                lines.push(format!("Signing key fingerprint: {}", s.fingerprint.as_deref().map(safe).unwrap_or_else(|| "Not available yet".into())));
                lines.push("Fingerprint is information only; it is not an approval step.".into());
                if s.core() { lines.push("This system source cannot be removed or edited. Turning it off needs a warning.".into()); }
            },
            Screen::Choice => {
                lines.push("Add software source\nWhat kind of source do you want to add?".into());
                for (i, text) in ["System app source (RPM)\n     Apps and updates installed as system packages, like Fedora's own.", "Flatpak app source\n     Apps installed as Flatpaks, like those from Flathub."].iter().enumerate() { lines.push(format!("{}({}) {}", if self.focus == 0 && self.choice == i { ">" } else { " " }, if self.choice == i { "o" } else { " " }, text)); }
                lines.push(format!("{}[Cancel]  {}[Continue]", if self.focus == 1 { ">" } else { " " }, if self.focus == 2 { ">" } else { " " }));
            }
            Screen::Form => {
                lines.push(if self.editing { "Edit source".into() } else { format!("Add software source: {}", if self.choice == 0 { "RPM" } else { "Flatpak" }) });
                if self.editing { if let Some(s) = self.selected() { lines.push(s.identity()); } }
                for (i, (label, value)) in [("Name", &self.form.name), ("Web address", &self.form.address), ("Signing key", &self.form.key)].iter().enumerate() { if self.editing && i == 2 { continue; } lines.push(format!("{}{}: [{}]", if self.focus == i { ">" } else { " " }, label, safe(value))); if !self.form.errors[i].is_empty() { lines.push(format!("  {}", self.form.errors[i])); } }
                if self.choice == 1 { lines.push("Leave signing key empty if the address is a .flatpakrepo file.".into()); }
                lines.push("Check signatures: On (required; cannot be changed)".into());
                if self.form.errors.iter().any(|s| !s.is_empty()) { lines.push("Fix the fields with messages below them.".into()); }
                lines.push(format!("{}[Cancel]  {}[Review]", if self.focus == 3 { ">" } else { " " }, if self.focus == 4 { ">" } else { " " }));
            }
            Screen::Review => {
                lines.push(if self.editing { "Review source changes".into() } else { "Review new source".into() });
                if self.editing { if let Some(s) = self.selected() { lines.push(s.identity()); lines.push(format!("Address: {} -> {}", safe(&s.address), safe(&self.form.address))); } }
                else { lines.push(format!("{}  |  Source ID: determined by helper  |  Host: {}", safe(&self.form.name), safe(self.form.address.trim_start_matches("https://").split('/').next().unwrap_or("")))); lines.push(format!("Address: {}", safe(&self.form.address))); lines.push(self.preview.clone()); }
                lines.push("Signature checks remain on. Apps may receive future updates from this source.".into());
                lines.push(format!("{}[Cancel]  {}[{}]", if self.focus == 0 { ">" } else { " " }, if self.focus == 1 { ">" } else { " " }, if self.editing { "Save changes" } else { "Add source" }));
            }
            Screen::TurnOff | Screen::Toggle | Screen::Remove => if let Some(s) = self.selected() {
                lines.push(s.identity());
                match self.screen {
                    Screen::TurnOff => { lines.push(format!("Warning: turn off {}?", safe(&s.name))); if s.id == "avalonos" { lines.push("This source delivers AvalonOS security fixes, hardening tools and the Software Center. While it is off this computer will NOT get AvalonOS security updates.".into()); } else { lines.push("Apps and system components may stop receiving security and other updates. New installs will be unavailable.".into()); } lines.push(format!("Type TURN OFF to continue: [{}]", safe(&self.confirmation))); },
                    Screen::Toggle => lines.push(format!("Turn {} {}? Apps may {} receiving updates from this source.", if s.enabled { "off" } else { "on" }, safe(&s.name), if s.enabled { "stop" } else { "resume" })),
                    Screen::Remove => lines.push("Installed apps remain installed but cannot get updates from this source until it is added again. Affected apps are unknown.".into()), _ => ()
                }
                lines.push(format!("{}[Cancel]  {}[{}{}]", if self.focus == 0 { ">" } else { " " }, if self.focus == 1 { ">" } else { " " }, match self.screen { Screen::Remove => "Remove source", Screen::TurnOff => "Turn off", _ => if s.enabled { "Turn off" } else { "Turn on" } }, if matches!(self.screen, Screen::TurnOff) && self.confirmation != "TURN OFF" { ": unavailable" } else { "" }));
            },
            Screen::Message(message) => { if let Some(s) = self.selected() { lines.push(s.identity()); } lines.push(message.clone()); }
        }
        lines.push(self.hints().into()); lines.join("\n")
    }
}
impl TabView for SourcesView {
    fn title(&self) -> &'static str { "Sources" }
    fn render(&self, f: &mut Frame<'_>, area: Rect) { f.render_widget(Paragraph::new(self.content()).block(Block::default().borders(Borders::ALL)).wrap(Wrap { trim: false }), area); }
    fn hints(&self) -> &'static str { match self.screen { Screen::List => LIST_HINT, Screen::Details if self.selected().is_some_and(Source::core) => DETAIL_HINT, Screen::Choice => "Up/Down move  Space choose  Tab buttons  Enter activate  Esc cancel", _ => FORM_HINT } }
    fn handle_key(&mut self, key: KeyEvent) -> Action {
        if key.code == KeyCode::Char('?') { return Action::OpenHelp; }
        // Text fields must accept q as ordinary text.
        if key.code == KeyCode::Char('q') && !matches!(self.screen, Screen::Form | Screen::TurnOff) { return Action::Quit; }
        match self.screen {
            Screen::List => match key.code {
                KeyCode::Up => self.cursor = self.cursor.saturating_sub(1),
                KeyCode::Down => self.cursor = self.cursor.saturating_add(1).min(self.sources.len().saturating_sub(1)),
                KeyCode::Enter if self.selected().is_some() => self.screen = Screen::Details,
                KeyCode::Char('a') => { self.editing = false; self.choice = 0; self.focus = 0; self.screen = Screen::Choice; },
                KeyCode::Char('m') => return Action::OpenMore,
                KeyCode::Char(c @ ('e' | 'o' | 'r')) => self.start_action(c),
                _ => {}
            },
            Screen::Details => match key.code { KeyCode::Esc => self.screen = Screen::List, KeyCode::Char('o') => self.start_action('o'), _ => {} },
            Screen::Choice => match key.code {
                KeyCode::Esc => self.screen = Screen::List,
                KeyCode::Up | KeyCode::Down if self.focus == 0 => self.choice = 1 - self.choice,
                KeyCode::Tab => self.focus = (self.focus + 1) % 3,
                KeyCode::Enter if self.focus == 1 => self.screen = Screen::List,
                KeyCode::Enter if self.focus == 2 => { self.form = Form::default(); self.focus = 0; self.screen = Screen::Form; },
                _ => {}
            },
            Screen::Form => match key.code {
                KeyCode::Esc => self.screen = Screen::List,
                KeyCode::Tab => { self.focus = (self.focus + 1) % 5; if self.editing && self.focus == 2 { self.focus = 3; } },
                KeyCode::Enter if self.focus == 3 => self.screen = Screen::List,
                KeyCode::Enter if self.focus == 4 => { let names = self.sources.iter().enumerate().filter(|(i, _)| !self.editing || *i != self.cursor).map(|(_, s)| s.name.clone()).collect::<Vec<_>>(); let kind = self.kind(); let saved_key = self.form.key.clone(); if self.editing { self.form.key = self.form.address.clone(); } let valid = self.form.validate(kind, &names); if self.editing { self.form.key = saved_key; } if valid { if self.editing { self.focus = 0; self.screen = Screen::Review; } else { match preview(&self.form) { Ok(info) => { self.preview = info; self.focus = 0; self.screen = Screen::Review; }, Err(e) => self.form.errors[if self.form.key.is_empty() { 1 } else { 2 }] = e } } } },
                KeyCode::Backspace if self.focus < 3 => { self.form.field = self.focus; self.form.backspace(); },
                KeyCode::Char(c) if self.focus < 3 => { self.form.field = self.focus; self.form.input(c); },
                _ => {}
            },
            Screen::Review | Screen::TurnOff | Screen::Toggle | Screen::Remove => match key.code {
                KeyCode::Esc => self.screen = Screen::List,
                KeyCode::Tab | KeyCode::Left | KeyCode::Right => self.focus = 1 - self.focus,
                KeyCode::Backspace if matches!(self.screen, Screen::TurnOff) => { self.confirmation.pop(); },
                KeyCode::Char(c) if matches!(self.screen, Screen::TurnOff) && !c.is_control() && self.confirmation.len() < 32 => self.confirmation.push(c),
                KeyCode::Enter if self.focus == 0 => self.screen = Screen::List,
                KeyCode::Enter if self.focus == 1 => {
                    if matches!(self.screen, Screen::TurnOff) && self.confirmation != "TURN OFF" { return Action::None; }
                    if matches!(self.screen, Screen::Review) && !self.editing {
                        let verb = if self.kind() == Kind::Rpm { "repo-add" } else { "remote-add" };
                        self.submit(Wrapper::Source, verb, json!({"name":self.form.name,"url":self.form.address,"key_url":self.form.key}));
                    } else if let Some(s) = self.selected().cloned() {
                        let (wrapper, verb, request) = match self.screen {
                            Screen::Review => (Wrapper::Source, "repo-edit", json!({"id":s.id,"name":self.form.name,"url":self.form.address})),
                            Screen::TurnOff => (Wrapper::CoreSource, "core-off", json!({"id":s.id,"confirm":self.confirmation})),
                            Screen::Toggle if s.core() => (Wrapper::CoreSource, "core-on", json!({"id":s.id})),
                            Screen::Toggle => (Wrapper::Source, if s.enabled { "repo-disable" } else { "repo-enable" }, json!({"id":s.id})),
                            Screen::Remove if s.flatpak => (Wrapper::Source, "remote-remove", json!({"name":s.id})),
                            _ => (Wrapper::Source, "repo-remove", json!({"id":s.id})),
                        }; self.submit(wrapper, verb, request);
                    }
                }, _ => ()
            },
            Screen::Message(_) => if key.code == KeyCode::Esc { self.screen = Screen::List; },
        }
        Action::None
    }
}

// The preview is informational; the privileged helper must independently fetch and verify.
fn preview(form: &Form) -> Result<String, String> {
    let url = if form.key.is_empty() { &form.address } else { &form.key };
    let mut child = Command::new("/usr/bin/curl").args(["--proto", "=https", "--max-time", "15", "--fail", "--silent", "--show-error", "--", url])
        .env_clear().env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_| "Could not fetch the signing key.".to_string())?;
    let mut bytes = Vec::new();
    let read = match child.stdout.take() { Some(out) => out.take(1_048_577).read_to_end(&mut bytes), None => { let _ = child.kill(); let _ = child.wait(); return Err("Could not fetch the signing key.".into()); } };
    if read.is_err() || bytes.len() > 1_048_576 { let _ = child.kill(); let _ = child.wait(); return Err("Signing key is too large or could not be read.".into()); }
    if !matches!(child.wait(), Ok(status) if status.success()) || bytes.is_empty() { return Err("Could not fetch the signing key; check the address and certificate.".into()); }
    Ok("Preview fetched. Fingerprint and SHA-256 are not available from this preview.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn timeout(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::Timeout) }
    fn cancelled(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::AuthCancelled) }
    fn invalid(_: Wrapper, _: &str, _: &serde_json::Value) -> Result<HelperOutcome, ClientError> { Err(ClientError::InvalidInput) }
    #[test] fn helper_errors_are_described_for_source_wrappers() {
        let mut v = SourcesView::default();
        for wrapper in [Wrapper::Source, Wrapper::CoreSource] {
            for (call, expected) in [(timeout as fn(Wrapper, &str, &serde_json::Value) -> Result<HelperOutcome, ClientError>, "may still be running"), (cancelled, "authentication was cancelled"), (invalid, "Source change failed: Invalid helper request.")] {
                v.submit_with(wrapper, "test", json!({}), call);
                let message = match &v.screen { Screen::Message(message) => message, _ => panic!("expected message") };
                assert!(message.contains(expected)); if expected == "may still be running" { assert!(!message.contains("failed")); }
            }
        }
    }
    use crossterm::event::KeyModifiers;
    use ratatui::{Terminal, backend::TestBackend};
    fn key(code: KeyCode) -> KeyEvent { KeyEvent::new(code, KeyModifiers::NONE) }
    fn source() -> Source { Source { name: "Fedora".into(), id: "fedora".into(), host: "mirrors.example.org".into(), address: "https://mirrors.example.org/".into(), enabled: true, built_in: true, flatpak: false, trust: Trust::Checked, metadata_signed: Some(false), fingerprint: None } }
    fn render(view: &SourcesView) -> String {
        let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
        terminal.draw(|f| { let area = f.area(); view.render(f, area); }).unwrap();
        let buffer = terminal.backend().buffer();
        (0..30).map(|y| (0..120).map(|x| buffer[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n")
    }
    #[test] fn list_details_and_warnings() {
        let mut view = SourcesView::new(vec![source()]);
        let text = render(&view);
        for expected in ["Software sources", "Name  ID  Host", "Signatures checked", "Built in", "fedora", "mirrors.example.org"] { assert!(text.contains(expected), "{expected}"); }
        view.handle_key(key(KeyCode::Enter));
        let text = render(&view);
        for expected in ["Source details", "Metadata not signed", "Not available yet", DETAIL_HINT] { assert!(text.contains(expected), "{expected}"); }
        view.handle_key(key(KeyCode::Esc));
        view.sources[0].enabled = false;
        assert!(render(&view).contains("Fedora updates are turned off."));
    }
    #[test] fn empty_offline_and_error_are_distinct() {
        let mut view = SourcesView::default();
        assert!(render(&view).contains("No software sources are configured"));
        view.failed_sources.push("Example".into());
        let text = render(&view); assert!(text.contains("Could not check Example.")); assert!(!text.contains("No software sources"));
        view.error = Some("unavailable\u{1b}".into());
        assert!(render(&view).contains("unavailable\\u{1b}"));
    }
    #[test] fn choice_and_inline_validation() {
        let mut view = SourcesView::default();
        view.handle_key(key(KeyCode::Char('a')));
        assert!(render(&view).contains("System app source (RPM)"));
        view.handle_key(key(KeyCode::Tab)); view.handle_key(key(KeyCode::Tab)); view.handle_key(key(KeyCode::Enter));
        assert!(render(&view).contains("Signing key"));
        for _ in 0..4 { view.handle_key(key(KeyCode::Tab)); }
        view.handle_key(key(KeyCode::Enter));
        let text = render(&view);
        assert!(text.contains("Fix the fields with messages below them.")); assert!(text.contains("Use an HTTPS"));
    }
    #[test] fn core_off_requires_exact_confirmation_and_defaults_to_cancel() {
        let mut view = SourcesView::new(vec![source()]);
        view.handle_key(key(KeyCode::Char('o')));
        let text = render(&view);
        assert!(text.contains("Type TURN OFF to continue"));
        assert!(text.contains(">[Cancel]"));
        assert!(text.contains("Turn off: unavailable"));
        for c in "TURN OFF".chars() { view.handle_key(key(KeyCode::Char(c))); }
        assert!(!render(&view).contains("Turn off: unavailable"));
        view.handle_key(key(KeyCode::Backspace));
        assert!(render(&view).contains("Turn off: unavailable"));
        view.handle_key(key(KeyCode::Enter));
        assert!(render(&view).contains("Software sources"));
    }
    #[test] fn reviews_include_identity_and_default_to_cancel() {
        let mut added = source(); added.id = "example".into(); added.name = "Example".into(); added.built_in = false;
        let mut view = SourcesView::new(vec![added]);
        view.handle_key(key(KeyCode::Char('r')));
        let text = render(&view);
        assert!(text.contains("Source ID: example")); assert!(text.contains("mirrors.example.org")); assert!(text.contains(">[Cancel]"));
        view.handle_key(key(KeyCode::Esc)); view.handle_key(key(KeyCode::Char('e')));
        assert!(render(&view).contains("Edit source"));
    }
    #[test] fn security_identifiers_escape_controls() { assert_eq!(safe("a\u{202e}b\u{1b}"), "a\\u{202e}b\\u{1b}"); }
}
