//! System documentation and automatic updates preferences.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use serde_json::{Value, json};
use crate::helper_client::{self, ClientError, HelperOutcome, Wrapper};
use super::{Action, TabView};

const MAX_TIME_LEN: usize = 64;

type HelperCall = fn(Wrapper, &str, &Value) -> Result<HelperOutcome, ClientError>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SettingItem {
    #[default]
    Docs,
    AutoUpdate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AutoUpdateMode {
    Off,
    Security,
    All,
}

impl AutoUpdateMode {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "off" => Some(Self::Off),
            "security" => Some(Self::Security),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Security => "security",
            Self::All => "all",
        }
    }

    fn next(self) -> Self {
        match self {
            Self::Off => Self::Security,
            Self::Security => Self::All,
            Self::All => Self::Off,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum LastRun {
    #[default]
    None,
    Recorded {
        time: String,
        result: &'static str,
        reboot_pending: bool,
    },
    Invalid,
}

fn valid_time_str(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TIME_LEN
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"-:+._ T/".contains(&b))
}

fn parse_last_run(value: Option<&Value>) -> LastRun {
    match value {
        None | Some(Value::Null) => LastRun::None,
        Some(Value::Object(map)) => {
            let time = match map.get("time") {
                Some(Value::String(s)) if valid_time_str(s) => s.clone(),
                Some(Value::Number(n)) => match n.as_u64() {
                    Some(ts) => ts.to_string(),
                    None => return LastRun::Invalid,
                },
                _ => return LastRun::Invalid,
            };
            let result = match map.get("result").and_then(Value::as_str) {
                Some("ok") => "ok",
                Some("failed") => "failed",
                Some("refused") => "refused",
                _ => return LastRun::Invalid,
            };
            let Some(reboot_pending) = map.get("reboot_pending").and_then(Value::as_bool) else {
                return LastRun::Invalid;
            };
            LastRun::Recorded { time, result, reboot_pending }
        }
        _ => LastRun::Invalid,
    }
}

fn part_label(result: &str) -> &'static str {
    match result {
        "ok" => "saved",
        "restored" => "restored to the previous value",
        "unchanged" => "unchanged",
        "rollback-failed" => "could not be restored",
        _ => "failed",
    }
}

fn describe_part_results(detail: &Value) -> String {
    let base = detail.get("message").and_then(Value::as_str).unwrap_or("Could not apply settings.");
    let mode_label = part_label(detail.get("mode_result").and_then(Value::as_str).unwrap_or("failed"));
    let docs_label = part_label(detail.get("docs_result").and_then(Value::as_str).unwrap_or("failed"));
    format!("{base} Automatic updates: {mode_label}. Documentation: {docs_label}.")
}

fn combine_messages(first: Option<String>, second: Option<String>) -> String {
    match (first, second) {
        (None, None) => String::new(),
        (Some(msg), None) | (None, Some(msg)) => msg,
        (Some(a), Some(b)) if a == b => a,
        (Some(a), Some(b)) => format!("{a} {b}"),
    }
}

#[derive(Default)]
pub struct Settings {
    enabled: Option<bool>,
    pending_enabled: Option<bool>,
    autoupdate: Option<AutoUpdateMode>,
    pending_autoupdate: Option<AutoUpdateMode>,
    last_run: LastRun,
    selected: SettingItem,
    message: String,
}

impl Settings {
    pub fn load(&mut self) {
        self.load_with(helper_client::call);
    }

    fn displayed_enabled(&self) -> Option<bool> {
        self.pending_enabled.or(self.enabled)
    }

    fn displayed_autoupdate(&self) -> Option<AutoUpdateMode> {
        self.pending_autoupdate.or(self.autoupdate)
    }

    fn has_pending_changes(&self) -> bool {
        (self.pending_enabled.is_some() && self.pending_enabled != self.enabled)
            || (self.pending_autoupdate.is_some() && self.pending_autoupdate != self.autoupdate)
    }

    fn load_with(&mut self, call: HelperCall) {
        match call(Wrapper::AutoUpdate, "autoupdate-state", &json!({})) {
            Ok(out) if out.success => {
                let docs = out.result["detail"]["docs"]["enabled"].as_bool();
                self.enabled = docs;
                self.pending_enabled = docs;
                let docs_msg = if docs.is_none() {
                    Some("Could not check documentation settings.".into())
                } else {
                    None
                };
                let mode = out.result["detail"]["mode"].as_str().and_then(AutoUpdateMode::parse);
                self.autoupdate = mode;
                self.pending_autoupdate = mode;
                let auto_msg = match mode {
                    Some(_) => {
                        self.last_run = parse_last_run(out.result["detail"].get("last"));
                        if self.last_run == LastRun::Invalid {
                            Some("Last automatic run status is unrecognized.".into())
                        } else {
                            None
                        }
                    }
                    None => {
                        self.last_run = LastRun::None;
                        Some("Automatic updates state is unknown or tampered. Press r to restore defaults.".into())
                    }
                };
                self.message = combine_messages(docs_msg, auto_msg);
            }
            Ok(_) => {
                self.enabled = None;
                self.pending_enabled = None;
                self.autoupdate = None;
                self.pending_autoupdate = None;
                self.last_run = LastRun::None;
                self.message = "Could not check system settings.".into();
            }
            Err(error) => {
                self.enabled = None;
                self.pending_enabled = None;
                self.autoupdate = None;
                self.pending_autoupdate = None;
                self.last_run = LastRun::None;
                self.message = helper_client::describe("Settings change", &error);
            }
        }
    }

    fn set_with(&mut self, enabled: bool, call: HelperCall) {
        match call(Wrapper::Docs, "docs-default", &json!({"always": enabled})) {
            Ok(out) if out.success && out.result["detail"]["always"].as_bool() == Some(enabled) => {
                self.enabled = Some(enabled);
                self.pending_enabled = Some(enabled);
                self.message = "Setting updated.".into();
            }
            Ok(_) => {
                self.enabled = None;
                self.pending_enabled = None;
                self.message = "Could not change documentation settings. Reload to check the current setting.".into();
            }
            Err(error) => {
                self.enabled = None;
                self.pending_enabled = None;
                self.message = helper_client::describe("Settings change", &error);
            }
        }
    }

    fn set_autoupdate_with(&mut self, mode: AutoUpdateMode, call: HelperCall) {
        match call(Wrapper::AutoUpdate, "autoupdate-set", &json!({"mode": mode.as_str()})) {
            Ok(out) if out.success && out.result["detail"]["mode"].as_str().and_then(AutoUpdateMode::parse) == Some(mode) => {
                self.autoupdate = Some(mode);
                self.pending_autoupdate = Some(mode);
                if out.result["detail"].get("last").is_some() {
                    self.last_run = parse_last_run(out.result["detail"].get("last"));
                }
                self.message = "Setting updated.".into();
            }
            Ok(_) => {
                self.autoupdate = None;
                self.pending_autoupdate = None;
                self.message = "Could not change automatic updates settings. Reload to check the current setting.".into();
            }
            Err(error) => {
                self.autoupdate = None;
                self.pending_autoupdate = None;
                self.message = helper_client::describe("Settings change", &error);
            }
        }
    }

    fn reload_reported_parts(&mut self, detail: &Value) -> bool {
        if detail.get("mode_result").is_none() && detail.get("docs_result").is_none() {
            return false;
        }
        let mode = detail.get("mode").and_then(Value::as_str).and_then(AutoUpdateMode::parse);
        let docs = detail.get("docs").and_then(|value| value.get("enabled")).and_then(Value::as_bool);
        self.autoupdate = mode;
        self.pending_autoupdate = mode;
        self.enabled = docs;
        self.pending_enabled = docs;
        self.message = describe_part_results(detail);
        true
    }

    fn apply_both_with(&mut self, mode: AutoUpdateMode, enabled: bool, call: HelperCall) {
        match call(Wrapper::AutoUpdate, "autoupdate-set", &json!({"mode": mode.as_str(), "docs_always": enabled})) {
            Ok(out)
                if out.success
                    && out.result["detail"]["mode"].as_str().and_then(AutoUpdateMode::parse) == Some(mode)
                    && out.result["detail"]["docs"]["enabled"].as_bool() == Some(enabled) =>
            {
                self.enabled = Some(enabled);
                self.pending_enabled = Some(enabled);
                self.autoupdate = Some(mode);
                self.pending_autoupdate = Some(mode);
                if out.result["detail"].get("last").is_some() {
                    self.last_run = parse_last_run(out.result["detail"].get("last"));
                }
                self.message = "Settings updated.".into();
            }
            Ok(out) => {
                if !self.reload_reported_parts(&out.result["detail"]) {
                    self.enabled = None;
                    self.pending_enabled = None;
                    self.autoupdate = None;
                    self.pending_autoupdate = None;
                    self.message = "Could not apply settings. Reload to check the current settings.".into();
                }
            }
            Err(error) => {
                self.enabled = None;
                self.pending_enabled = None;
                self.autoupdate = None;
                self.pending_autoupdate = None;
                self.message = helper_client::describe("Settings change", &error);
            }
        }
    }

    fn apply_with(&mut self, call: HelperCall) {
        let docs_change = self.pending_enabled.filter(|&v| Some(v) != self.enabled);
        let auto_change = self.pending_autoupdate.filter(|&v| Some(v) != self.autoupdate);
        match (docs_change, auto_change) {
            (None, None) => self.message = "No changes to apply.".into(),
            (Some(enabled), None) => self.set_with(enabled, call),
            (None, Some(mode)) => self.set_autoupdate_with(mode, call),
            (Some(enabled), Some(mode)) => self.apply_both_with(mode, enabled, call),
        }
    }

    fn reset_with(&mut self, call: HelperCall) {
        match call(Wrapper::AutoUpdate, "autoupdate-reset", &json!({"docs_always": false})) {
            Ok(out)
                if out.success
                    && out.result["detail"]["mode"].as_str().and_then(AutoUpdateMode::parse) == Some(AutoUpdateMode::Off)
                    && out.result["detail"]["docs"]["enabled"].as_bool() == Some(false) =>
            {
                self.enabled = Some(false);
                self.pending_enabled = Some(false);
                self.autoupdate = Some(AutoUpdateMode::Off);
                self.pending_autoupdate = Some(AutoUpdateMode::Off);
                if out.result["detail"].get("last").is_some() {
                    self.last_run = parse_last_run(out.result["detail"].get("last"));
                }
                self.message = "Defaults restored.".into();
            }
            Ok(out) => {
                if !self.reload_reported_parts(&out.result["detail"]) {
                    self.enabled = None;
                    self.pending_enabled = None;
                    self.autoupdate = None;
                    self.pending_autoupdate = None;
                    self.message = "Could not reset settings. Reload to check the current settings.".into();
                }
            }
            Err(error) => {
                self.enabled = None;
                self.pending_enabled = None;
                self.autoupdate = None;
                self.pending_autoupdate = None;
                self.message = helper_client::describe("Settings change", &error);
            }
        }
    }

    fn handle_key_with(&mut self, key: KeyEvent, call: HelperCall) -> Action {
        match key.code {
            KeyCode::Up => self.selected = SettingItem::Docs,
            KeyCode::Down => self.selected = SettingItem::AutoUpdate,
            KeyCode::Char(' ') | KeyCode::Enter => match self.selected {
                SettingItem::Docs => {
                    if let Some(on) = self.displayed_enabled() {
                        self.pending_enabled = Some(!on);
                        self.message = if self.has_pending_changes() {
                            "Unsaved changes. Press a to apply or Esc to discard.".into()
                        } else {
                            String::new()
                        };
                    } else {
                        self.message = "Documentation state is unknown. Reload or press r to restore defaults.".into();
                    }
                }
                SettingItem::AutoUpdate => {
                    if let Some(mode) = self.displayed_autoupdate() {
                        self.pending_autoupdate = Some(mode.next());
                        self.message = if self.has_pending_changes() {
                            "Unsaved changes. Press a to apply or Esc to discard.".into()
                        } else {
                            String::new()
                        };
                    } else {
                        self.message = "Automatic updates state is unknown. Reload or press r to restore defaults.".into();
                    }
                }
            },
            KeyCode::Char('a') => self.apply_with(call),
            KeyCode::Char('r') => self.reset_with(call),
            KeyCode::Esc => {
                self.pending_enabled = self.enabled;
                self.pending_autoupdate = self.autoupdate;
                return Action::Close;
            }
            KeyCode::Char('?') => return Action::OpenHelp,
            KeyCode::Char('q') => return Action::Quit,
            _ => {}
        }
        Action::None
    }
}

impl TabView for Settings {
    fn title(&self) -> &'static str {
        "Settings"
    }

    fn render(&self, f: &mut Frame<'_>, area: Rect) {
        let docs_mark = if self.selected == SettingItem::Docs { ">" } else { " " };
        let auto_mark = if self.selected == SettingItem::AutoUpdate { ">" } else { " " };
        let displayed_docs = self.displayed_enabled();
        let displayed_auto = self.displayed_autoupdate();
        let state = match displayed_docs {
            Some(true) => "x",
            Some(false) => " ",
            None => "?",
        };
        let radio = |target: AutoUpdateMode| if displayed_auto == Some(target) { "*" } else { " " };
        let auto_line = match displayed_auto {
            Some(_) => format!(
                "{auto_mark}Automatic updates: ({}) Off  ({}) Security updates only  ({}) All updates",
                radio(AutoUpdateMode::Off),
                radio(AutoUpdateMode::Security),
                radio(AutoUpdateMode::All),
            ),
            None => format!(
                "{auto_mark}Automatic updates (?): ( ) Off  ( ) Security updates only  ( ) All updates"
            ),
        };
        let last_line = match &self.last_run {
            LastRun::None => "Last automatic run: none".to_owned(),
            LastRun::Recorded { time, result, reboot_pending } => format!(
                "Last automatic run: {time}  Result: {result}  Restart pending: {}",
                if *reboot_pending { "yes" } else { "no" },
            ),
            LastRun::Invalid => "Last automatic run: ? (status unrecognized)".to_owned(),
        };
        let status = if !self.message.is_empty() {
            self.message.as_str()
        } else if self.autoupdate.is_none() {
            "Automatic updates state is unknown. Reload or press r to restore defaults."
        } else {
            ""
        };
        let body = format!(
            "{docs_mark}[{state}] Always install documentation (whole system, admin)\n\
             Off: new installs skip manuals and other documentation to save space.\n\
             On: new installs include them. Software already installed is not changed;\n\
             use Installed > Add documentation for that.\n\
             \n\
             {auto_line}\n\
             Off by default. Automatic runs use the same sources and signature checks as manual updates.\n\
             AvalonOS never restarts automatically - you will be told when a restart is needed.\n\
             {last_line}\n\
             \n\
             Applying settings asks for the system password once and affects every user.\n\
             Up/Down move  Space/Enter toggle  a Apply  r Restore defaults  Esc back\n\
             {status}"
        );
        f.render_widget(
            Paragraph::new(body)
                .block(Block::default().title("Settings").borders(Borders::ALL))
                .wrap(Wrap { trim: false }),
            area,
        );
    }

    fn handle_key(&mut self, key: KeyEvent) -> Action {
        self.handle_key_with(key, helper_client::call)
    }

    fn hints(&self) -> &'static str {
        "Up/Down move  Space/Enter toggle  a Apply  r Restore defaults  Esc back  ? help  q quit"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;
    use ratatui::{Terminal, backend::TestBackend};

    fn timeout(_: Wrapper, _: &str, _: &Value) -> Result<HelperOutcome, ClientError> {
        Err(ClientError::Timeout)
    }
    fn cancelled(_: Wrapper, _: &str, _: &Value) -> Result<HelperOutcome, ClientError> {
        Err(ClientError::AuthCancelled)
    }
    fn invalid(_: Wrapper, _: &str, _: &Value) -> Result<HelperOutcome, ClientError> {
        Err(ClientError::InvalidInput)
    }
    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }
    fn render_text(view: &Settings, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| {
            let area = f.area();
            view.render(f, area);
        }).unwrap();
        let buffer = terminal.backend().buffer();
        (0..buffer.area.height)
            .map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn both_helper_calls_describe_errors() {
        let mut v = Settings::default();
        for (call, expected) in [
            (timeout as HelperCall, "may still be running"),
            (cancelled as HelperCall, "authentication was cancelled"),
            (invalid as HelperCall, "Settings change failed: Invalid helper request."),
        ] {
            v.load_with(call);
            assert!(v.message.contains(expected));
            assert!(v.enabled.is_none());
            assert!(v.autoupdate.is_none());
            if expected == "may still be running" {
                assert!(!v.message.contains("failed"));
            }

            v.set_with(true, call);
            assert!(v.message.contains(expected));
            assert!(v.enabled.is_none());
            if expected == "may still be running" {
                assert!(!v.message.contains("failed"));
            }

            v.set_autoupdate_with(AutoUpdateMode::Security, call);
            assert!(v.message.contains(expected));
            assert!(v.autoupdate.is_none());
            if expected == "may still be running" {
                assert!(!v.message.contains("failed"));
            }

            v.reset_with(call);
            assert!(v.message.contains(expected));
            assert!(v.enabled.is_none());
            assert!(v.autoupdate.is_none());
            if expected == "may still be running" {
                assert!(!v.message.contains("failed"));
            }
        }
    }

    #[test]
    fn fake_helper_reads_changes_and_resets_defaults() {
        fn fake(wrapper: Wrapper, verb: &str, request: &Value) -> Result<HelperOutcome, ClientError> {
            let detail = match (wrapper, verb) {
                (Wrapper::Docs, "docs-default") => {
                    let always = request["always"].as_bool().expect("always must be bool");
                    json!({"always": always})
                }
                (Wrapper::AutoUpdate, "autoupdate-state") => {
                    assert_eq!(request, &json!({}));
                    json!({
                        "mode": "security",
                        "docs": {"enabled": false},
                        "last": {
                            "time": "2026-12-12T06:15:00Z",
                            "result": "ok",
                            "reboot_pending": true
                        }
                    })
                }
                (Wrapper::AutoUpdate, "autoupdate-set") => {
                    let mode = request["mode"].as_str().expect("mode must be str");
                    assert!(["off", "security", "all"].contains(&mode));
                    if let Some(always) = request.get("docs_always").and_then(Value::as_bool) {
                        json!({"mode": mode, "docs": {"enabled": always}})
                    } else {
                        json!({"mode": mode})
                    }
                }
                (Wrapper::AutoUpdate, "autoupdate-reset") => {
                    assert_eq!(request, &json!({"docs_always": false}));
                    json!({"mode": "off", "docs": {"enabled": false}})
                }
                _ => panic!("unexpected wrapper/verb: {wrapper:?} {verb}"),
            };
            Ok(HelperOutcome { progress: vec![], result: json!({"detail": detail}), success: true })
        }

        let mut view = Settings::default();
        view.load_with(fake);
        assert_eq!(view.enabled, Some(false));
        assert_eq!(view.autoupdate, Some(AutoUpdateMode::Security));
        assert_eq!(
            view.last_run,
            LastRun::Recorded {
                time: "2026-12-12T06:15:00Z".into(),
                result: "ok",
                reboot_pending: true,
            }
        );
        assert!(view.message.is_empty());

        view.set_with(true, fake);
        assert_eq!(view.enabled, Some(true));
        assert_eq!(view.message, "Setting updated.");

        view.set_autoupdate_with(AutoUpdateMode::All, fake);
        assert_eq!(view.autoupdate, Some(AutoUpdateMode::All));
        assert_eq!(view.message, "Setting updated.");

        view.set_autoupdate_with(AutoUpdateMode::Off, fake);
        assert_eq!(view.autoupdate, Some(AutoUpdateMode::Off));

        view.apply_both_with(AutoUpdateMode::Security, false, fake);
        assert_eq!(view.autoupdate, Some(AutoUpdateMode::Security));
        assert_eq!(view.enabled, Some(false));
        assert_eq!(view.message, "Settings updated.");

        view.reset_with(fake);
        assert_eq!(view.enabled, Some(false));
        assert_eq!(view.autoupdate, Some(AutoUpdateMode::Off));
        assert_eq!(view.message, "Defaults restored.");
    }

    #[test]
    fn displays_unknown_and_enabled_state() {
        let mut view = Settings::default();
        let mut terminal = Terminal::new(TestBackend::new(100, 14)).unwrap();
        terminal.draw(|f| {
            let area = f.area();
            view.render(f, area);
        }).unwrap();
        assert_eq!(terminal.backend().buffer()[(2, 1)].symbol(), "[");
        view.enabled = Some(true);
        terminal.draw(|f| {
            let area = f.area();
            view.render(f, area);
        }).unwrap();
        assert_eq!(terminal.backend().buffer()[(3, 1)].symbol(), "x");
        assert_eq!(view.handle_key(key(KeyCode::Esc)), Action::Close);
    }

    #[test]
    fn renders_all_three_autoupdate_states_unknown_and_policy_text() {
        let mut view = Settings::default();
        view.enabled = Some(false);

        let unknown = render_text(&view, 110, 20);
        assert!(unknown.contains("Automatic updates (?): ( ) Off  ( ) Security updates only  ( ) All updates"));
        assert!(!unknown.contains("(*)"));
        assert!(unknown.contains("state is unknown"));
        assert!(unknown.contains("Off by default."));
        assert!(unknown.contains("system password"));
        assert!(unknown.contains("AvalonOS never restarts automatically - you will be told when a restart is needed"));
        assert!(unknown.contains("same sources and signature checks as manual updates"));
        assert!(unknown.contains("Last automatic run: none"));

        view.autoupdate = Some(AutoUpdateMode::Off);
        let off = render_text(&view, 110, 20);
        assert!(off.contains("Automatic updates: (*) Off  ( ) Security updates only  ( ) All updates"));

        view.autoupdate = Some(AutoUpdateMode::Security);
        view.last_run = LastRun::Recorded {
            time: "2026-12-12T06:15:00Z".into(),
            result: "ok",
            reboot_pending: true,
        };
        let security = render_text(&view, 110, 20);
        assert!(security.contains("Automatic updates: ( ) Off  (*) Security updates only  ( ) All updates"));
        assert!(security.contains("Last automatic run: 2026-12-12T06:15:00Z  Result: ok  Restart pending: yes"));

        view.autoupdate = Some(AutoUpdateMode::All);
        view.last_run = LastRun::Recorded {
            time: "2026-12-12T06:30:00Z".into(),
            result: "failed",
            reboot_pending: false,
        };
        let all = render_text(&view, 110, 20);
        assert!(all.contains("Automatic updates: ( ) Off  ( ) Security updates only  (*) All updates"));
        assert!(all.contains("Last automatic run: 2026-12-12T06:30:00Z  Result: failed  Restart pending: no"));
    }

    #[test]
    fn rejects_invalid_and_tampered_helper_json() {
        for bad_mode in ["", "Off", "default", "auto", "all ", "security\n", "none"] {
            assert_eq!(AutoUpdateMode::parse(bad_mode), None, "unexpectedly accepted {bad_mode:?}");
        }
        assert_eq!(AutoUpdateMode::parse("off"), Some(AutoUpdateMode::Off));
        assert_eq!(AutoUpdateMode::parse("security"), Some(AutoUpdateMode::Security));
        assert_eq!(AutoUpdateMode::parse("all"), Some(AutoUpdateMode::All));

        fn tampered_mode(wrapper: Wrapper, _: &str, _: &Value) -> Result<HelperOutcome, ClientError> {
            let detail = match wrapper {
                Wrapper::AutoUpdate => json!({"mode": "untrusted-mode", "docs": {"enabled": false}, "last": {"time": "2026-12-12T06:00:00Z", "result": "ok", "reboot_pending": false}}),
                _ => panic!("unexpected wrapper"),
            };
            Ok(HelperOutcome { progress: vec![], result: json!({"detail": detail}), success: true })
        }

        let mut view = Settings::default();
        view.load_with(tampered_mode);
        assert_eq!(view.enabled, Some(false));
        assert_eq!(view.autoupdate, None);
        assert_eq!(view.last_run, LastRun::None);
        assert!(view.message.contains("unknown or tampered"));
        let rendered = render_text(&view, 110, 20);
        assert!(rendered.contains("Automatic updates (?): ( ) Off  ( ) Security updates only  ( ) All updates"));
        assert!(!rendered.contains("untrusted-mode"));

        fn bad_last(wrapper: Wrapper, _: &str, _: &Value) -> Result<HelperOutcome, ClientError> {
            let detail = match wrapper {
                Wrapper::AutoUpdate => json!({"mode": "security", "docs": {"enabled": false}, "last": {"time": "2026-12-12\u{1b}[31mevil", "result": "rebooted", "reboot_pending": false}}),
                _ => panic!("unexpected wrapper"),
            };
            Ok(HelperOutcome { progress: vec![], result: json!({"detail": detail}), success: true })
        }

        view.load_with(bad_last);
        assert_eq!(view.autoupdate, Some(AutoUpdateMode::Security));
        assert_eq!(view.last_run, LastRun::Invalid);
        let rendered = render_text(&view, 110, 20);
        assert!(rendered.contains("Last automatic run: ? (status unrecognized)"));
        assert!(!rendered.contains("evil"));
        assert!(!rendered.contains("rebooted"));

        fn mismatch_set(_: Wrapper, _: &str, _: &Value) -> Result<HelperOutcome, ClientError> {
            Ok(HelperOutcome { progress: vec![], result: json!({"detail": {"mode": "all"}}), success: true })
        }
        view.set_autoupdate_with(AutoUpdateMode::Security, mismatch_set);
        assert_eq!(view.autoupdate, None);
        assert!(view.message.contains("Could not change automatic updates settings"));

        view.reset_with(mismatch_set);
        assert_eq!(view.autoupdate, None);
        assert!(view.message.contains("Could not reset"));
    }

    #[test]
    fn failed_batch_reloads_each_reported_part() {
        fn failed(_: Wrapper, verb: &str, _: &Value) -> Result<HelperOutcome, ClientError> {
            let detail = if verb == "autoupdate-reset" {
                json!({
                    "message": "docs failed; previous mode restored",
                    "mode": "security",
                    "docs": {"enabled": true},
                    "mode_result": "restored",
                    "docs_result": "restored"
                })
            } else {
                json!({
                    "message": "docs failed; previous mode restored",
                    "mode": "off",
                    "docs": {"enabled": false},
                    "mode_result": "restored",
                    "docs_result": "rollback-failed"
                })
            };
            Ok(HelperOutcome { progress: vec![], result: json!({"detail": detail}), success: false })
        }
        let mut view = Settings::default();
        view.enabled = Some(true);
        view.pending_enabled = Some(true);
        view.autoupdate = Some(AutoUpdateMode::All);
        view.pending_autoupdate = Some(AutoUpdateMode::All);
        view.apply_both_with(AutoUpdateMode::All, true, failed);
        assert_eq!(view.autoupdate, Some(AutoUpdateMode::Off));
        assert_eq!(view.pending_autoupdate, Some(AutoUpdateMode::Off));
        assert_eq!(view.enabled, Some(false));
        assert_eq!(view.pending_enabled, Some(false));
        assert!(view.message.contains("docs failed; previous mode restored"));
        assert!(view.message.contains("Automatic updates: restored to the previous value."));
        assert!(view.message.contains("Documentation: could not be restored."));

        view.reset_with(failed);
        assert_eq!(view.autoupdate, Some(AutoUpdateMode::Security));
        assert_eq!(view.pending_autoupdate, Some(AutoUpdateMode::Security));
        assert_eq!(view.enabled, Some(true));
        assert_eq!(view.pending_enabled, Some(true));
        assert!(view.message.contains("Documentation: restored to the previous value."));

        fn bare(_: Wrapper, _: &str, _: &Value) -> Result<HelperOutcome, ClientError> {
            Ok(HelperOutcome { progress: vec![], result: json!({"detail": {"message": "no parts"}}), success: false })
        }
        view.apply_both_with(AutoUpdateMode::All, true, bare);
        assert!(view.autoupdate.is_none());
        assert!(view.enabled.is_none());
        assert!(view.message.contains("Could not apply settings"));
        view.autoupdate = Some(AutoUpdateMode::Off);
        view.enabled = Some(false);
        view.reset_with(bare);
        assert!(view.autoupdate.is_none());
        assert!(view.enabled.is_none());
        assert!(view.message.contains("Could not reset settings"));
    }

    #[test]
    fn key_handling_navigates_cycles_resets_and_closes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        CALLS.store(0, Ordering::SeqCst);

        fn fake(wrapper: Wrapper, verb: &str, request: &Value) -> Result<HelperOutcome, ClientError> {
            CALLS.fetch_add(1, Ordering::SeqCst);
            let detail = match (wrapper, verb) {
                (Wrapper::AutoUpdate, "autoupdate-state") => json!({"mode": "off", "docs": {"enabled": false}}),
                (Wrapper::Docs, "docs-default") => json!({"always": request["always"].as_bool().unwrap()}),
                (Wrapper::AutoUpdate, "autoupdate-set") => {
                    let mode = request["mode"].as_str().unwrap();
                    if let Some(always) = request.get("docs_always").and_then(Value::as_bool) {
                        json!({"mode": mode, "docs": {"enabled": always}})
                    } else {
                        json!({"mode": mode})
                    }
                }
                (Wrapper::AutoUpdate, "autoupdate-reset") => json!({"mode": "off", "docs": {"enabled": false}}),
                _ => panic!("unexpected call: {wrapper:?} {verb}"),
            };
            Ok(HelperOutcome { progress: vec![], result: json!({"detail": detail}), success: true })
        }
        fn must_not_call(_: Wrapper, _: &str, _: &Value) -> Result<HelperOutcome, ClientError> {
            panic!("must not call helper while staging or when state is unknown");
        }

        let mut view = Settings::default();
        // Unknown states refuse Space/Enter without guessing.
        assert_eq!(view.handle_key_with(key(KeyCode::Char(' ')), must_not_call), Action::None);
        assert!(view.message.contains("unknown"));
        assert_eq!(view.handle_key_with(key(KeyCode::Down), must_not_call), Action::None);
        assert_eq!(view.selected, SettingItem::AutoUpdate);
        assert_eq!(view.handle_key_with(key(KeyCode::Enter), must_not_call), Action::None);
        assert!(view.message.contains("unknown"));

        // Opening Settings uses exactly ONE helper call for both docs and autoupdate state.
        view.load_with(fake);
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(view.enabled, Some(false));
        assert_eq!(view.autoupdate, Some(AutoUpdateMode::Off));

        // Staging multiple toggles across both rows makes ZERO helper calls.
        assert_eq!(view.handle_key_with(key(KeyCode::Char(' ')), must_not_call), Action::None);
        assert_eq!(view.pending_autoupdate, Some(AutoUpdateMode::Security));
        assert_eq!(view.handle_key_with(key(KeyCode::Enter), must_not_call), Action::None);
        assert_eq!(view.pending_autoupdate, Some(AutoUpdateMode::All));
        assert_eq!(view.handle_key_with(key(KeyCode::Up), must_not_call), Action::None);
        assert_eq!(view.selected, SettingItem::Docs);
        assert_eq!(view.handle_key_with(key(KeyCode::Enter), must_not_call), Action::None);
        assert_eq!(view.pending_enabled, Some(true));
        assert!(view.has_pending_changes());
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);

        // Pressing 'a' applies BOTH changes in ONE helper call.
        assert_eq!(view.handle_key_with(key(KeyCode::Char('a')), fake), Action::None);
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
        assert_eq!(view.enabled, Some(true));
        assert_eq!(view.autoupdate, Some(AutoUpdateMode::All));
        assert!(!view.has_pending_changes());

        // Applying again with no pending changes makes ZERO helper calls.
        assert_eq!(view.handle_key_with(key(KeyCode::Char('a')), must_not_call), Action::None);
        assert_eq!(view.message, "No changes to apply.");

        // 'r' restores both defaults in ONE helper call.
        assert_eq!(view.handle_key_with(key(KeyCode::Char('r')), fake), Action::None);
        assert_eq!(CALLS.load(Ordering::SeqCst), 3);
        assert_eq!(view.enabled, Some(false));
        assert_eq!(view.autoupdate, Some(AutoUpdateMode::Off));

        // Single-item staged change uses its focused helper in ONE call.
        assert_eq!(view.handle_key_with(key(KeyCode::Char(' ')), must_not_call), Action::None);
        assert_eq!(view.handle_key_with(key(KeyCode::Char('a')), fake), Action::None);
        assert_eq!(CALLS.load(Ordering::SeqCst), 4);
        assert_eq!(view.enabled, Some(true));

        // Escape discards unsaved changes, help, quit.
        assert_eq!(view.handle_key_with(key(KeyCode::Char(' ')), must_not_call), Action::None);
        assert!(view.has_pending_changes());
        assert_eq!(view.handle_key_with(key(KeyCode::Esc), must_not_call), Action::Close);
        assert!(!view.has_pending_changes());
        assert_eq!(view.handle_key_with(key(KeyCode::Char('?')), must_not_call), Action::OpenHelp);
        assert_eq!(view.handle_key_with(key(KeyCode::Char('q')), must_not_call), Action::Quit);
    }
}
