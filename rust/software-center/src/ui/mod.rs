//! Terminal-independent Update Center state and rendering.
//! Backend adapters must translate their results into these display models.
pub mod tabs;
#[path = "app_tabs.rs"] pub mod app_tabs;
#[path = "loader.rs"] pub mod loader;
pub mod hints;
pub mod help;
pub mod worker;
pub mod theme;
use std::collections::BTreeSet;
use ratatui::{Frame, layout::{Constraint, Direction, Layout}, style::{Color, Modifier, Style}, text::Line, widgets::{Block, Borders, Clear, Paragraph, Wrap}};

#[derive(Clone, Debug, Default)]
pub struct Row {
    pub key: String,
    pub cells: Vec<String>,
    pub security: bool,
}

#[derive(Clone, Debug, Default)]
pub struct PreviewItem {
    pub object_type: String,
    pub action: String,
    pub name: String,
    pub evr: String,
    pub arch: String,
}

#[derive(Clone, Debug, Default)]
pub struct Preview {
    pub items: Vec<PreviewItem>,
    pub needs_confirm: bool,
    pub beyond_selection: Vec<String>,
}

#[derive(Clone, Debug)]
pub enum Screen { Main, ConfirmFull, Preview(Preview), Info(String) }
impl Default for Screen { fn default() -> Self { Self::Main } }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab { System, Flatpak }
impl Default for Tab { fn default() -> Self { Self::System } }
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect { None, Refresh, PackageInfo(String), PreviewSelected(Vec<String>), PreviewFull, CommitPreview, CancelPreview, UpdateFlatpak(Vec<String>), Quit }
#[derive(Clone, Copy, Debug)]
pub enum Event { Up, Down, Tab, Space, All, Security, Info, Update, Full, Refresh, Accept, Cancel, Quit }

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RpmState { #[default] Loading, Loaded, Failed(String) }

/// Cross-check of the daemon list and the read-only helper list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Query { #[default] Unknown, Ready, HelperOnly, Disagree }

#[derive(Default)]
pub struct App {
    pub rpm: Vec<Row>, pub flatpak: Vec<Row>, pub rpm_state: RpmState, pub flatpak_state: RpmState,
    pub query: Query,
    pub selected: BTreeSet<String>, pub flatpak_selected: BTreeSet<String>,
    pub tab: Tab, pub cursor: usize, pub scroll: u16, pub screen: Screen,
    pub busy: bool, pub loading: bool, pub closing: bool,
    pub advisory_error: String, pub status: String, pub restart: String,
    pub progress: Option<f64>, pub confirm_cancel: bool,
}

/// Ratatui renders literal text; remove terminal controls even if a backend
/// adapter has already sanitized its data. Preserve line breaks for dialogs.
pub fn clean(s: &str) -> String {
    crate::sanitize::strip_controls(s)
}
fn single_line(s: &str) -> String { clean(s).replace(['\n', '\t'], " ") }
impl App {
    pub fn set_status(&mut self, text: &str) { self.status = single_line(text); }
    pub fn replace_rpm(&mut self, rows: Vec<Row>) {
        self.selected.retain(|key| rows.iter().any(|row| &row.key == key));
        self.rpm = rows;
        self.rpm_state = RpmState::Loaded;
        // HelperOnly keeps the helper list; every other replacement is the daemon list.
        if self.query != Query::HelperOnly { self.query = Query::Ready; }
        self.clamp_cursor();
    }
    pub fn fail_rpm(&mut self, error: &str) {
        self.rpm.clear(); self.selected.clear(); self.advisory_error.clear();
        self.rpm_state = RpmState::Failed(single_line(error)); self.clamp_cursor();
    }
    pub fn replace_flatpak(&mut self, rows: Vec<Row>) {
        self.flatpak_selected.retain(|key| rows.iter().any(|row| &row.key == key));
        self.flatpak = rows;
        self.flatpak_state = RpmState::Loaded;
        self.clamp_cursor();
    }
    pub fn fail_flatpak(&mut self, error: &str) {
        self.flatpak.clear(); self.flatpak_selected.clear();
        self.flatpak_state = RpmState::Failed(single_line(error)); self.clamp_cursor();
    }
    pub fn apply_query(&mut self, query: Query, rows: Vec<Row>, advisory: String, status: &str) {
        match query {
            Query::Ready => {
                self.query = Query::Ready;
                self.advisory_error = advisory;
                self.replace_rpm(rows);
                self.query = Query::Ready;
                self.set_status(status);
            }
            Query::HelperOnly => {
                self.query = Query::HelperOnly;
                self.advisory_error = if advisory.is_empty() { "advisory data unavailable".into() } else { advisory };
                self.replace_rpm(rows);
                self.query = Query::HelperOnly;
                self.set_status(status);
            }
            Query::Disagree | Query::Unknown => {
                self.fail_rpm(status);
                self.query = query;
                self.set_status(status);
            }
        }
    }
    fn rows(&self) -> &[Row] { match self.tab { Tab::System => &self.rpm, Tab::Flatpak => &self.flatpak } }
    fn clamp_cursor(&mut self) { self.cursor = self.cursor.min(self.rows().len().saturating_sub(1)); }
    pub fn summary(&self) -> String {
        match &self.rpm_state {
            RpmState::Loading => return "Checking...".into(),
            RpmState::Failed(error) => return format!("Update check failed: update state unknown — {}", error),
            RpmState::Loaded => {}
        }
        if !matches!(self.query, Query::Ready | Query::HelperOnly) {
            return "Update check failed. Pending updates are unknown.".into();
        }
        if self.advisory_error.is_empty() {
            format!("{} updates, {} security, {} selected", self.rpm.len(), self.rpm.iter().filter(|r| r.security).count(), self.selected.len())
        } else { format!("{} updates, advisory data unavailable, {} selected", self.rpm.len(), self.selected.len()) }
    }
    pub fn event(&mut self, event: Event) -> Effect {
        match &self.screen {
            Screen::Info(_) => { match event { Event::Cancel | Event::Quit => self.screen = Screen::Main, Event::Down => self.scroll = self.scroll.saturating_add(1), Event::Up => self.scroll = self.scroll.saturating_sub(1), _ => {} } return Effect::None; }
            Screen::ConfirmFull => { match event { Event::Tab => self.confirm_cancel = !self.confirm_cancel, Event::Accept if self.confirm_cancel => { self.screen = Screen::Main; self.confirm_cancel = false; }, Event::Accept if self.rpm_state == RpmState::Loaded => { self.screen = Screen::Main; self.busy = true; return Effect::PreviewFull; }, Event::Cancel => { self.screen = Screen::Main; self.confirm_cancel = false; }, _ => {} } return Effect::None; }
            Screen::Preview(_) => { match event { Event::Tab => self.confirm_cancel = !self.confirm_cancel, Event::Accept if self.confirm_cancel => { self.screen = Screen::Main; self.confirm_cancel = false; return Effect::CancelPreview; }, Event::Accept => { self.screen = Screen::Main; return Effect::CommitPreview; }, Event::Cancel => { self.screen = Screen::Main; self.confirm_cancel = false; return Effect::CancelPreview; }, Event::Down => self.scroll = self.scroll.saturating_add(1), Event::Up => self.scroll = self.scroll.saturating_sub(1), _ => {} } return Effect::None; }
            Screen::Main => {}
        }
        match event {
            Event::Up => self.cursor = self.cursor.saturating_sub(1),
            Event::Down => { self.cursor = self.cursor.saturating_add(1); self.clamp_cursor(); },
            Event::Tab => { self.tab = if self.tab == Tab::System { Tab::Flatpak } else { Tab::System }; self.cursor = 0; },
            Event::Space => if let Some(key) = self.rows().get(self.cursor).map(|r| r.key.clone()) {
                let selected = if self.tab == Tab::System { &mut self.selected } else { &mut self.flatpak_selected };
                if !selected.remove(&key) { selected.insert(key); }
            },
            Event::All => {
                let keys: BTreeSet<_> = self.rows().iter().map(|r| r.key.clone()).collect();
                let selected = if self.tab == Tab::System { &mut self.selected } else { &mut self.flatpak_selected };
                if !keys.is_empty() && *selected == keys { selected.clear(); } else { selected.extend(keys); }
            },
            Event::Security if self.tab == Tab::System => {
                if !self.advisory_error.is_empty() { self.set_status("Cannot filter to security updates: advisory data unavailable"); }
                else { self.selected = self.rpm.iter().filter(|r| r.security).map(|r| r.key.clone()).collect(); }
            },
            Event::Info if self.tab == Tab::System => if let Some(row) = self.rpm.get(self.cursor) { return Effect::PackageInfo(row.key.clone()); },
            Event::Update if !self.busy && !self.loading && !self.closing => {
                let keys: Vec<_> = if self.tab == Tab::System { self.selected.iter().cloned().collect() } else { self.flatpak_selected.iter().cloned().collect() };
                if keys.is_empty() { self.set_status("Select updates first."); }
                else { self.busy = true; return if self.tab == Tab::System { Effect::PreviewSelected(keys) } else { Effect::UpdateFlatpak(keys) }; }
            },
            Event::Full if !self.busy && !self.loading && !self.closing && self.rpm_state == RpmState::Loaded && matches!(self.query, Query::Ready | Query::HelperOnly) => { self.confirm_cancel = true; self.screen = Screen::ConfirmFull; },
            Event::Refresh if !self.busy && !self.loading && !self.closing => { self.loading = true; self.rpm_state = RpmState::Loading; self.flatpak_state = RpmState::Loading; return Effect::Refresh; },
            Event::Quit if !self.closing => { self.closing = true; return Effect::Quit; },
            _ => {}
        }
        Effect::None
    }
}

pub fn preview_lines(preview: &Preview) -> Vec<String> {
    let replacements: BTreeSet<_> = preview.items.iter().filter(|i| (i.object_type.is_empty() || i.object_type == "Package") && ["Upgrade", "Downgrade", "Reinstall", "Install"].contains(&i.action.as_str())).map(|i| (&i.name, &i.arch)).collect();
    preview.items.iter().map(|i| {
        let action = if (i.object_type.is_empty() || i.object_type == "Package") && i.action == "Replaced" && !replacements.contains(&(&i.name, &i.arch)) { "Obsoleted (will be removed)" } else { &i.action };
        clean(&format!("{}  {}-{}.{}", action, i.name, i.evr, i.arch))
    }).collect()
}

/// Colors are supplied by the palette adapter; no fallback theme is invented.
pub fn draw(frame: &mut Frame<'_>, app: &App, foreground: Color, background: Color, accent: Color, primary: Color) {
    let area = frame.area();
    let base = Style::default().fg(foreground).bg(background);
    frame.render_widget(Block::default().style(base), area);
    let chunks = Layout::default().direction(Direction::Vertical).constraints([Constraint::Length(1), Constraint::Length(if app.restart.is_empty() { 0 } else { 1 }), Constraint::Length(1), Constraint::Min(1), Constraint::Length(1), Constraint::Length(1), Constraint::Length(1), Constraint::Length(1)]).split(area);
    frame.render_widget(Paragraph::new("AvalonOS Software Center").style(base.fg(primary).add_modifier(Modifier::BOLD)), chunks[0]);
    frame.render_widget(Paragraph::new(single_line(&app.restart)).style(base.fg(accent)), chunks[1]);
    frame.render_widget(Paragraph::new(if app.tab == Tab::System { "[System]  Flatpak" } else { "System  [Flatpak]" }).style(base), chunks[2]);
    let selected = if app.tab == Tab::System { &app.selected } else { &app.flatpak_selected };
    let header = if app.tab == Tab::System { "Sel  Package  Installed  Available  Repo  Type" } else { "Sel  App  Branch  Origin  Installation  Version" };
    let table = Layout::default().direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(0)]).split(chunks[3]);
    frame.render_widget(Paragraph::new(header).style(base), table[0]);
    let mut lines = Vec::new();
    for (i, row) in app.rows().iter().enumerate() {
        let mark = if selected.contains(&row.key) { "[x]" } else { "[ ]" };
        let text = format!("{} {} {}", if i == app.cursor { ">" } else { " " }, mark, row.cells.iter().map(|s| single_line(s)).collect::<Vec<_>>().join("  "));
        lines.push(Line::from(text).style(if row.security { base.fg(accent) } else { base }));
    }
    let visible = table[1].height as usize;
    let offset = app.cursor.saturating_sub(visible.saturating_sub(1));
    frame.render_widget(Paragraph::new(lines).style(base).scroll((offset.min(u16::MAX as usize) as u16, 0)), table[1]);
    frame.render_widget(Paragraph::new(if app.tab == Tab::System { app.summary() } else { match &app.flatpak_state { RpmState::Loading => "Checking Flatpak updates...".into(), RpmState::Loaded => String::new(), RpmState::Failed(error) => format!("Flatpak update state unknown: {}", error) } }).style(base), chunks[4]);
    let progress = app.progress.map(|p| format!("Progress: {}%", (p.clamp(0.0, 1.0) * 100.0) as u8)).unwrap_or_else(|| if app.busy || app.loading { "Progress: …".into() } else { String::new() });
    frame.render_widget(Paragraph::new(progress).style(base), chunks[5]);
    frame.render_widget(Paragraph::new(single_line(&app.status)).style(base), chunks[6]);
    frame.render_widget(Paragraph::new("Space Select  a Select all  s Security  i Info  u Update  f Full  r Refresh  q Quit").style(base), chunks[7]);
    let (title, body, footer) = match &app.screen {
        Screen::Main => return,
        Screen::ConfirmFull => ("Full system update", if app.rpm_state == RpmState::Loaded { format!("There are {} pending updates. The admin password will be asked.", app.rpm.len()) } else { app.summary() }, if app.rpm_state == RpmState::Loaded { "Enter: Update everything   Esc: Cancel" } else { "Esc: Cancel" }),
        Screen::Info(s) => ("Package information", clean(s), "Esc / q: close"),
        Screen::Preview(p) => {
            let mut body = String::new();
            if p.needs_confirm { body.push_str(&format!("This transaction goes beyond upgrading or installing the selection: {}.\nConfirm to continue, or cancel to abort.\n\n", if p.beyond_selection.is_empty() { "extra changes".to_string() } else { p.beyond_selection.iter().map(|s| clean(s)).collect::<Vec<_>>().join("; ") })); }
            let lines = preview_lines(p); body.push_str(if lines.is_empty() { "Nothing to do." } else { "" }); body.push_str(&lines.join("\n"));
            ("Transaction preview", body, "Enter: Continue   Esc: Cancel")
        }
    };
    let popup = ratatui::layout::Rect::new(area.x + area.width / 10, area.y + area.height / 10, area.width.saturating_mul(8) / 10, area.height.saturating_mul(8) / 10);
    frame.render_widget(Clear, popup);
    let inner = Block::default().title(title).borders(Borders::ALL).style(base.fg(accent));
    let inner_area = inner.inner(popup);
    frame.render_widget(inner, popup);
    let parts = Layout::default().direction(Direction::Vertical).constraints([Constraint::Min(0), Constraint::Length(1)]).split(inner_area);
    frame.render_widget(Paragraph::new(body).style(base).wrap(Wrap { trim: false }).scroll((app.scroll, 0)), parts[0]);
    let footer = if app.confirm_cancel && !matches!(app.screen, Screen::Info(_)) { format!("{}   [Cancel selected]", footer) } else { footer.to_owned() };
    frame.render_widget(Paragraph::new(footer).style(base), parts[1]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    fn row(key: &str, security: bool) -> Row { Row { key: key.into(), cells: vec![key.into()], security } }
    #[test]
    fn unknown_state_never_renders_a_zero_count() {
        let mut app = App::default();
        for failed in [false, true] {
            if failed { app.replace_rpm(vec![row("old", false)]); app.selected.insert("old".into()); app.fail_rpm("bad\u{1b}\nerror"); }
            assert!(!app.summary().contains("0 updates"));
            if failed { assert!(app.rpm.is_empty() && app.selected.is_empty()); assert!(!app.summary().contains('\u{1b}')); }
            app.screen = Screen::ConfirmFull;
            let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
            terminal.draw(|f| draw(f, &app, Color::White, Color::Black, Color::Cyan, Color::Green)).unwrap();
            let buffer = terminal.backend().buffer();
            let rendered = (0..buffer.area.height).map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n");
            assert!(!rendered.contains("There are 0 pending updates"));
            assert!(!rendered.contains("Enter: Update everything"));
            app.confirm_cancel = false; assert_eq!(app.event(Event::Accept), Effect::None);
        }
    }
    #[test]
    fn refresh_and_flatpak_failure_invalidate_state() {
        let mut app = App::default();
        app.replace_rpm(vec![row("rpm", false)]);
        app.replace_flatpak(vec![row("flat", false)]);
        app.flatpak_selected.insert("flat".into());
        assert_eq!(app.event(Event::Refresh), Effect::Refresh);
        assert_eq!(app.rpm_state, RpmState::Loading);
        assert_eq!(app.flatpak_state, RpmState::Loading);
        app.fail_rpm("offline"); app.fail_flatpak("offline");
        assert!(matches!(app.rpm_state, RpmState::Failed(_)));
        assert!(matches!(app.flatpak_state, RpmState::Failed(_)));
        assert!(app.flatpak.is_empty() && app.flatpak_selected.is_empty());
    }
    #[test]
    fn selection_and_refresh_preserve_only_existing_keys() {
        let mut app = App::default();
        app.replace_rpm(vec![row("one", true), row("two", false)]);
        app.event(Event::All);
        assert_eq!(app.selected.len(), 2);
        app.replace_rpm(vec![row("two", false), row("three", true)]);
        assert_eq!(app.selected.iter().cloned().collect::<Vec<_>>(), vec!["two"]);
        app.event(Event::Security);
        assert_eq!(app.selected.iter().cloned().collect::<Vec<_>>(), vec!["three"]);
        app.advisory_error = "unavailable".into();
        app.event(Event::Security);
        assert!(app.status.contains("advisory data unavailable"));
        assert!(!app.summary().contains("0 security"));
    }
    #[test]
    fn preview_requires_confirmation_and_cancel_never_commits() {
        let mut app = App::default();
        app.replace_rpm(vec![row("one", true)]);
        app.event(Event::Space);
        assert_eq!(app.event(Event::Update), Effect::PreviewSelected(vec!["one".into()]));
        assert_eq!(app.event(Event::Update), Effect::None);
        app.screen = Screen::Preview(Preview::default());
        assert_eq!(app.event(Event::Cancel), Effect::CancelPreview);
    }
    #[test]
    fn obsolete_and_matching_replacement_respect_architecture() {
        let item = |action: &str, arch: &str| PreviewItem { object_type: "Package".into(), action: action.into(), name: "pkg".into(), evr: "1".into(), arch: arch.into() };
        let p = Preview { items: vec![item("Upgrade", "x86_64"), item("Replaced", "i686"), item("Replaced", "x86_64")], ..Preview::default() };
        let lines = preview_lines(&p);
        assert!(lines[1].contains("Obsoleted (will be removed)"));
        assert!(lines[2].starts_with("Replaced"));
    }
    #[test]
    fn rendered_text_is_sanitized_and_literal() {
        let mut app = App::default();
        app.replace_rpm(vec![row("pkg\u{1b}[31m[bold]", true)]);
        app.set_status("one\u{1b}]0;title\u{7}\ntwo\tthree");
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
        terminal.draw(|f| draw(f, &app, Color::White, Color::Black, Color::Cyan, Color::Green)).unwrap();
        let buffer = terminal.backend().buffer();
        let rendered: String = (0..buffer.area.height).map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n");
        assert!(rendered.contains("one]0;title two three"));
        assert!(rendered.contains("[bold]"));
        assert!(!rendered.contains('\u{1b}'));
    }
    #[test]
    fn selected_update_full_confirmation_and_busy_guards() {
        let mut app = App::default();
        app.replace_rpm(vec![row("z", false), row("a", true)]);
        assert_eq!(app.event(Event::Update), Effect::None);
        assert_eq!(app.status, "Select updates first.");
        app.event(Event::All);
        assert_eq!(app.event(Event::Update), Effect::PreviewSelected(vec!["a".into(), "z".into()]));
        assert_eq!(app.event(Event::Refresh), Effect::None);
        app.screen = Screen::Preview(Preview::default());
        app.confirm_cancel = true;
        app.event(Event::Tab);
        assert_eq!(app.event(Event::Accept), Effect::CommitPreview);
        app.busy = false;
        app.event(Event::Full);
        assert!(matches!(app.screen, Screen::ConfirmFull));
        app.event(Event::Cancel);
        assert!(matches!(app.screen, Screen::Main));
        app.event(Event::Full);
        app.event(Event::Tab);
        assert_eq!(app.event(Event::Accept), Effect::PreviewFull);
    }
    #[test]
    fn review_defaults_to_cancel_and_requires_explicit_selection() {
        let mut app = App::default();
        assert_eq!(app.event(Event::Full), Effect::None);
        assert!(matches!(app.screen, Screen::Main));
        assert!(!app.summary().contains("0 updates"));
        app.replace_rpm(vec![row("one", false)]);
        app.event(Event::Full);
        assert!(app.confirm_cancel);
        let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
        terminal.draw(|f| draw(f, &app, Color::White, Color::Black, Color::Cyan, Color::Green)).unwrap();
        let buffer = terminal.backend().buffer();
        let rendered = (0..buffer.area.height).map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n");
        assert!(rendered.contains("Cancel selected"));
        assert_eq!(app.event(Event::Accept), Effect::None);
        assert!(matches!(app.screen, Screen::Main));
        app.screen = Screen::Preview(Preview::default());
        app.confirm_cancel = true;
        assert_eq!(app.event(Event::Accept), Effect::CancelPreview);
    }
    #[test]
    fn flatpak_selection_and_update_are_independent() {
        let mut app = App::default();
        app.replace_rpm(vec![row("rpm", true)]);
        app.replace_flatpak(vec![row("system:app/org.example.App/x86_64/stable", false)]);
        app.event(Event::Tab);
        app.event(Event::Space);
        assert!(app.selected.is_empty());
        assert_eq!(app.event(Event::Update), Effect::UpdateFlatpak(vec!["system:app/org.example.App/x86_64/stable".into()]));
        app.replace_flatpak(vec![]);
        assert!(app.flatpak_selected.is_empty());
    }
    #[test]
    fn preview_render_has_literal_warning_and_obsolete_label() {
        let mut app = App::default();
        app.screen = Screen::Preview(Preview { needs_confirm: true, beyond_selection: vec!["[bold]literal[/]".into()], items: vec![PreviewItem { object_type: "Package".into(), action: "Replaced".into(), name: "old".into(), evr: "1".into(), arch: "i686".into() }] });
        let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
        terminal.draw(|f| draw(f, &app, Color::White, Color::Black, Color::Cyan, Color::Green)).unwrap();
        let buffer = terminal.backend().buffer();
        let rendered: String = (0..buffer.area.height).map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n");
        assert!(rendered.contains("[bold]literal[/]"));
        assert!(rendered.contains("Confirm to continue"));
        assert!(rendered.contains("Obsoleted (will be removed)"));
        assert!(rendered.contains("Enter: Continue"));
    }
    #[test]
    fn info_navigation_and_status_stripping() {
        let mut app = App::default();
        app.replace_rpm(vec![row("kernel-core.x86_64", true)]);
        assert_eq!(app.event(Event::Info), Effect::PackageInfo("kernel-core.x86_64".into()));
        app.screen = Screen::Info("Fix the thing".into());
        app.event(Event::Down);
        assert_eq!(app.scroll, 1);
        app.event(Event::Quit);
        assert!(matches!(app.screen, Screen::Main));
        app.set_status("one\u{1b}]0;title\u{7}\ntwo\tthree");
        assert_eq!(app.status, "one]0;title two three");
    }

    #[test]
    fn long_preview_scrolls_without_moving_confirmation_controls() {
        let mut app = App::default();
        let items = (0..80).map(|i| PreviewItem { object_type: "Package".into(), action: "Upgrade".into(), name: format!("pkg{}", i), evr: "1".into(), arch: "noarch".into() }).collect();
        app.screen = Screen::Preview(Preview { items, needs_confirm: true, beyond_selection: vec!["[bold]literal[/]".into()] });
        for _ in 0..60 { app.event(Event::Down); }
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|f| draw(f, &app, Color::White, Color::Black, Color::Cyan, Color::Green)).unwrap();
        let buffer = terminal.backend().buffer();
        let rendered: String = (0..buffer.area.height).map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n");
        assert!(rendered.contains("pkg"));
        assert!(rendered.contains("Enter: Continue"));
        assert!(rendered.contains("Esc: Cancel"));
    }

    #[test]
    fn scrolling_system_rows_keeps_column_header_visible() {
        let mut app = App::default();
        app.replace_rpm((0..50).map(|i| row(&format!("package-{i}"), false)).collect());
        for _ in 0..40 { app.event(Event::Down); }
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
        terminal.draw(|f| draw(f, &app, Color::White, Color::Black, Color::Cyan, Color::Green)).unwrap();
        let buffer = terminal.backend().buffer();
        let rendered: String = (0..buffer.area.height).map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n");
        assert!(rendered.contains("Sel  Package  Installed  Available  Repo  Type"));
        assert!(rendered.contains("package-40"));
    }

    #[test]
    fn query_states_hide_counts_except_the_legal_zeros() {
        let mut app = App::default();
        assert_eq!(app.query, Query::Unknown);
        assert!(!app.summary().contains("0 updates"));
        app.rpm_state = RpmState::Loaded;
        assert_eq!(app.summary(), "Update check failed. Pending updates are unknown.");
        app.replace_rpm(vec![row("stale", true)]);
        app.selected.insert("stale".into());
        app.apply_query(Query::Disagree, vec![], String::new(), "Update lists disagree. Pending updates are unknown.");
        assert!(app.rpm.is_empty() && app.selected.is_empty());
        assert_eq!(app.query, Query::Disagree);
        assert_eq!(app.status, "Update lists disagree. Pending updates are unknown.");
        assert!(!app.summary().contains("0 updates"));
        assert_eq!(app.event(Event::Full), Effect::None);
        assert!(matches!(app.screen, Screen::Main));
        app.apply_query(Query::Unknown, vec![row("hidden", false)], String::new(), "Update check failed. Pending updates are unknown.");
        assert!(app.rpm.is_empty());
        assert_eq!(app.event(Event::Full), Effect::None);
        assert!(!app.summary().contains("0 updates"));
        app.apply_query(Query::HelperOnly, vec![], String::new(), "Updates loaded.");
        let summary = app.summary();
        assert!(summary.contains("0 updates"));
        assert!(summary.contains("advisory data unavailable"));
        assert!(!summary.contains("0 security"));
        assert_eq!(app.query, Query::HelperOnly);
        app.event(Event::Full);
        assert!(matches!(app.screen, Screen::ConfirmFull));
        app.screen = Screen::Main;
        app.apply_query(Query::Ready, vec![], String::new(), "Updates loaded.");
        assert!(app.summary().contains("0 updates"));
        assert!(app.summary().contains("0 security"));
        app.event(Event::Full);
        assert!(matches!(app.screen, Screen::ConfirmFull));
    }

}
