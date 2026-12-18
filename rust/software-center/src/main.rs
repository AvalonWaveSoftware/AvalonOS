use software_center::ui;

use std::{io::{self, stdout, Write}, panic::{self, AssertUnwindSafe}, sync::mpsc, thread, time::Duration};
use crossterm::{cursor::{Hide, Show}, event::{self, DisableMouseCapture, EnableMouseCapture, Event as TermEvent, KeyCode, KeyModifiers, MouseButton, MouseEvent, MouseEventKind}, execute, terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen}};
use nix::sys::signal::{SigSet, Signal};
use ratatui::{backend::CrosstermBackend, Terminal};
use ui::{App, Effect, Event, Screen, app_tabs::TabApp, tabs::Action, worker::{Command, Reply, Worker}};

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(stdout(), DisableMouseCapture, LeaveAlternateScreen, Show);
    let _ = stdout().flush();
}
struct TerminalGuard;
impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        if let Err(e) = execute!(stdout(), EnterAlternateScreen, Hide, EnableMouseCapture) { restore_terminal(); return Err(e); }
        Ok(Self)
    }
}
impl Drop for TerminalGuard { fn drop(&mut self) { restore_terminal(); } }
fn signals() -> Result<mpsc::Receiver<Signal>, String> {
    let mut set = SigSet::empty();
    set.add(Signal::SIGTERM); set.add(Signal::SIGINT); set.add(Signal::SIGHUP);
    set.thread_block().map_err(|e| e.to_string())?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || { if let Ok(signal) = set.wait() { let _ = tx.send(signal); } });
    Ok(rx)
}
/// Translate terminal mouse coordinates to the same actions as keyboard input.
fn mouse_action(app: &mut App, mouse: MouseEvent, width: u16, height: u16) -> Option<Event> {
    match mouse.kind {
        MouseEventKind::ScrollUp => return Some(Event::Up),
        MouseEventKind::ScrollDown => return Some(Event::Down),
        MouseEventKind::Down(MouseButton::Left) => {},
        _ => return None,
    }
    if !matches!(app.screen, Screen::Main) {
        let x = width / 10;
        let y = height / 10;
        let w = width.saturating_mul(8) / 10;
        let h = height.saturating_mul(8) / 10;
        if mouse.row == y.saturating_add(h).saturating_sub(2)
            && mouse.column > x && mouse.column < x.saturating_add(w).saturating_sub(1)
            && !matches!(app.screen, Screen::Info(_))
        {
            let cancel_offset = if matches!(app.screen, Screen::ConfirmFull) { 27 } else { 18 };
            if mouse.column < x.saturating_add(cancel_offset) {
                app.confirm_cancel = false;
                return Some(Event::Accept);
            }
            return Some(Event::Cancel);
        }
        return None;
    }
    let tabs_y = 1 + if app.restart.is_empty() { 0 } else { 1 };
    if mouse.row == tabs_y {
        let desired = if mouse.column < 10 { ui::Tab::System } else { ui::Tab::Flatpak };
        return (desired != app.tab).then_some(Event::Tab);
    }
    let table_y = tabs_y + 2;
    let visible = height.saturating_sub(table_y + 4) as usize;
    if mouse.row >= table_y && (mouse.row - table_y) < visible as u16 {
        let offset = app.cursor.saturating_sub(visible.saturating_sub(1));
        let row = offset + usize::from(mouse.row - table_y);
        let count = if app.tab == ui::Tab::System { app.rpm.len() } else { app.flatpak.len() };
        if row < count { app.cursor = row; }
    }
    None
}

fn dispatch(effect: Effect, app: &mut App, worker: &Worker) -> bool {
    let command = match effect {
        Effect::None => return false,
        Effect::Refresh => Command::Load,
        Effect::PackageInfo(key) => { app.screen = Screen::Info("Loading package information…".into()); app.scroll = 0; Command::Info(key) },
        Effect::PreviewSelected(keys) => Command::Preview(keys), Effect::PreviewFull => Command::FullPreview,
        Effect::CommitPreview => Command::Commit, Effect::CancelPreview => Command::Cancel,
        Effect::UpdateFlatpak(keys) => Command::Flatpak(keys), Effect::Quit => return true,
    };
    if worker.sender.send(command).is_err() { app.busy = false; app.loading = false; app.fail_rpm("Backend worker stopped."); app.fail_flatpak("Backend worker stopped."); app.set_status("Backend worker stopped."); }
    false
}
fn query_status_locked(app: &App) -> bool {
    matches!(app.query, ui::Query::Unknown | ui::Query::Disagree)
        && matches!(&app.rpm_state, ui::RpmState::Failed(_))
}
fn apply_reply(app: &mut App, reply: Reply, theme_warning: &Option<String>) {
    match reply {
        Reply::Progress(message, progress) => { app.set_status(&message); app.progress = progress; },
        Reply::Rpm(rows, advisory) => { app.advisory_error = advisory; app.replace_rpm(rows); },
        Reply::RpmError(error) => app.fail_rpm(&error),
        Reply::SystemQuery { query, rows, advisory, status } => app.apply_query(query, rows, advisory, &status),
        Reply::Flatpak(rows) => app.replace_flatpak(rows),
        Reply::FlatpakError(error) => app.fail_flatpak(&error),
        Reply::Restart(status) => {
            app.restart = if !status.error.is_empty() { format!("Restart status unknown: {}", ui::clean(&status.error)) } else if status.reboot_required { format!("Restart required: {}. AvalonOS never restarts automatically.", if status.reasons.is_empty() { "system updates".into() } else { status.reasons.join(", ") }) } else { String::new() };
            if !status.error.is_empty() && !query_status_locked(app) { app.set_status(&status.error); }
        },
        Reply::Loaded(message) => {
            app.loading = false;
            app.progress = Some(0.0);
            // Unknown and Disagree keep their status, including "Updates loaded."
            if !query_status_locked(app) {
                if message == "Updates loaded." && app.query == ui::Query::Ready {
                    app.set_status(theme_warning.as_deref().unwrap_or(&message));
                } else if message != "Updates loaded." {
                    app.set_status(&message);
                }
            }
        },
        Reply::Info(body) => if matches!(app.screen, Screen::Info(_)) { app.screen = Screen::Info(body); },
        Reply::Preview(preview) => {
            if !preview.ok { app.busy = false; let details = preview.problems.iter().take(3).cloned().collect::<Vec<_>>(); app.set_status(&format!("Dependency resolution failed.{}", if details.is_empty() { String::new() } else { format!(" — {}", details.join("; ")) })); }
            else { app.scroll = 0; app.confirm_cancel = true; app.screen = Screen::Preview(ui::worker::display_preview(preview)); }
        },
        Reply::Finished(message) => { app.busy = false; app.progress = Some(0.0); app.set_status(&message); },
        Reply::RpmDone(rows, advisory) => { app.selected.clear(); app.advisory_error = advisory; app.replace_rpm(rows); },
        Reply::FlatpakDone(rows) => { app.flatpak_selected.clear(); app.replace_flatpak(rows); },
    }
}
// The tab strip occupies row zero; the legacy Updates renderer and mouse
// geometry both use a viewport beginning one row below it.
fn route_mouse(tabs: &mut TabApp, mut mouse: MouseEvent, width: u16, height: u16) -> Action {
    if mouse.row > 0 && tabs.updates_mouse_active() {
        mouse.row = mouse.row.saturating_sub(1);
        let app = tabs.apply_update_effect_target();
        return match mouse_action(app, mouse, width, height.saturating_sub(1)) {
            Some(event) => Action::Update(app.event(event)),
            None => Action::None,
        };
    }
    tabs.handle_mouse(mouse, width, height)
}

fn route_action(action: Action, tabs: &mut TabApp, worker: &Worker) -> bool {
    match action {
        Action::Quit => true,
        Action::Update(effect) => dispatch(effect, tabs.apply_update_effect_target(), worker),
        _ => false,
    }
}

fn draw_frame<B: ratatui::backend::Backend>(
    terminal: &mut Terminal<B>,
    tabs: &TabApp,
    force_redraw: bool,
) -> Result<(), String> {
    if force_redraw {
        terminal.clear().map_err(|e| e.to_string())?;
    }
    terminal.draw(|frame| tabs.render(frame)).map_err(|e| e.to_string())?;
    Ok(())
}

fn session(worker: &Worker, signal_rx: &mpsc::Receiver<Signal>, demo: bool) -> Result<(), String> {
    let _guard = TerminalGuard::enter().map_err(|e| e.to_string())?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout())).map_err(|e| e.to_string())?;
    let theme = ui::theme::load();
    let mut tabs = TabApp::new(&theme, demo);
    let app = tabs.apply_update_effect_target();
    app.loading = true;
    app.set_status(theme.warning.as_deref().unwrap_or("Ready"));
    worker.sender.send(Command::Load).map_err(|e| e.to_string())?;
    let mut disconnected = false;
    loop {
        loop { match worker.receiver.try_recv() {
            Ok(reply) => apply_reply(tabs.apply_update_effect_target(), reply, &theme.warning),
            Err(mpsc::TryRecvError::Empty) => break,
            Err(mpsc::TryRecvError::Disconnected) => { if !disconnected { let app = tabs.apply_update_effect_target(); if !matches!(&app.rpm_state, ui::RpmState::Failed(_)) { app.fail_rpm("Backend worker disconnected."); } app.fail_flatpak("Backend worker disconnected."); app.set_status("Backend worker disconnected."); app.loading = false; app.busy = false; disconnected = true; } break; }
        } }
        tabs.poll();
        let force_redraw = software_center::helper_client::take_needs_full_redraw();
        draw_frame(&mut terminal, &tabs, force_redraw)?;
        if signal_rx.try_recv().is_ok() { break; }
        if event::poll(Duration::from_millis(100)).map_err(|e| e.to_string())? {
            let action = match event::read().map_err(|e| e.to_string())? {
                TermEvent::Key(key) => tabs.handle_key(key),
                TermEvent::Mouse(mouse) => {
                    let (width, height) = crossterm::terminal::size().map_err(|e| e.to_string())?;
                    route_mouse(&mut tabs, mouse, width, height)
                },
                _ => Action::None,
            };
            if route_action(action, &mut tabs, worker) { break; }
        }
    }
    Ok(())
}
fn run() -> i32 {
    let mut demo = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--demo" => demo = true,
            "--version" => { println!("0.1.0"); software_center::backend::stop_helper_daemons(); return 0; },
            "-h" | "--help" => { println!("usage: avalonos-software-center [-h] [--demo] [--version]\n\nAvalonOS Software Center (helpers + Flatpak)\n\noptions:\n  -h, --help  show this help message and exit\n  --demo      run against built-in sample data\n  --version   show program's version number and exit"); software_center::backend::stop_helper_daemons(); return 0; },
            _ => { eprintln!("usage: avalonos-software-center [-h] [--demo] [--version]\navalonos-software-center: error: unrecognized arguments: {}", arg); software_center::backend::stop_helper_daemons(); return 2; }
        }
    }
    let signals = match signals() { Ok(s) => s, Err(e) => { eprintln!("avalonos-software-center: {}", e); software_center::backend::stop_helper_daemons(); return 1; } };
    let mut worker = match Worker::start(demo) { Ok(w) => w, Err(e) => { eprintln!("avalonos-software-center: {}", e); software_center::backend::stop_helper_daemons(); return 1; } };
    let result = panic::catch_unwind(AssertUnwindSafe(|| session(&worker, &signals, demo)));
    // session's terminal guard has dropped before the daemon session is closed.
    worker.close();
    match result { Ok(Ok(())) => 0, Ok(Err(e)) => { eprintln!("avalonos-software-center: {}", e); 1 }, Err(_) => 1 }
}
fn main() {
    let main_thread = thread::current().id();
    let previous = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        if thread::current().id() == main_thread {
            restore_terminal();
        }
        previous(info);
    }));
    let code = match panic::catch_unwind(AssertUnwindSafe(run)) {
        Ok(code) => code,
        Err(_) => {
            // A Worker unwound from run has already joined and closed its session.
            software_center::backend::stop_helper_daemons();
            1
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyEvent;
    fn demo_tabs() -> TabApp {
        use ratatui::style::Color;
        TabApp::new(&ui::theme::Theme { fg: Color::White, bg: Color::Black, accent: Color::Cyan, primary: Color::Green, warning: None }, true)
    }

    #[test]
    fn library_catalog_and_inventory_models_fit_tab_views() {
        let mut tabs = demo_tabs();
        let catalog = software_center::catalog::load_catalog(true);
        tabs.categories.categories = software_center::catalog::categories_from(&catalog.apps);
        tabs.browse.entries = catalog.apps.into_iter().map(|app| app.entry).collect();
        tabs.installed.items = software_center::inventory::load_installed(true).items;
        tabs.sources.sources = software_center::inventory::load_sources(true).sources;
        assert!(!tabs.browse.entries.is_empty());
        assert!(!tabs.categories.categories.is_empty());
        assert!(!tabs.installed.items.is_empty());
        assert!(!tabs.sources.sources.is_empty());
    }

    #[test]
    fn demo_cycles_and_renders_every_tab() {
        use ratatui::backend::TestBackend;
        use ui::tabs::Tab;
        let mut tabs = demo_tabs();
        let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
        let mut seen = Vec::new();
        for _ in 0..Tab::ALL.len() {
            seen.push(tabs.tab);
            // Wait for the data requested on tab entry, where applicable.
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                tabs.poll();
                let ready = match tabs.tab {
                    Tab::Browse => !tabs.browse.entries.is_empty(),
                    Tab::Search => !tabs.search.browse.entries.is_empty(),
                    Tab::Installed => !tabs.installed.items.is_empty(),
                    Tab::Categories => !tabs.categories.categories.is_empty(),
                    Tab::Sources => !tabs.sources.sources.is_empty(),
                    Tab::Updates => true,
                };
                if ready { break; }
                assert!(std::time::Instant::now() < deadline, "demo loader timed out");
                thread::yield_now();
            }
            terminal.draw(|frame| tabs.render(frame)).unwrap();
            let buffer = terminal.backend().buffer();
            let body: String = (1..buffer.area.height).flat_map(|y| (0..buffer.area.width).map(move |x| buffer[(x, y)].symbol())).collect();
            assert!(!body.trim().is_empty(), "empty {:?} view", tabs.tab);
            tabs.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        }
        for tab in Tab::ALL { assert!(seen.contains(&tab)); }
        assert_eq!(tabs.tab, Tab::Updates);
    }

    #[test]
    fn tab_actions_quit_and_refresh_the_worker() {
        use software_center::fake::{FakeBackend, FakeFlatpakBackend};
        let mut tabs = demo_tabs();
        let worker = Worker::with_fake(FakeBackend::new(), FakeFlatpakBackend::new());
        let action = tabs.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(route_action(action, &mut tabs, &worker));
        let action = tabs.handle_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
        assert!(matches!(action, Action::Update(Effect::Refresh)));
        assert!(!route_action(action, &mut tabs, &worker));
        loop {
            let reply = worker.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            if matches!(reply, Reply::Loaded(_)) { break; }
        }
        let action = tabs.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
        assert!(route_action(action, &mut tabs, &worker));
    }

    #[test]
    fn mouse_switches_tabs_and_cancels_preview() {
        let mut app = App::default();
        let click = |column, row| MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column,
            row,
            modifiers: KeyModifiers::NONE,
        };
        assert!(matches!(mouse_action(&mut app, click(12, 1), 100, 30), Some(Event::Tab)));
        app.event(Event::Tab);
        assert_eq!(app.tab, ui::Tab::Flatpak);
        app.screen = Screen::Preview(ui::Preview::default());
        assert!(matches!(mouse_action(&mut app, click(75, 25), 100, 30), Some(Event::Cancel)));
    }

    #[test]
    fn rpm_error_survives_progress_and_invalidates_prior_success() {
        let mut app = App::default();
        app.replace_rpm(vec![ui::Row { key: "pkg".into(), cells: vec![], security: false }]);
        app.selected.insert("pkg".into());
        apply_reply(&mut app, Reply::RpmError("failure\u{1b}\nmessage".into()), &None);
        apply_reply(&mut app, Reply::Progress("later progress".into(), None), &None);
        apply_reply(&mut app, Reply::Loaded("later completion".into()), &None);
        assert!(app.rpm.is_empty() && app.selected.is_empty());
        assert!(app.summary().contains("update state unknown"));
        assert!(app.summary().contains("failure message"));
        assert!(!app.summary().contains('\u{1b}'));
        apply_reply(&mut app, Reply::Restart(software_center::backend::RestartStatus { error: "failed".into(), ..Default::default() }), &None);
        assert!(app.restart.contains("Restart status unknown"));
    }
    #[test]
    fn failure_and_loading_restore_idle_state() {
        let mut app = App::default();
        app.loading = true;
        apply_reply(&mut app, Reply::Loaded("Flatpak: flatpak exploded".into()), &None);
        assert!(!app.loading);
        assert!(app.status.contains("flatpak exploded"));
        app.busy = true;
        apply_reply(&mut app, Reply::Finished("Not authorized: the administrator password was not accepted.".into()), &None);
        assert!(!app.busy);
        assert!(app.status.contains("Not authorized"));
        apply_reply(&mut app, Reply::Finished("Dependency resolution failed. — fake resolver problem".into()), &None);
        assert!(app.status.contains("fake resolver problem"));
        let phrase = "repository key not yet trusted: fedora aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        apply_reply(&mut app, Reply::Finished(phrase.into()), &None);
        assert_eq!(app.status, phrase);
    }
    #[test]
    fn completed_transactions_clear_only_the_affected_selection() {
        let mut app = App::default();
        app.selected.insert("rpm".into());
        app.flatpak_selected.insert("flatpak".into());
        apply_reply(&mut app, Reply::RpmDone(vec![], String::new()), &None);
        assert!(app.selected.is_empty());
        assert!(app.flatpak_selected.contains("flatpak"));
        apply_reply(&mut app, Reply::FlatpakDone(vec![]), &None);
        assert!(app.flatpak_selected.is_empty());
    }
    #[test]
    fn loaded_does_not_overwrite_disagree_or_restore_rows() {
        let mut app = App::default();
        app.replace_rpm(vec![ui::Row { key: "openssl-libs.x86_64".into(), cells: vec!["openssl-libs".into()], security: true }]);
        app.selected.insert("openssl-libs.x86_64".into());
        apply_reply(&mut app, Reply::SystemQuery {
            query: ui::Query::Disagree,
            rows: vec![],
            advisory: String::new(),
            status: "Update lists disagree. Pending updates are unknown.".into(),
        }, &Some("theme warning".into()));
        assert!(app.rpm.is_empty() && app.selected.is_empty());
        assert_eq!(app.query, ui::Query::Disagree);
        assert_eq!(app.status, "Update lists disagree. Pending updates are unknown.");
        apply_reply(&mut app, Reply::Loaded("Updates loaded.".into()), &Some("theme warning".into()));
        assert!(!app.loading);
        assert!(app.rpm.is_empty());
        assert_eq!(app.status, "Update lists disagree. Pending updates are unknown.");
        assert!(!app.status.contains("theme warning"));
        assert!(!app.summary().contains("0 updates"));
        assert_eq!(app.event(Event::Full), Effect::None);
        assert!(matches!(app.screen, Screen::Main));
        apply_reply(&mut app, Reply::SystemQuery {
            query: ui::Query::Ready,
            rows: vec![],
            advisory: String::new(),
            status: "Updates loaded.".into(),
        }, &None);
        apply_reply(&mut app, Reply::Loaded("Updates loaded.".into()), &Some("theme warning".into()));
        assert_eq!(app.status, "theme warning");
        assert!(app.summary().contains("0 updates"));
        apply_reply(&mut app, Reply::Loaded("Flatpak: flatpak exploded".into()), &Some("theme warning".into()));
        assert!(app.status.contains("flatpak exploded"));
        assert!(app.rpm.is_empty());
    }
    #[test]
    fn post_pkexec_redraw_flag_forces_full_repaint() {
        use ratatui::backend::{Backend, TestBackend};
        let tabs = demo_tabs();
        let mut terminal = Terminal::new(TestBackend::new(100, 24)).unwrap();

        draw_frame(&mut terminal, &tabs, false).unwrap();
        let snapshot = |term: &Terminal<TestBackend>| -> String {
            let buf = term.backend().buffer();
            (0..buf.area.height)
                .flat_map(|y| (0..buf.area.width).map(move |x| buf[(x, y)].symbol()))
                .collect()
        };
        assert!(snapshot(&terminal).contains("AvalonOS Software Center"));

        // Simulate LeaveAlternateScreen/EnterAlternateScreen wiping the visible screen
        // while ratatui's previous-frame diff buffer still holds the old frame.
        terminal.backend_mut().clear().unwrap();
        assert!(snapshot(&terminal).trim().is_empty());

        // Without force_redraw, ratatui's diff skips unchanged cells and leaves the screen blank.
        draw_frame(&mut terminal, &tabs, false).unwrap();
        assert!(snapshot(&terminal).trim().is_empty());

        // Setting and consuming the post-pkexec draw-state flag forces terminal.clear() + full repaint.
        software_center::helper_client::mark_needs_full_redraw();
        let force = software_center::helper_client::take_needs_full_redraw();
        assert!(force);
        assert!(!software_center::helper_client::take_needs_full_redraw());
        draw_frame(&mut terminal, &tabs, force).unwrap();
        assert!(snapshot(&terminal).contains("AvalonOS Software Center"));
    }
}

#[cfg(test)]
mod pilot_parity {
    use super::*;
    use ratatui::{backend::TestBackend, style::Color};
    use software_center::{backend::{RestartStatus, TransactionItem}, fake::{FakeBackend, FakeFlatpakBackend}};

    struct Harness {
        app: App,
        worker: Worker,
        terminal: Terminal<TestBackend>,
    }

    impl Harness {
        fn new(rpm: FakeBackend) -> Self {
            let mut h = Self {
                app: App::default(),
                worker: Worker::with_fake(rpm, FakeFlatpakBackend::new()),
                terminal: Terminal::new(TestBackend::new(137, 43)).unwrap(),
            };
            h.app.loading = true;
            h.worker.sender.send(Command::Load).unwrap();
            h.until(|r| matches!(r, Reply::Loaded(_)));
            h
        }
        fn until(&mut self, done: impl Fn(&Reply) -> bool) {
            loop {
                let reply = self.worker.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
                let finished = done(&reply);
                apply_reply(&mut self.app, reply, &None);
                if finished { break; }
            }
        }
        fn press(&mut self, event: Event) {
            let effect = self.app.event(event);
            assert!(!dispatch(effect, &mut self.app, &self.worker));
        }
        fn screen(&mut self) -> String {
            self.terminal.draw(|f| ui::draw(f, &self.app, Color::White, Color::Black, Color::Cyan, Color::Green)).unwrap();
            let b = self.terminal.backend().buffer();
            (0..b.area.height).map(|y| (0..b.area.width).map(|x| b[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n")
        }
        fn preview(&mut self) {
            self.press(Event::Update);
            self.until(|r| matches!(r, Reply::Preview(_) | Reply::Finished(_)));
        }
        fn finish(&mut self) {
            self.until(|r| matches!(r, Reply::Finished(_)));
        }
    }

    #[test]
    fn pilot_initial_selection_security_and_selected_transaction() {
        let mut h = Harness::new(FakeBackend::new());
        let screen = h.screen();
        assert_eq!(h.app.rpm.len(), 5);
        assert!(screen.contains("5 updates, 2 security, 0 selected"));
        assert!(screen.contains("SECURITY Important"));
        assert!(screen.contains("SECURITY Critical"));
        h.press(Event::Update);
        assert!(h.screen().contains("Select updates first."));
        h.press(Event::Space);
        assert_eq!(h.app.selected.len(), 1);
        h.press(Event::Space);
        assert!(h.app.selected.is_empty());
        h.press(Event::All);
        assert_eq!(h.app.selected.len(), 5);
        assert!(h.screen().contains("5 selected"));
        h.press(Event::All);
        assert!(h.app.selected.is_empty());
        assert!(h.screen().contains("0 selected"));
        h.press(Event::Security);
        assert_eq!(h.app.selected.len(), 2);
        assert!(h.screen().contains("2 selected"));
        h.preview();
        assert!(h.screen().contains("Transaction preview"));
        h.press(Event::Tab);
        h.press(Event::Accept);
        h.finish();
        assert_eq!(h.app.rpm.len(), 3);
        assert!(h.app.selected.is_empty());
        let screen = h.screen();
        assert!(screen.contains("Upgraded 2 package(s)."));
        assert!(screen.contains("3 updates"));
        assert!(screen.contains("0 selected"));
    }

    #[test]
    fn pilot_full_confirmation_cancel_preview_and_commit() {
        let mut h = Harness::new(FakeBackend::new());
        h.press(Event::Full);
        let screen = h.screen();
        assert!(screen.contains("Full system update"));
        assert!(screen.contains("admin password"));
        h.press(Event::Cancel);
        assert!(matches!(h.app.screen, Screen::Main));
        h.press(Event::Full);
        h.press(Event::Tab);
        h.press(Event::Accept);
        h.until(|r| matches!(r, Reply::Preview(_)));
        assert!(h.screen().contains("Transaction preview"));
        h.press(Event::Cancel);
        h.finish();
        assert!(h.screen().contains("Transaction cancelled."));
        assert_eq!(h.app.rpm.len(), 5);
        h.press(Event::Full);
        h.press(Event::Tab);
        h.press(Event::Accept);
        h.until(|r| matches!(r, Reply::Preview(_)));
        h.press(Event::Tab);
        h.press(Event::Accept);
        h.finish();
        assert_eq!(h.app.rpm.len(), 0);
        assert!(h.screen().contains("Upgraded 5 package(s)."));
    }

    #[test]
    fn refresh_keeps_existing_selection_and_drops_stale_keys() {
        let mut h = Harness::new(FakeBackend::new());
        let existing = h.app.rpm[0].key.clone();
        h.app.selected.insert(existing.clone());
        h.app.selected.insert("removed.noarch".into());
        h.press(Event::Refresh);
        h.until(|r| matches!(r, Reply::Loaded(_)));
        assert_eq!(h.app.selected.len(), 1);
        assert!(h.app.selected.contains(&existing));
        assert!(h.screen().contains("1 selected"));
    }

    #[test]
    fn pilot_polkit_failure_and_flatpak() {
        let mut fake = FakeBackend::new();
        fake.deny_auth = true;
        let mut h = Harness::new(fake);
        h.press(Event::Space);
        h.preview();
        h.press(Event::Tab);
        h.press(Event::Accept);
        h.finish();
        assert!(h.screen().contains("Not authorized"));
        assert!(!h.app.busy);
        assert!(matches!(h.app.rpm_state, ui::RpmState::Loaded));
        assert_eq!(h.app.rpm.len(), 5);
        assert_eq!(h.app.selected.len(), 1);
        h.press(Event::Tab);
        assert!(h.screen().contains("Obsidian"));
        h.press(Event::Space);
        h.press(Event::Update);
        h.finish();
        assert!(h.app.flatpak.is_empty());
        assert!(h.screen().contains("Updated 1 Flatpak(s)."));
    }

    #[test]
    fn pilot_advisory_error_restart_and_literal_status() {
        let mut fake = FakeBackend::new();
        fake.fail_advisories = true;
        let mut h = Harness::new(fake);
        let screen = h.screen();
        assert!(screen.contains("advisory data unavailable"));
        assert!(!h.app.summary().contains("0 security"));
        assert_eq!(h.app.rpm.len(), 5);
        h.press(Event::Security);
        assert!(h.app.selected.is_empty());
        assert!(h.screen().contains("Cannot filter to security updates"));
        apply_reply(&mut h.app, Reply::Restart(RestartStatus { reboot_required: true, reasons: vec!["kernel".into(), "glibc".into()], error: String::new() }), &None);
        let screen = h.screen();
        assert!(screen.contains("Restart required: kernel, glibc"));
        assert!(screen.contains("never restarts automatically"));
        h.app.set_status("one\u{1b}]0;title\u{7}\ntwo\tthree");
        assert!(h.screen().contains("one]0;title two three"));
    }

    #[test]
    fn failed_result_details_remain_visible() {
        let mut fake = FakeBackend::new();
        fake.fail_with = Some("Dependency resolution failed.".into());
        let mut h = Harness::new(fake);
        h.press(Event::All);
        h.preview();
        h.press(Event::Tab);
        h.press(Event::Accept);
        h.finish();
        let text = h.screen();
        assert!(text.contains("Dependency resolution failed."));
        assert!(text.contains("fake resolver problem"));
        assert!(!h.app.busy);
        assert!(matches!(h.app.rpm_state, ui::RpmState::Failed(_)));
        assert!(h.app.selected.is_empty());
        assert!(h.app.rpm.is_empty());
        assert!(text.contains("update state unknown"));
        assert!(!text.contains("5 updates"));
    }

    #[test]
    fn pilot_info_and_obsolete_preview() {
        let mut fake = FakeBackend::new();
        fake.preview_items = Some(vec![
            TransactionItem { object_type: "Package".into(), action: "Upgrade".into(), name: "avalonos-desktop-tools".into(), evr: "2".into(), arch: "noarch".into() },
            TransactionItem { object_type: "Package".into(), action: "Replaced".into(), name: "old".into(), evr: "1".into(), arch: "i686".into() },
        ]);
        let mut h = Harness::new(fake);
        h.press(Event::Info);
        h.until(|r| matches!(r, Reply::Info(_)));
        assert!(h.screen().contains("Fix the thing"));
        h.press(Event::Cancel);
        h.press(Event::Space);
        h.preview();
        let screen = h.screen();
        assert!(screen.contains("Obsoleted (will be removed)"));
        assert!(screen.contains("obsoleted old-1.i686"));
        assert!(screen.contains("Confirm to continue"));
    }
}

#[cfg(test)]
mod extra_parity {
    use super::*;
    use ratatui::{backend::TestBackend, style::Color};
    use software_center::{backend::{BackendError, FlatpakBackend, FlatpakUpdate, PackageInfo, Progress, TransactionResult}, fake::FakeBackend};

    fn render(app: &App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(137, 43)).unwrap();
        terminal.draw(|f| ui::draw(f, app, Color::White, Color::Black, Color::Magenta, Color::Green)).unwrap();
        let b = terminal.backend().buffer();
        (0..b.area.height).map(|y| (0..b.area.width).map(|x| b[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n")
    }

    struct BrokenFlatpak;
    impl FlatpakBackend for BrokenFlatpak {
        fn list_updates(&mut self) -> software_center::backend::Result<Vec<FlatpakUpdate>> {
            Err(BackendError::Error("flatpak exploded".into()))
        }
        fn update(&mut self, _: &[String], _: Option<&mut Progress<'_>>) -> software_center::backend::Result<TransactionResult> {
            Err(BackendError::Error("flatpak exploded".into()))
        }
    }

    struct PanicFlatpak;
    impl FlatpakBackend for PanicFlatpak {
        fn list_updates(&mut self) -> software_center::backend::Result<Vec<FlatpakUpdate>> {
            panic!("boom");
        }
        fn update(&mut self, _: &[String], _: Option<&mut Progress<'_>>) -> software_center::backend::Result<TransactionResult> {
            Err(BackendError::Error("boom".into()))
        }
    }

    #[test]
    fn unexpected_failure_is_visible_and_worker_stays_alive() {
        let mut worker = Worker::with_flatpak(FakeBackend::new(), Box::new(PanicFlatpak));
        let mut app = App { loading: true, ..App::default() };
        worker.sender.send(Command::Load).unwrap();
        loop {
            let reply = worker.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            let done = matches!(reply, Reply::Loaded(_));
            apply_reply(&mut app, reply, &None);
            if done { break; }
        }
        assert!(render(&app).contains("Unexpected error: boom"));
        assert_eq!(app.rpm_state, ui::RpmState::Loaded);
        worker.sender.send(Command::Info(app.rpm[0].key.clone())).unwrap();
        let reply = worker.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(reply, Reply::Info(_)));
        app.screen = Screen::Info(String::new());
        apply_reply(&mut app, reply, &None);
        assert!(render(&app).contains("Fix the thing"));
        worker.close();
    }

    #[test]
    fn rpm_panic_before_reply_marks_state_failed_and_never_zero() {
        let mut fake = FakeBackend::new();
        fake.panic_refresh = true;
        let mut worker = Worker::with_fake(fake, software_center::fake::FakeFlatpakBackend::new());
        let mut app = App { loading: true, ..App::default() };
        worker.sender.send(Command::Load).unwrap();
        loop {
            let reply = worker.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            let done = matches!(reply, Reply::Loaded(_));
            apply_reply(&mut app, reply, &None);
            if done { break; }
        }
        assert!(app.rpm.is_empty());
        assert!(matches!(&app.rpm_state, ui::RpmState::Failed(_)));
        let text = render(&app);
        assert!(text.contains("Unexpected error: fake refresh panic"));
        assert!(text.contains("update state unknown"));
        assert!(!text.contains("0 updates"));
        app.event(Event::Full);
        assert!(!render(&app).contains("There are 0 pending updates"));
        app.confirm_cancel = false;
        assert_eq!(app.event(Event::Accept), Effect::None);
        app.screen = Screen::Main;
        app.replace_rpm(vec![ui::Row { key: "stale.x86_64".into(), cells: vec!["stale".into()], security: false }]);
        app.selected.insert("stale.x86_64".into());
        assert_eq!(app.event(Event::Refresh), Effect::Refresh);
        worker.sender.send(Command::Load).unwrap();
        loop {
            let reply = worker.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            let done = matches!(reply, Reply::Loaded(_));
            apply_reply(&mut app, reply, &None);
            if done { break; }
        }
        assert!(app.rpm.is_empty() && app.selected.is_empty());
        assert!(matches!(&app.rpm_state, ui::RpmState::Failed(_)));
        assert!(!render(&app).contains("0 updates"));
        worker.close();
    }

    #[test]
    fn installed_changelog_is_labelled_and_rendered() {
        let info = PackageInfo { installed_evr: "1-1".into(), changelog_source: "installed".into(), ..PackageInfo::default() };
        let app = App { screen: Screen::Info(ui::worker::info_body(info)), ..App::default() };
        assert!(render(&app).contains("INSTALLED version 1-1"));
    }

    #[test]
    fn flatpak_failure_keeps_system_rows_and_restart_banner() {
        let mut worker = Worker::with_flatpak(FakeBackend::new(), Box::new(BrokenFlatpak));
        let mut app = App { loading: true, ..App::default() };
        worker.sender.send(Command::Load).unwrap();
        loop {
            let reply = worker.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            let done = matches!(reply, Reply::Loaded(_));
            apply_reply(&mut app, reply, &None);
            if done { break; }
        }
        let text = render(&app);
        assert_eq!(app.rpm.len(), 5);
        assert!(text.contains("Restart required"));
        assert!(text.contains("flatpak exploded"));
        worker.close();
    }

    #[test]
    fn shipped_palette_colors_reach_test_frame() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../overlay/usr/share/AvalonOS/palette.env");
        let tokens = software_center::palette::load_palette(&path).unwrap();
        let mapped = software_center::palette::make_theme(&tokens);
        let parse = |value: &str| {
            let rgb = u32::from_str_radix(&value[1..], 16).unwrap();
            Color::Rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
        };
        let bg = parse(&mapped["background"]);
        let fg = parse(&mapped["foreground"]);
        let primary = parse(&mapped["primary"]);
        let accent = parse(&mapped["accent"]);
        let mut terminal = Terminal::new(TestBackend::new(137, 43)).unwrap();
        terminal.draw(|f| ui::draw(f, &App::default(), fg, bg, accent, primary)).unwrap();
        let buffer = terminal.backend().buffer();
        assert_eq!(buffer[(0, 0)].bg, bg);
        assert_eq!(buffer[(0, 0)].fg, primary);
        assert_eq!(mapped["background"], tokens["AVALONOS_BG"]);
        assert_eq!(mapped["primary"], tokens["AVALONOS_NEON"]);
    }

    #[test]
    fn palette_colors_reach_frame() {
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
        let bg = Color::Rgb(10, 22, 40);
        let neon = Color::Rgb(57, 255, 20);
        terminal.draw(|f| ui::draw(f, &App::default(), Color::White, bg, Color::Magenta, neon)).unwrap();
        let buffer = terminal.backend().buffer();
        assert_eq!(buffer[(0, 0)].bg, bg);
        assert_eq!(buffer[(0, 0)].fg, neon);
    }
}

#[cfg(test)]
mod worker_call_parity {
    use super::*;
    use ratatui::{backend::TestBackend, style::Color};
    use software_center::fake::FakeBackend;

    fn wait(worker: &Worker, app: &mut App, done: impl Fn(&Reply) -> bool) {
        loop {
            let reply = worker.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            let finished = done(&reply);
            apply_reply(app, reply, &None);
            if finished { break; }
        }
    }
    fn paint(app: &App) {
        let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
        terminal.draw(|f| ui::draw(f, app, Color::White, Color::Black, Color::Magenta, Color::Green)).unwrap();
    }
    #[test]
    fn preview_calls_cancel_commit_thread_and_close_match_pilot() {
        let main_thread = thread::current().id();
        let (mut worker, trace) = ui::worker::test_support::start(FakeBackend::new());
        let mut app = App { loading: true, ..App::default() };
        worker.sender.send(Command::Load).unwrap();
        wait(&worker, &mut app, |r| matches!(r, Reply::Loaded(_)));
        paint(&app);
        let info_key = app.rpm[0].key.clone();
        let effect = app.event(Event::Info);
        dispatch(effect, &mut app, &worker);
        wait(&worker, &mut app, |r| matches!(r, Reply::Info(_)));
        paint(&app);
        app.event(Event::Cancel);
        let effect = app.event(Event::Security);
        assert_eq!(effect, Effect::None);
        let keys: Vec<_> = app.selected.iter().cloned().collect();
        let effect = app.event(Event::Update);
        dispatch(effect, &mut app, &worker);
        assert_eq!(app.event(Event::Update), Effect::None);
        wait(&worker, &mut app, |r| matches!(r, Reply::Preview(_)));
        paint(&app);
        let effect = app.event(Event::Cancel);
        dispatch(effect, &mut app, &worker);
        wait(&worker, &mut app, |r| matches!(r, Reply::Finished(_)));
        assert_eq!(app.rpm.len(), 5);
        let effect = app.event(Event::Update);
        dispatch(effect, &mut app, &worker);
        wait(&worker, &mut app, |r| matches!(r, Reply::Preview(_)));
        app.event(Event::Tab);
        let effect = app.event(Event::Accept);
        dispatch(effect, &mut app, &worker);
        wait(&worker, &mut app, |r| matches!(r, Reply::Finished(_)));
        paint(&app);
        let effect = app.event(Event::Full);
        dispatch(effect, &mut app, &worker);
        paint(&app);
        app.event(Event::Cancel);
        let effect = app.event(Event::Full);
        dispatch(effect, &mut app, &worker);
        app.event(Event::Tab);
        let effect = app.event(Event::Accept);
        dispatch(effect, &mut app, &worker);
        wait(&worker, &mut app, |r| matches!(r, Reply::Preview(_)));
        let effect = app.event(Event::Cancel);
        dispatch(effect, &mut app, &worker);
        wait(&worker, &mut app, |r| matches!(r, Reply::Finished(_)));
        app.event(Event::Tab);
        let flatpak_key = app.flatpak[0].key.clone();
        app.event(Event::Space);
        let effect = app.event(Event::Update);
        dispatch(effect, &mut app, &worker);
        wait(&worker, &mut app, |r| matches!(r, Reply::Finished(_)));
        paint(&app);
        worker.close();
        let trace = trace.lock().unwrap();
        assert!(trace.closed);
        assert!(trace.calls.iter().all(|(_, _, id)| id != &main_thread));
        let calls: Vec<_> = trace.calls.iter().map(|(name, args, _)| (name.as_str(), args.clone())).collect();
        assert_eq!(calls.iter().filter(|(name, _)| *name == "preview_update").count(), 2);
        assert!(calls.contains(&("preview_update", keys)));
        assert!(calls.contains(&("package_info", vec![info_key])));
        assert!(calls.contains(&("flatpak_update", vec![flatpak_key])));
        assert_eq!(calls.iter().filter(|(name, _)| *name == "preview_full_update").count(), 1);
        assert_eq!(calls.iter().filter(|(name, _)| *name == "cancel_preview").count(), 2);
        assert_eq!(calls.iter().filter(|(name, _)| *name == "commit_preview").count(), 1);
        assert!(!calls.iter().any(|(name, _)| *name == "update_packages" || *name == "full_system_update"));
    }
}

#[cfg(test)]
mod restart_notification_parity {
    use super::*;
    use ratatui::{backend::TestBackend, style::Color};
    use std::sync::{Arc, Mutex};
    use software_center::{backend::RestartStatus, fake::FakeBackend};

    #[test]
    fn successful_rpm_transaction_notifies_and_renders_restart_banner() {
        let notices = Arc::new(Mutex::new(Vec::<RestartStatus>::new()));
        let sink = Arc::clone(&notices);
        let (mut worker, _) = ui::worker::test_support::start_with_notifier(
            FakeBackend::new(),
            Box::new(move |status| sink.lock().unwrap().push(status.clone())),
        );
        let mut app = App { loading: true, ..App::default() };
        worker.sender.send(Command::Load).unwrap();
        loop {
            let reply = worker.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            let done = matches!(reply, Reply::Loaded(_));
            apply_reply(&mut app, reply, &None);
            if done { break; }
        }
        assert!(notices.lock().unwrap().is_empty());
        let effect = app.event(Event::Space);
        dispatch(effect, &mut app, &worker);
        let effect = app.event(Event::Update);
        dispatch(effect, &mut app, &worker);
        loop {
            let reply = worker.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            let done = matches!(reply, Reply::Preview(_));
            apply_reply(&mut app, reply, &None);
            if done { break; }
        }
        app.event(Event::Tab);
        let effect = app.event(Event::Accept);
        dispatch(effect, &mut app, &worker);
        loop {
            let reply = worker.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            let done = matches!(reply, Reply::Finished(_));
            apply_reply(&mut app, reply, &None);
            if done { break; }
        }
        let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
        terminal.draw(|f| ui::draw(f, &app, Color::White, Color::Black, Color::Magenta, Color::Green)).unwrap();
        let b = terminal.backend().buffer();
        let text = (0..b.area.height).map(|y| (0..b.area.width).map(|x| b[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n");
        assert!(text.contains("Restart required: kernel-core"));
        assert!(text.contains("never restarts automatically"));
        let recorded = notices.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].reasons, vec!["kernel-core"]);
        drop(recorded);
        worker.close();
    }
}

#[cfg(all(test, any(feature = "test-hooks", avalonos_test_hooks)))]
mod helper_backend_e2e {
    use super::*;
    use std::sync::Mutex;
    use ratatui::{backend::TestBackend, style::Color};
    use serde_json::json;
    use software_center::{
        fake::FakeFlatpakBackend,
        helper_backend::HelperBackend,
        helper_client::{ClientError, HelperOutcome, Wrapper},
    };

    fn render(app: &App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(137, 43)).unwrap();
        terminal.draw(|f| ui::draw(f, app, Color::White, Color::Black, Color::Magenta, Color::Green)).unwrap();
        let b = terminal.backend().buffer();
        (0..b.area.height)
            .map(|y| (0..b.area.width).map(|x| b[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn drain(worker: &Worker, app: &mut App, theme_warning: &Option<String>, done: impl Fn(&Reply) -> bool) {
        loop {
            let reply = worker.receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            let finished = done(&reply);
            apply_reply(app, reply, theme_warning);
            if finished { break; }
        }
    }

    #[test]
    fn helper_backend_repo_failed_locks_unknown_and_never_renders_zero() {
        let failure = HelperOutcome {
            progress: vec![],
            success: false,
            result: json!({
                "type": "result",
                "ok": false,
                "code": "repo-failed",
                "detail": "repository \"avalonos\" metadata or signature check failed"
            }),
        };
        let queue = Mutex::new(vec![Ok(failure)].into_iter());
        let backend = HelperBackend::with_runner(move |_: Wrapper, _: &str, _: &serde_json::Value| {
            queue.lock().unwrap().next().unwrap_or(Err(ClientError::NoResponse))
        });
        let mut worker = Worker::with_backend(Box::new(backend), Box::new(FakeFlatpakBackend::new()));
        let mut app = App::default();
        app.replace_rpm(vec![ui::Row { key: "stale.x86_64".into(), cells: vec!["stale".into()], security: false }]);
        app.selected.insert("stale.x86_64".into());
        app.loading = true;

        let warning = Some("theme warning".into());
        worker.sender.send(Command::Load).unwrap();
        drain(&worker, &mut app, &warning, |r| matches!(r, Reply::Loaded(_)));

        assert!(!app.loading);
        assert_eq!(app.query, ui::Query::Unknown);
        assert!(matches!(&app.rpm_state, ui::RpmState::Failed(msg) if msg.contains("avalonos")));
        assert!(app.rpm.is_empty());
        assert!(app.selected.is_empty());
        assert!(app.status.contains("avalonos"));
        assert!(!app.status.contains("theme warning"));
        assert!(!app.status.contains("Updates loaded."));

        let text = render(&app);
        assert!(text.contains("update state unknown"));
        assert!(text.contains("avalonos"));
        assert!(!text.contains("0 updates"));
        assert_eq!(app.event(Event::Full), Effect::None);
        worker.close();
    }

    #[test]
    fn helper_backend_auth_cancel_preserves_loaded_rows_across_info_preview_and_commit() {
        let ok = |detail| Ok(HelperOutcome { progress: vec![], success: true, result: json!({"type": "result", "ok": true, "code": "ok", "detail": detail}) });
        let list = json!({"count": 1, "packages": [{"name": "pkg", "arch": "x86_64", "installed_evr": "1", "available_evr": "2", "repo": "avalonos", "action": "upgrade", "summary": "test", "download_size": 1, "advisories": []}], "advisory_error": ""});
        let plan = json!({"keys": ["pkg.x86_64"], "items": [{"object_type": "Package", "action": "Upgrade", "name": "pkg", "evr": "2", "arch": "x86_64"}], "problems": [], "plan_id": "a".repeat(64)});
        let queue = Mutex::new(vec![
            ok(list),
            Err(ClientError::AuthCancelled),
            Err(ClientError::AuthCancelled),
            Err(ClientError::AuthFailed),
            ok(plan),
            Err(ClientError::AuthCancelled),
        ].into_iter());
        let backend = HelperBackend::with_runner(move |_: Wrapper, _: &str, _: &serde_json::Value| {
            queue.lock().unwrap().next().unwrap_or(Err(ClientError::NoResponse))
        });
        let mut worker = Worker::with_backend(Box::new(backend), Box::new(FakeFlatpakBackend::new()));
        let mut app = App { loading: true, ..App::default() };

        worker.sender.send(Command::Load).unwrap();
        drain(&worker, &mut app, &None, |r| matches!(r, Reply::Loaded(_)));
        assert_eq!(app.query, ui::Query::Ready);
        assert_eq!(app.rpm_state, ui::RpmState::Loaded);
        assert_eq!(app.rpm.len(), 1);

        let effect = app.event(Event::Space);
        assert!(!dispatch(effect, &mut app, &worker));
        assert_eq!(app.selected.len(), 1);

        let effect = app.event(Event::Info);
        assert!(!dispatch(effect, &mut app, &worker));
        drain(&worker, &mut app, &None, |r| matches!(r, Reply::Info(_)));
        assert_eq!(app.query, ui::Query::Ready);
        assert_eq!(app.rpm_state, ui::RpmState::Loaded);
        assert_eq!(app.rpm.len(), 1);
        assert_eq!(app.selected.len(), 1);
        assert!(matches!(&app.screen, Screen::Info(body) if body.contains("Authentication was cancelled.")));
        app.event(Event::Cancel);

        let effect = app.event(Event::Update);
        assert!(!dispatch(effect, &mut app, &worker));
        drain(&worker, &mut app, &None, |r| matches!(r, Reply::Finished(_)));
        assert!(!app.busy);
        assert_eq!(app.query, ui::Query::Ready);
        assert_eq!(app.rpm_state, ui::RpmState::Loaded);
        assert_eq!(app.rpm.len(), 1);
        assert_eq!(app.selected.len(), 1);
        assert!(app.status.contains("Authentication was cancelled."));

        app.event(Event::Full);
        app.event(Event::Tab);
        let effect = app.event(Event::Accept);
        assert!(!dispatch(effect, &mut app, &worker));
        drain(&worker, &mut app, &None, |r| matches!(r, Reply::Finished(_)));
        assert!(!app.busy);
        assert_eq!(app.query, ui::Query::Ready);
        assert_eq!(app.rpm_state, ui::RpmState::Loaded);
        assert_eq!(app.rpm.len(), 1);
        assert_eq!(app.selected.len(), 1);
        assert!(app.status.contains("Authentication failed."));

        let effect = app.event(Event::Update);
        assert!(!dispatch(effect, &mut app, &worker));
        drain(&worker, &mut app, &None, |r| matches!(r, Reply::Preview(_)));
        app.event(Event::Tab);
        let effect = app.event(Event::Accept);
        assert!(!dispatch(effect, &mut app, &worker));
        drain(&worker, &mut app, &None, |r| matches!(r, Reply::Finished(_)));
        assert!(!app.busy);
        assert_eq!(app.query, ui::Query::Ready);
        assert_eq!(app.rpm_state, ui::RpmState::Loaded);
        assert_eq!(app.rpm.len(), 1);
        assert_eq!(app.selected.len(), 1);
        assert!(app.status.contains("Authentication was cancelled."));
        worker.close();
    }
}
