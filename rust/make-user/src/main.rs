//! First-boot account and boot-password setup.

mod operations;
mod quality;

use std::env;
use std::io::{self, IsTerminal, Write};
use std::os::unix::process::CommandExt;
use std::time::Duration;

use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use make_user::{Field, Form};
use ratatui::{
    Terminal,
    backend::CrosstermBackend,
    layout::Rect,
    style::{Color, Modifier, Style},
    symbols::border,
    widgets::{Block, Borders, Paragraph},
};

const FIELDS: [Field; 7] = [
    Field::Username,
    Field::Password,
    Field::Confirm,
    Field::Root,
    Field::RootConfirm,
    Field::Grub,
    Field::GrubConfirm,
];

/// Restore both terminal modes when the UI returns or unwinds.
struct Screen;

impl Screen {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        if let Err(error) = execute!(io::stdout(), EnterAlternateScreen) {
            let _ = execute!(io::stdout(), LeaveAlternateScreen);
            let _ = disable_raw_mode();
            return Err(error);
        }
        Ok(Self)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

/// Draw only masked password values; no secret bytes enter a terminal widget.
fn draw_form(frame: &mut ratatui::Frame<'_>, form: &Form, resume: bool, error: &str) {
    let area = frame.area();
    let green = Style::default().fg(Color::Green).add_modifier(Modifier::BOLD);
    let cyan = Style::default().fg(Color::Cyan);
    let focus = Style::default()
        .fg(Color::Black)
        .bg(Color::Green)
        .add_modifier(Modifier::BOLD);
    let width = area.width.saturating_sub(2).min(72);
    let height = area.height.saturating_sub(2).min(21);
    let x = area.width.saturating_sub(width) / 2;
    let y = area.height.saturating_sub(height) / 2;
    frame.render_widget(
        Paragraph::new(" AVALONOS ").style(focus).centered(),
        Rect::new(0, 0, area.width, area.height.min(1)),
    );
    let ascii_border = border::Set {
        top_left: "+",
        top_right: "+",
        bottom_left: "+",
        bottom_right: "+",
        vertical_left: "|",
        vertical_right: "|",
        horizontal_top: "-",
        horizontal_bottom: "-",
    };
    frame.render_widget(
        Block::default()
            .title(" create your user ")
            .borders(Borders::ALL)
            .border_set(ascii_border)
            .border_style(green),
        Rect::new(x, y, width, height),
    );
    for (index, field) in FIELDS.iter().enumerate() {
        let row = y.saturating_add(1 + index as u16 * 2);
        if row.saturating_add(1) >= y.saturating_add(height) || width < 6 {
            continue;
        }
        let label = match field {
            Field::Root => "root password (leave empty to keep root locked)",
            Field::Grub => "GRUB password (required)",
            _ => field.label(),
        };
        let selected = form.field() == *field;
        frame.render_widget(
            Paragraph::new(label).style(if selected { green } else { cyan }),
            Rect::new(x + 2, row, width - 4, 1),
        );
        let shown = if resume && index < 3 {
            "already created".to_owned()
        } else if index == 0 {
            String::from_utf8_lossy(form.value(*field)).into_owned()
        } else {
            "*".repeat(form.value(*field).len())
        };
        frame.render_widget(
            Paragraph::new(shown).style(if selected {
                focus
            } else {
                Style::default().fg(Color::White)
            }),
            Rect::new(x + 2, row + 1, width - 4, 1),
        );
    }
    if width >= 6 {
        if let Some(index) = FIELDS.iter().position(|field| *field == form.field()) {
            let row = y.saturating_add(2 + index as u16 * 2);
            if row < y.saturating_add(height).saturating_sub(1) && row < area.height {
                let offset = (form.value(form.field()).len() as u16).min(width.saturating_sub(5));
                frame.set_cursor_position((x + 2 + offset, row));
            }
        }
    }
    if area.height >= 2 {
        frame.render_widget(
            Paragraph::new(error).style(Style::default().fg(Color::Magenta)).centered(),
            Rect::new(0, area.height - 2, area.width, 1),
        );
    }
    if area.height >= 1 {
        frame.render_widget(
            Paragraph::new("tab / arrows - enter to continue").style(cyan).centered(),
            Rect::new(0, area.height - 1, area.width, 1),
        );
    }
}

/// Run the form until setup succeeds or a bounded input/transaction error occurs.
fn ui(resume: bool, root_should_lock: &mut Option<bool>) -> i32 {
    let _screen = match Screen::enter() {
        Ok(screen) => screen,
        Err(_) => {
            eprintln!("avalonos-make-user: need a real TTY");
            return 1;
        }
    };
    let mut terminal = match Terminal::new(CrosstermBackend::new(io::stdout())) {
        Ok(terminal) => terminal,
        Err(_) => return 1,
    };
    let mut form = Form::new(resume);
    let mut error = String::new();
    let mut errors = 0;
    // Exercise transient read errors only when the explicit test hook is set.
    let mut injected_errors = if operations::hooks() {
        env::var("AVALONOS_TEST_READ_ERRORS")
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(0)
    } else {
        0
    };
    loop {
        if terminal.draw(|frame| draw_form(frame, &form, resume, &error)).is_err() {
            return 1;
        }
        let read = if operations::hooks()
            && (env::var("AVALONOS_TEST_READ_ERROR").as_deref() == Ok("1") || injected_errors > 0)
        {
            injected_errors = injected_errors.saturating_sub(1);
            Err(io::Error::other("test read error"))
        } else {
            event::read()
        };
        let event = match read {
            Ok(event) => {
                errors = 0;
                event
            }
            Err(_) => {
                errors += 1;
                if errors >= 50 {
                    return 1;
                }
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let Event::Key(key) = event else { continue };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            if let KeyCode::Char(ch @ ('c' | 'd' | 'z' | '\\')) = key.code {
                error = format!("ctrl-{ch} ignored: create your user to continue");
                continue;
            }
        }
        match key.code {
            KeyCode::Tab | KeyCode::Down => {
                form.next();
                error.clear();
            }
            KeyCode::BackTab | KeyCode::Up => {
                form.previous();
                error.clear();
            }
            KeyCode::Backspace => {
                form.backspace();
                error.clear();
            }
            KeyCode::Char(ch) if ch.is_ascii() && !key.modifiers.contains(KeyModifiers::CONTROL) => {
                form.push(ch as u8);
                error.clear();
            }
            KeyCode::Enter if form.field() != Field::GrubConfirm => {
                form.next();
                error.clear();
            }
            KeyCode::Enter => {
                let mut fatal = false;
                let validation = form.validate(
                    |field, password| {
                        let (user, kind) = if field == Field::Root {
                            ("root", "root")
                        } else {
                            ("", "grub")
                        };
                        match quality::check(user, kind, password) {
                            Ok(()) => Ok(()),
                            Err(quality::QualityError::Rejected(message)) => Err(message),
                            Err(quality::QualityError::Fatal) => {
                                fatal = true;
                                Err("password quality policy cannot be checked".into())
                            }
                        }
                    },
                    operations::name_available,
                );
                if let Err((field, message)) = validation {
                    if fatal {
                        return 78;
                    }
                    form.select(field);
                    error = format!("{}: {message}", field.label());
                    continue;
                }
                let Ok(username) = std::str::from_utf8(form.value(Field::Username)) else {
                    return 1;
                };
                if !resume && !operations::create_user(username, form.value(Field::Password)) {
                    error = "could not create user".into();
                    continue;
                }
                if !operations::set_root(form.value(Field::Root)) {
                    return 1;
                }
                if !operations::set_grub(form.value(Field::Grub)) {
                    return 1;
                }
                // Future timezone step belongs here, after the GRUB step.
                *root_should_lock = Some(form.value(Field::Root).is_empty());
                return 0;
            }
            _ => {}
        }
    }
}

/// Recheck root on unwinding and before ordinary exits from first boot.
/// A usable password is preserved; an empty or unknown state is locked.
struct RootSafety {
    armed: bool,
}

impl RootSafety {
    fn verify(&mut self) -> bool {
        let safe = operations::ensure_root_safe();
        if safe {
            self.armed = false;
        }
        safe
    }
}

impl Drop for RootSafety {
    fn drop(&mut self) {
        if self.armed && !operations::ensure_root_safe() {
            eprintln!("avalonos-make-user: cannot verify root password status");
        }
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("avalonos-make-user: unexpected error")));
    if !nix::unistd::geteuid().is_root()
        && !(operations::hooks() && env::var("AVALONOS_TEST_NONROOT").as_deref() == Ok("1"))
    {
        eprintln!("avalonos-make-user: must run as root");
        std::process::exit(1);
    }
    // A shell sets ignored signal dispositions; exec preserves SIG_IGN in children.
    if env::var("AVALONOS_SIGNALS_IGNORED").as_deref() != Ok("1") {
        if let Ok(executable) = env::current_exe() {
            let _ = CommandExt::exec(
                std::process::Command::new("/bin/sh")
                    .arg("-c")
                    .arg("trap '' INT QUIT TSTP; TERM=${TERM:-linux}; export TERM; exec \"$@\"")
                    .arg("avalonos-make-user")
                    .arg(executable)
                    .env("AVALONOS_SIGNALS_IGNORED", "1"),
            );
        }
        let _ = operations::ensure_root_safe();
        eprintln!("avalonos-make-user: could not initialize signals");
        std::process::exit(1);
    }
    let mut root_safety = RootSafety { armed: true };
    if !operations::ensure_root_safe() {
        eprintln!("avalonos-make-user: cannot verify root password status");
        drop(root_safety);
        std::process::exit(1);
    }
    if operations::flag().exists() {
        if !root_safety.verify() {
            eprintln!("avalonos-make-user: cannot verify root password status");
            drop(root_safety);
            std::process::exit(1);
        }
        return;
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        eprintln!("avalonos-make-user: need a real TTY");
        if !root_safety.verify() {
            eprintln!("avalonos-make-user: cannot verify root password status");
        }
        drop(root_safety);
        std::process::exit(1);
    }
    let mut root_should_lock = None;
    let rc = ui(operations::daily_ready(), &mut root_should_lock);
    if !root_safety.verify() {
        eprintln!("avalonos-make-user: cannot verify root password status");
        drop(root_safety);
        std::process::exit(1);
    }
    drop(root_safety);
    if rc == 0 {
        let expected = root_should_lock.unwrap_or(true);
        if root_should_lock.is_none() || !operations::root_matches(expected) {
            // A changed root state must never receive the completion marker.
            if expected {
                let _ = operations::lock_root();
            } else {
                let _ = operations::ensure_root_safe();
            }
            eprintln!("avalonos-make-user: root password state changed during setup");
            std::process::exit(1);
        }
    }
    if rc == 78 {
        eprintln!("avalonos-make-user: password quality policy cannot be checked; repair the installation and restart first-boot setup.");
    }
    if rc == 0 {
        // The completion marker follows the final root safety verification.
        if operations::mark_done().is_err() {
            std::process::exit(1);
        }
        let _ = io::stdout().flush();
        let mut upgrade_safety = RootSafety { armed: true };
        operations::upgrade_and_reboot();
        let safe = upgrade_safety.verify();
        drop(upgrade_safety);
        let expected = root_should_lock.unwrap_or(true);
        if !safe || !operations::root_matches(expected) {
            if expected {
                let _ = operations::lock_root();
            } else {
                let _ = operations::ensure_root_safe();
            }
            // This invocation created the marker; do not leave it behind if
            // post-setup commands changed the verified root state.
            let _ = std::fs::remove_file(operations::flag());
            eprintln!("avalonos-make-user: root password state changed during setup");
            std::process::exit(1);
        }
    }
    std::process::exit(rc);
}
