use std::fs::{File, OpenOptions};
use std::io::{self, Write};

use crossterm::{event::{self, Event, KeyCode, KeyEventKind, KeyModifiers}, execute, terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen}};
use ratatui::{backend::CrosstermBackend, layout::{Constraint, Layout}, style::{Color, Modifier, Style}, widgets::{Block, Borders, Paragraph, Wrap}, Frame, Terminal};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const MAX_PASSWORD: usize = 1024;
const PALETTE: &str = "/usr/share/AvalonOS/palette.env";

#[derive(Deserialize)]
struct Request {
    message: String,
    action_id: String,
    identities: Vec<String>,
}

struct Prompt {
    message: String,
    action_id: String,
    identities: Vec<String>,
    selected: usize,
    password: Zeroizing<String>,
}

fn unsafe_display(c: char) -> bool {
    c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn clean(s: &str) -> String { s.chars().filter(|c| !unsafe_display(*c)).collect() }

impl Prompt {
    fn new(request: Request) -> io::Result<Self> {
        // A username must be displayed exactly as it will be sent to the registrar.
        if request.identities.is_empty() || request.identities.len() > 256 ||
            request.identities.iter().any(|s| s.is_empty() || s.len() > 256 || s.chars().any(unsafe_display)) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid identities"));
        }
        Ok(Self { message: clean(&request.message), action_id: clean(&request.action_id), identities: request.identities, selected: 0, password: Zeroizing::new(String::with_capacity(MAX_PASSWORD * 4)) })
    }
}

#[derive(Clone, Copy)]
struct Theme { bg: Color, surface: Color, border: Color, fg: Color, neon: Color, accent: Color }
impl Theme {
    fn load() -> Self {
        let mut theme = Self { bg: Color::Rgb(10, 22, 40), surface: Color::Rgb(16, 36, 69), border: Color::Rgb(26, 58, 92), fg: Color::Rgb(212, 255, 212), neon: Color::Rgb(57, 255, 20), accent: Color::Rgb(194, 24, 91) };
        let mut data = String::new();
        if File::open(PALETTE).and_then(|file| std::io::Read::read_to_string(&mut std::io::Read::take(file, 65537), &mut data)).is_err() || data.len() > 65536 { return theme; }
        for line in data.lines() {
            let Some((key, value)) = line.trim().split_once('=') else { continue };
            let Some(hex) = value.trim().strip_prefix('#') else { continue };
            if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) { continue; }
            let Ok(rgb) = u32::from_str_radix(hex, 16) else { continue };
            let color = Color::Rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8);
            match key { "AVALONOS_BG" => theme.bg = color, "AVALONOS_BG_ALT" => theme.surface = color, "AVALONOS_BORDER_IDLE" => theme.border = color, "AVALONOS_FG" => theme.fg = color, "AVALONOS_NEON" => theme.neon = color, "AVALONOS_ACCENT" => theme.accent = color, _ => {} }
        }
        theme
    }
}

fn draw(frame: &mut Frame<'_>, prompt: &Prompt, theme: Theme) {
    let area = frame.area();
    let base = Style::default().fg(theme.fg).bg(theme.bg);
    let block = Block::default().title("Authentication required").borders(Borders::ALL)
        .border_style(Style::default().fg(theme.neon)).style(base);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let rows = Layout::vertical([
        Constraint::Min(2), Constraint::Length(2), Constraint::Length(2),
        Constraint::Length(2), Constraint::Length(1), Constraint::Length(1),
    ]).split(inner);
    frame.render_widget(Paragraph::new(prompt.message.as_str()).wrap(Wrap { trim: false }).style(base), rows[0]);
    frame.render_widget(Paragraph::new(format!("Action: {}", prompt.action_id)).wrap(Wrap { trim: false }).style(base), rows[1]);
    let user = if prompt.identities.len() > 1 { format!("User: ‹ {} ›", prompt.identities[prompt.selected]) } else { format!("User: {}", prompt.identities[prompt.selected]) };
    frame.render_widget(Paragraph::new(user).style(Style::default().fg(theme.neon).bg(theme.bg)), rows[2]);
    // Only the count is used for rendering; the password itself never enters a widget.
    let masked = "•".repeat(prompt.password.chars().count());
    frame.render_widget(Paragraph::new(format!("Password: {masked}")).style(Style::default().fg(theme.fg).bg(theme.surface)), rows[3]);
    frame.render_widget(Paragraph::new("Fingerprint: use the password").style(Style::default().fg(theme.accent).bg(theme.bg)), rows[4]);
    frame.render_widget(Paragraph::new("Enter authenticate  Up/Down choose user  Esc cancel").style(Style::default().fg(theme.neon).bg(theme.bg).add_modifier(Modifier::BOLD)), rows[5]);
}

#[derive(Serialize)]
struct Submission<'a> { user: &'a str, password: &'a str }

fn write_response(mut output: impl Write, prompt: Option<&Prompt>) -> io::Result<()> {
    // Both the JSON encoding and its backing buffer contain a secret.
    let mut payload = Zeroizing::new(Vec::with_capacity(polkit_agent::MAX_FRAME));
    match prompt {
        Some(p) => serde_json::to_writer(&mut *payload, &Submission { user: &p.identities[p.selected], password: &p.password }),
        None => serde_json::to_writer(&mut *payload, &serde_json::json!({"cancel": true})),
    }.map_err(io::Error::other)?;
    if payload.len() > polkit_agent::MAX_FRAME { return Err(io::Error::new(io::ErrorKind::InvalidData, "response too large")); }
    let len = u32::try_from(payload.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response too large"))?;
    output.write_all(&len.to_be_bytes())?;
    output.write_all(&payload)?;
    output.flush()
}

struct Screen { terminal: Terminal<CrosstermBackend<File>> }
impl Screen {
    fn open() -> io::Result<Self> {
        let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
        enable_raw_mode()?;
        if let Err(e) = execute!(tty, EnterAlternateScreen) { let _ = disable_raw_mode(); return Err(e); }
        match Terminal::new(CrosstermBackend::new(tty)) {
            Ok(terminal) => Ok(Self { terminal }),
            Err(e) => { if let Ok(mut tty) = OpenOptions::new().write(true).open("/dev/tty") { let _ = execute!(tty, LeaveAlternateScreen); } let _ = disable_raw_mode(); Err(io::Error::other(e)) }
        }
    }
}
impl Drop for Screen {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let request: Request = serde_json::from_slice(&polkit_agent::read_frame(io::stdin().lock())?)?;
    let mut prompt = Prompt::new(request)?;
    let theme = Theme::load();
    let mut screen = Screen::open()?;
    let submit = loop {
        screen.terminal.draw(|frame| draw(frame, &prompt, theme)).map_err(io::Error::other)?;
        if let Event::Key(key) = event::read()? {
            if key.kind == KeyEventKind::Release { continue; }
            match key.code {
                KeyCode::Esc => break false,
                KeyCode::Enter => break true,
                KeyCode::Up => { if prompt.selected > 0 { prompt.selected -= 1; } }
                KeyCode::Down => { if prompt.selected + 1 < prompt.identities.len() { prompt.selected += 1; } }
                KeyCode::Backspace => {
                    if let Some((end, _)) = prompt.password.char_indices().next_back() {
                        let mut next = Zeroizing::new(String::with_capacity(MAX_PASSWORD * 4));
                        next.push_str(&prompt.password[..end]);
                        prompt.password = next;
                    }
                }
                KeyCode::Char(c) if !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER) && !c.is_control() && prompt.password.chars().count() < MAX_PASSWORD => prompt.password.push(c),
                _ => {}
            }
        }
    };
    drop(screen);
    write_response(io::stdout().lock(), if submit { Some(&prompt) } else { None })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn sample() -> Prompt {
        Prompt::new(Request { message: "Authorize\u{1b} now\u{202e}".into(), action_id: "org.example.action".into(), identities: vec!["alice".into(), "bob".into()] }).expect("valid request")
    }
    #[test]
    fn render_masks_secret_and_shows_hints() -> io::Result<()> {
        let mut prompt = sample();
        prompt.password.push_str("test-secret");
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).map_err(io::Error::other)?;
        terminal.draw(|f| draw(f, &prompt, Theme::load())).map_err(io::Error::other)?;
        let buffer = terminal.backend().buffer();
        let display: String = buffer.content().iter().map(|cell| cell.symbol()).collect();
        assert!(display.contains("Enter authenticate  Up/Down choose user  Esc cancel"));
        assert!(display.contains("Fingerprint: use the password"));
        assert!(!display.contains("test-secret"));
        assert!(!prompt.message.contains('\u{1b}'));
        assert!(!prompt.message.contains('\u{202e}'));
        Ok(())
    }
    #[test]
    fn responses_are_framed_json() -> Result<(), Box<dyn std::error::Error>> {
        let mut prompt = sample();
        prompt.selected = 1;
        prompt.password.push_str("quote\"test");
        let mut out = Vec::new();
        write_response(&mut out, Some(&prompt))?;
        let json: serde_json::Value = serde_json::from_slice(&polkit_agent::read_frame(out.as_slice())?)?;
        assert_eq!(json, serde_json::json!({"user":"bob", "password":"quote\"test"}));
        out.clear();
        write_response(&mut out, None)?;
        let json: serde_json::Value = serde_json::from_slice(&polkit_agent::read_frame(out.as_slice())?)?;
        assert_eq!(json, serde_json::json!({"cancel":true}));
        Ok(())
    }
    #[test]
    fn rejects_invalid_identities() {
        let request = Request { message: String::new(), action_id: String::new(), identities: vec!["bad\u{202e}user".into()] };
        assert!(Prompt::new(request).is_err());
    }
}
