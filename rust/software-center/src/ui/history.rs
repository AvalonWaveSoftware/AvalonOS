//! User-visible history, separate from the privileged audit log.
use std::{fs::OpenOptions, io::{self, Read}, os::unix::fs::{MetadataExt, OpenOptionsExt}, path::{Path, PathBuf}};
use nix::libc;
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use serde::{Deserialize, Serialize};
use super::{Action, TabView};

const LIMIT: u64 = 1024 * 1024;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry { pub summary: String, pub result: String, pub verb: String, pub history_id: Option<String> }
#[derive(Default)]
pub struct History { entries: Vec<Entry>, selected: usize, message: String }
fn clean(s: &str) -> String { crate::sanitize::strip_controls(s).replace(['\n', '\t'], " ") }
fn read(path: &Path) -> io::Result<Vec<Entry>> {
    let file = match OpenOptions::new().read(true).custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC).open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()), result => result?,
    };
    let m = file.metadata()?;
    if !m.is_file() || m.nlink() != 1 || m.len() > LIMIT { return Err(io::Error::new(io::ErrorKind::InvalidData, "unsafe history")); }
    let mut data = String::new(); file.take(LIMIT + 1).read_to_string(&mut data)?;
    if data.len() as u64 > LIMIT { return Err(io::Error::new(io::ErrorKind::InvalidData, "history too large")); }
    data.lines().map(|line| serde_json::from_str(line).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid history"))).collect()
}
fn state_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from).filter(|p| p.is_absolute()).or_else(|| std::env::var_os("HOME").map(PathBuf::from).filter(|p| p.is_absolute()).map(|p| p.join(".local/state")))?;
    Some(base.join("avalonos-software-center/history.jsonl"))
}
impl History {
    pub fn load(&mut self) {
        self.selected = 0;
        match state_path().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no state directory")).and_then(|path| read(&path)) {
            Ok(entries) => { self.entries = entries; self.message.clear(); }
            Err(_) => { self.entries.clear(); self.message = "Could not read history.".into(); }
        }
    }
}
impl TabView for History {
    fn title(&self) -> &'static str { "History" }
    fn render(&self, f: &mut Frame<'_>, area: Rect) {
        let mut lines = vec!["Change                         Result".to_string()];
        if self.entries.is_empty() && self.message.is_empty() { lines.push("No changes yet.".into()); }
        for (i, entry) in self.entries.iter().rev().enumerate() { lines.push(format!("{}{}  {}", if i == self.selected { ">" } else { " " }, clean(&entry.summary), clean(&entry.result))); }
        if let Some(last) = self.entries.last() { lines.push(format!("Last change: {}", clean(&last.summary))); lines.push("Undo unavailable: this change can't be safely reversed.".into()); }
        if !self.message.is_empty() { lines.push(self.message.clone()); }
        lines.push("Up/Down move  Esc back  ? help  q quit".into());
        f.render_widget(Paragraph::new(lines.join("\n")).block(Block::default().title("History").borders(Borders::ALL)).wrap(Wrap { trim: false }), area);
    }
    fn handle_key(&mut self, key: KeyEvent) -> Action {
        match key.code { KeyCode::Up => self.selected = self.selected.saturating_sub(1), KeyCode::Down => self.selected = self.selected.saturating_add(1).min(self.entries.len().saturating_sub(1)), KeyCode::Esc => return Action::Close, KeyCode::Char('?') => return Action::OpenHelp, KeyCode::Char('q') => return Action::Quit, _ => {} } Action::None
    }
    fn hints(&self) -> &'static str { "Up/Down move  Esc back  ? help  q quit" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};
    #[test]
    fn renders_history_and_empty_state() {
        let mut view = History::default();
        let mut terminal = Terminal::new(TestBackend::new(90, 12)).unwrap();
        terminal.draw(|f| { let area = f.area(); view.render(f, area); }).unwrap();
        let output = |terminal: &Terminal<TestBackend>| {
            let buffer = terminal.backend().buffer();
            (0..buffer.area.height).map(|y| (0..buffer.area.width).map(|x| buffer[(x,y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n")
        };
        assert!(output(&terminal).contains("No changes yet."));
        view.entries.push(Entry { summary: "Updated app".into(), result: "Complete".into(), verb: "update".into(), history_id: Some("1".into()) });
        terminal.draw(|f| { let area = f.area(); view.render(f, area); }).unwrap();
        assert!(output(&terminal).contains("Updated app"));
    }
}
