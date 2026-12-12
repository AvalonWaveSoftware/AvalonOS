//! Review before invoking the privileged install wrapper.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use software_center::helper_client::{self, Wrapper};
use super::{Action, tab_browse::{AppEntry, Kind, clean}};

pub struct Review { pub entry: AppEntry, pub with_docs: bool, pub install_focused: bool, pub message: Option<String> }
impl Review {
    pub fn new(entry: AppEntry, with_docs: bool) -> Self { let with_docs = with_docs && entry.kind == Kind::Rpm && entry.docs_available; Self { entry, with_docs, install_focused: false, message: None } }
    pub fn render(&self, f: &mut Frame<'_>, area: Rect) {
        let e = &self.entry;
        let mut text = format!("Install: {} {} from {}\nAlso install: {} required components{}\nDownload: {}        Additional space: {}\nYour files will be kept.\nRequires an administrator\nRPM: {}    Flatpak: {}\n\n{}[Cancel]  {}[Install]\n{}", clean(&e.name), clean(&e.version), clean(&e.source), e.components.len(), if self.with_docs { "; documentation" } else { "" }, clean(&e.download), clean(&e.disk), usize::from(e.kind == Kind::Rpm), usize::from(e.kind == Kind::Flatpak), if self.install_focused { " " } else { ">" }, if self.install_focused { ">" } else { " " }, super::super::hints::REVIEW);
        if let Some(message) = &self.message { text.push_str(&format!("\n{}", clean(message))); }
        f.render_widget(Paragraph::new(text).block(Block::default().title("Review installation").borders(Borders::ALL)).wrap(Wrap { trim: false }), area);
    }
    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        match key.code {
            KeyCode::Esc => return Action::Close,
            KeyCode::Char('?') => return Action::OpenHelp,
            KeyCode::Char('q') => return Action::Quit,
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Left | KeyCode::Right => self.install_focused = !self.install_focused,
            KeyCode::Enter if !self.install_focused => return Action::Close,
            KeyCode::Enter if self.message.is_none() => {
                let request = serde_json::json!({"names": [self.entry.id], "kind": self.entry.kind.request(), "with_docs": self.with_docs});
                self.message = Some(match helper_client::call(Wrapper::Apps, "install", &request) {
                    Ok(outcome) if outcome.success => "Installation completed.".into(),
                    Ok(_) => "Installation failed. No successful result was returned.".into(),
                    Err(error) => format!("Installation failed: {error}"),
                });
            },
            _ => {}
        }
        Action::None
    }
}
