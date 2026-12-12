//! Categories supplied by AppStream and Flathub metadata.
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{Frame, layout::Rect, widgets::{Block, Borders, Paragraph, Wrap}};
use software_center::sanitize;
use super::{Action, TabView};
#[derive(Clone, Debug)]
pub struct Category { pub name: String, pub apps: Vec<String> }
#[derive(Default)]
pub struct CategoriesView { pub categories: Vec<Category>, pub cursor: usize, pub failed_sources: Vec<String>, pub error: Option<String>, pub opened: bool, pub app_cursor: usize }
fn clean(s: &str) -> String { sanitize::sanitize_text(s, false) }
impl TabView for CategoriesView {
    fn title(&self) -> &'static str { "Categories" }
    fn hints(&self) -> &'static str { super::super::hints::CATEGORIES }
    fn render(&self, f: &mut Frame<'_>, area: Rect) {
        let mut lines = Vec::new();
        if self.opened { if let Some(category) = self.categories.get(self.cursor) { lines.push(clean(&category.name)); for (i,app) in category.apps.iter().enumerate() { lines.push(format!("{}{}", if i == self.app_cursor { ">" } else { " " }, clean(app))); } if category.apps.is_empty() { lines.push("No apps in this category.".into()); } } }
        else { lines.push("Category                              Apps".into()); for (i,category) in self.categories.iter().enumerate() { lines.push(format!("{}{}  {}", if i == self.cursor { ">" } else { " " }, clean(&category.name), category.apps.len())); } if self.categories.is_empty() && self.error.is_none() && self.failed_sources.is_empty() { lines.push("No categories available.".into()); } lines.push("Enter opens the apps in the selected category.".into()); }
        for source in &self.failed_sources { lines.push(format!("Could not check {}.", clean(source))); } if let Some(e) = &self.error { lines.push(clean(e)); } lines.push(self.hints().into());
        f.render_widget(Paragraph::new(lines.join("\n")).block(Block::default().title("Categories").borders(Borders::ALL)).wrap(Wrap { trim: false }), area);
    }
    fn handle_key(&mut self, key: KeyEvent) -> Action { match key.code {
        KeyCode::Up => if self.opened { self.app_cursor = self.app_cursor.saturating_sub(1); } else { self.cursor = self.cursor.saturating_sub(1); },
        KeyCode::Down => if self.opened { let n = self.categories.get(self.cursor).map_or(0, |c| c.apps.len()); self.app_cursor = self.app_cursor.saturating_add(1).min(n.saturating_sub(1)); } else { self.cursor = self.cursor.saturating_add(1).min(self.categories.len().saturating_sub(1)); },
        KeyCode::Enter if !self.opened && !self.categories.is_empty() => { self.opened = true; self.app_cursor = 0; }, KeyCode::Esc if self.opened => self.opened = false,
        KeyCode::Char('?') => return Action::OpenHelp, KeyCode::Char('m') => return Action::OpenMore, KeyCode::Char('q') => return Action::Quit, _ => {} } Action::None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;
    use ratatui::{backend::TestBackend, Terminal};
    fn render(v: &CategoriesView) -> String { let mut t = Terminal::new(TestBackend::new(100, 20)).unwrap(); t.draw(|f| v.render(f, f.area())).unwrap(); let b = t.backend().buffer(); (0..b.area.height).map(|y| (0..b.area.width).map(|x| b[(x,y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n") }
    #[test] fn render_and_open() { let mut v = CategoriesView::default(); assert!(render(&v).contains("No categories available.")); v.categories.push(Category { name: "Creativity".into(), apps: vec!["Paint".into()] }); v.failed_sources.push("Flathub".into()); v.error = Some("Error\u{1b}".into()); let s = render(&v); for text in ["Creativity", "Could not check Flathub.", "Error"] { assert!(s.contains(text)); } assert!(!s.contains('\u{1b}')); v.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)); assert!(render(&v).contains("Paint")); v.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)); assert!(!v.opened); }
    #[test] fn drill_down_navigation_and_empty_category() {
        let mut v = CategoriesView::default();
        v.categories = vec![Category { name: "Office".into(), apps: vec!["Notes".into(), "Calendar".into()] }, Category { name: "Empty".into(), apps: vec![] }];
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
        v.handle_key(key(KeyCode::Enter)); v.handle_key(key(KeyCode::Down));
        assert!(render(&v).contains(">Calendar"));
        v.handle_key(key(KeyCode::Esc)); v.handle_key(key(KeyCode::Down)); v.handle_key(key(KeyCode::Enter));
        assert!(render(&v).contains("No apps in this category."));
        assert_eq!(v.handle_key(key(KeyCode::Char('?'))), Action::OpenHelp);
    }

}
