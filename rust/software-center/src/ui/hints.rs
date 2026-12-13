//! Key hints shared by the primary views and dialogs.
pub const BROWSE: &str = "Left/Right or Tab switch tabs  Up/Down select  / search  Enter open  m more  ? help  q quit";
pub const SEARCH: &str = BROWSE;
pub const INSTALLED: &str = "Left/Right or Tab switch tabs  Up/Down select  / search  Enter open  d docs  r remove  m more  ? help  q quit";
pub const CATEGORIES: &str = BROWSE;
pub const UPDATES: &str = "Left/Right or Tab switch tabs  Up/Down select  / search  Enter open  u update  U Update all  m more  ? help  q quit";
pub const SOURCES: &str = "Left/Right or Tab switch tabs  Up/Down select  a add  e edit  o on/off  r remove  Enter details  m more  ? help  q quit";
pub const REVIEW: &str = "Enter activate highlighted  Tab switch buttons  Esc cancel  ? help  q quit";
pub const PROGRESS: &str = "Esc close this view (the change keeps running)  ? help";
pub const MORE: &str = "Up/Down move  Enter open  Esc close  ? help  q quit";
pub const HELP: &str = "Esc close  q quit";

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn primary_and_dialog_hints() {
        for hint in [BROWSE, SEARCH, INSTALLED, CATEGORIES, UPDATES, SOURCES] {
            assert!(hint.contains("m more"));
            assert!(hint.ends_with("? help  q quit"));
        }
        assert_eq!(REVIEW, "Enter activate highlighted  Tab switch buttons  Esc cancel  ? help  q quit");
        assert_eq!(PROGRESS, "Esc close this view (the change keeps running)  ? help");
    }
}
