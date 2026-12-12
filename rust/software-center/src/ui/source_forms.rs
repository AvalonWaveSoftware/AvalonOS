//! Input validation for the source form. The helper remains the authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind { Rpm, Flatpak }

#[derive(Default)]
pub struct Form { pub name: String, pub address: String, pub key: String, pub field: usize, pub errors: [String; 3] }

fn https(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("https://") else { return false };
    let host = rest.split('/').next().unwrap_or("");
    !host.is_empty() && !host.contains('@') && !value.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') && value.len() <= 2048
}
impl Form {
    pub fn validate(&mut self, kind: Kind, names: &[String]) -> bool {
        self.errors = Default::default();
        if self.name.trim().is_empty() || self.name.len() > 320 || self.name.chars().count() > 80 || self.name.chars().any(|c| c.is_control() || c == '$' || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')) {
            self.errors[0] = "Enter a valid name.".into();
        } else if names.iter().any(|n| n.eq_ignore_ascii_case(&self.name)) {
            self.errors[0] = "A source with this name already exists. Choose another name.".into();
        }
        if !https(&self.address) { self.errors[1] = "Use an HTTPS address without a user name or password.".into(); }
        if !(kind == Kind::Flatpak && self.key.is_empty() && self.address.ends_with(".flatpakrepo")) && !https(&self.key) {
            self.errors[2] = "Use an HTTPS signing key address.".into();
        }
        self.errors.iter().all(String::is_empty)
    }
    pub fn input(&mut self, c: char) {
        let value = match self.field { 0 => &mut self.name, 1 => &mut self.address, _ => &mut self.key };
        if !c.is_control() && value.len().saturating_add(c.len_utf8()) <= 2048 { value.push(c); }
    }
    pub fn backspace(&mut self) { match self.field { 0 => &mut self.name, 1 => &mut self.address, _ => &mut self.key }.pop(); }
}
