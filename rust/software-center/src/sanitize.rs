//! Terminal control and Rich markup handling.
pub fn strip_controls(value: &str) -> String {
    value.chars().filter(|c| (matches!(*c, '\n' | '\t') || !c.is_control()) && !matches!(*c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')).collect()
}
pub fn escape_markup(value: &str) -> String {
    // Rich escapes an opening bracket; backslashes are otherwise preserved.
    value.replace('[', "\\[")
}
pub fn sanitize_text(value: &str, keep_newlines: bool) -> String {
    let text = strip_controls(value);
    let text = if keep_newlines { text } else { text.replace(['\n', '\t'], " ") };
    escape_markup(&text)
}
pub fn rpm_summary_text(updates: usize, security: usize, selected: usize, advisory_error: &str) -> String {
    if advisory_error.is_empty() { format!("{updates} updates, {security} security, {selected} selected") }
    else { format!("{updates} updates, advisory data unavailable, {selected} selected") }
}

#[cfg(test)]
mod tests {
    use super::strip_controls;

    #[test]
    fn strips_terminal_and_bidirectional_controls() {
        assert_eq!(strip_controls("a\u{1b}b\u{202e}c\u{2066}d\u{2069}e\u{061c}f"), "abcdef");
        assert_eq!(strip_controls("café\nnext\titem"), "café\nnext\titem");
    }
}
