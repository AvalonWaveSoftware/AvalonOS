//! Display helpers for boot recovery. Inventory discovery and authorization must
//! be performed by the caller before these values can be accepted.
use boot_integrity::Entry;

/// Remove terminal controls and Unicode bidirectional formatting characters.
pub fn display_safe(value: &str) -> String {
    value.chars().filter(|c| {
        !c.is_control() && !matches!(*c, '\u{061c}' | '\u{200e}' | '\u{200f}' |
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{206f}')
    }).collect()
}

fn describe(entry: Option<&Entry>) -> String {
    match entry {
        Some(entry) => format!("{} ({} bytes)", display_safe(&entry.digest).chars().take(12).collect::<String>(), entry.size),
        None => "missing".to_owned(),
    }
}

/// Format a single changed path for direct terminal output, with no pager.
pub fn format_diff(path: &str, old: Option<&Entry>, new: Option<&Entry>, owner: &str) -> String {
    format!("{} [FAIL] old: {}; new: {}; rpm: {}", display_safe(path),
        describe(old), describe(new), display_safe(owner))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_terminal_and_bidi_controls() {
        assert_eq!(display_safe("a\x1b[31m\u{202e}b\u{2066}c\n"), "a[31mbc");
    }

    #[test]
    fn formats_changes_and_missing_files_safely() {
        let old = Entry { digest: "a".repeat(64), size: 42 };
        let new = Entry { digest: "b".repeat(64), size: 99 };
        assert_eq!(format_diff("/boot/x\u{202e}", Some(&old), Some(&new), "pkg\x1b"),
            "/boot/x [FAIL] old: aaaaaaaaaaaa (42 bytes); new: bbbbbbbbbbbb (99 bytes); rpm: pkg");
        assert!(format_diff("/boot/x", Some(&old), None, "unknown").contains("new: missing"));
    }
}
