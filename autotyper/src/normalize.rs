//! Clipboard text normalization before typing (0.3.1).
//!
//! The typist types US-layout ASCII. Text copied from a browser often carries
//! CRLF line ends, a trailing newline, no-break spaces and typographic quotes;
//! those are mapped so the typed text matches what the user sees:
//! - CRLF and a lone CR become LF; interior LF presses Enter.
//! - ALL trailing line ends are dropped: a trailing newline never presses Enter
//!   (pasting a command into a terminal must not run it).
//! - Tab stays Tab.
//! - No-break/figure/narrow spaces become a space; single and double
//!   typographic quotes and primes become ' and "; en/em dash and minus become
//!   -; the ellipsis becomes "...".
//! - Any other control character or non-ASCII character is skipped (counted,
//!   never logged).
use zeroize::Zeroizing;

/// Result: the bytes to type (ASCII only) and whether anything was skipped.
pub fn normalize(input: &[u8]) -> (Zeroizing<Vec<u8>>, bool) {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len()));
    let mut skipped = false;
    let text = String::from_utf8_lossy(input);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(b'\n');
            }
            '\n' | '\t' => out.push(c as u8),
            ' '..='~' => out.push(c as u8),
            '\u{00A0}' | '\u{2007}' | '\u{202F}' => out.push(b' '),
            '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{2032}' => out.push(b'\''),
            '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{2033}' => out.push(b'"'),
            '\u{2013}' | '\u{2014}' | '\u{2212}' => out.push(b'-'),
            '\u{2026}' => out.extend_from_slice(b"..."),
            _ => skipped = true,
        }
    }
    // A lossy decode leaves its String; wipe it too.
    if let std::borrow::Cow::Owned(s) = text {
        let _ = Zeroizing::new(s.into_bytes());
    }
    while out.last() == Some(&b'\n') {
        out.pop();
    }
    (out, skipped)
}

#[cfg(test)]
mod tests {
    use super::normalize;
    fn n(s: &str) -> (String, bool) {
        let (v, k) = normalize(s.as_bytes());
        (String::from_utf8(v.to_vec()).unwrap(), k)
    }
    #[test]
    fn line_ends_and_trailing_newline() {
        assert_eq!(n("a\r\nb\rc\n").0, "a\nb\nc");
        assert_eq!(n("ls -la\n").0, "ls -la");
        assert_eq!(n("x\r\n\r\n\n").0, "x");
        assert_eq!(n("\n\n").0, "");
        assert_eq!(n("a\n\nb").0, "a\n\nb");
        assert_eq!(n("\ta\tb").0, "\ta\tb");
    }
    #[test]
    fn browser_punctuation() {
        assert_eq!(n("it\u{2019}s \u{201C}ok\u{201D}\u{00A0}\u{2013} done\u{2026}"), ("it's \"ok\" - done...".to_owned(), false));
        assert_eq!(n("a\u{202F}b\u{2007}c\u{2212}d\u{2014}e\u{2018}f\u{201A}g\u{201E}h\u{2032}\u{2033}"), ("a b c-d-e'f'g\"h'\"".to_owned(), false));
    }
    #[test]
    fn skips_other_non_ascii_and_controls() {
        assert_eq!(n("caf\u{e9} \u{1F600}x\u{7}\u{1b}[0m"), ("caf x[0m".to_owned(), true));
        assert_eq!(normalize(&[b'a', 0xff, b'b']).0.as_slice(), b"ab");
    }
    #[test]
    fn all_printable_ascii_unchanged() {
        let s: String = (0x20u8..=0x7e).map(char::from).collect();
        assert_eq!(n(&s), (s.clone(), false));
    }
}
