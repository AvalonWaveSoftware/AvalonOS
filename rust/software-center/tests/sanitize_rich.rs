//! Exercise Rust's escaping through the Rich renderer used by the reference UI.
use std::{io::Write, process::{Command, Stdio}};
use software_center::sanitize;

#[test]
fn reference_markup_round_trips_and_is_literal() {
    for value in ["[/x]", "[bold]x[/bold]", "[link=https://evil]x[/link]", "café"] {
        for escaped in [sanitize::escape_markup(value), sanitize::sanitize_text(value, true)] {
            let mut child = Command::new("python3")
                .args(["-c", "import sys; from rich.text import Text; sys.stdout.write(Text.from_markup(sys.stdin.read()).plain)"])
                .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
            child.stdin.take().unwrap().write_all(escaped.as_bytes()).unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success());
            assert_eq!(String::from_utf8(output.stdout).unwrap(), value);
        }
    }
    assert_eq!(sanitize::strip_controls("[/x]"), "[/x]");
}

#[test]
fn raw_unmatched_closing_markup_is_rejected_by_rich() {
    let status = Command::new("python3").args(["-c", "from rich.text import Text\nfrom rich.errors import MarkupError\ntry:\n Text.from_markup('[/x]')\nexcept MarkupError:\n raise SystemExit(0)\nraise SystemExit(1)\n"]).status().unwrap();
    assert!(status.success());
}
