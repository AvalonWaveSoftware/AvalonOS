#[path = "../src/core.rs"]
mod core;

#[test]
fn recognizes_only_menu_executable_arguments() {
    assert!(core::pid_matches(b"python3\0/usr/share/AvalonOS/monitor-menu\0"));
    assert!(core::pid_matches(b"/usr/libexec/avalonos/avalonos-monitor-menu\0"));
    assert!(!core::pid_matches(b"python3\0monitor-menu-test.py\0"));
    assert!(!core::pid_matches(b"editor\0monitor-menu.rs\0"));
}

#[test]
fn output_text_and_choices_match_menu() {
    assert_eq!(core::description("Dell", "U27", Some("ABC"), true), "Dell U27 ABC");
    assert_eq!(core::description("", "", None, false), "off");
    assert_eq!(core::description("", "", None, true), "on");
    assert_eq!(core::choices("1.3", &["auto", "1", "1.25"]), ["1.3", "auto", "1", "1.25"]);
    assert_eq!(core::choices("1", &["auto", "1"]), ["auto", "1"]);
    assert_eq!(core::unique(["a".into(), "a".into(), "b".into()]), ["a", "b"]);
}

#[test]
fn python_four_significant_digit_scale_format() {
    for (value, expected) in [(1.0, "1"), (1.25, "1.25"), (1.23456, "1.235"), (0.00001, "1e-05"), (10000.0, "1e+04"), (0.0001, "0.0001")] {
        assert_eq!(core::scale_text(Some(value)), expected);
    }
    assert_eq!(core::scale_text(None), "auto");
}
