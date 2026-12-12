use software_center::{backend::*, palette, restart, sanitize};

#[test]
fn control_and_summary_handling() {
    let controls: String = (0..32).chain(127..160).filter_map(char::from_u32).collect();
    assert_eq!(sanitize::strip_controls(&controls), "\t\n");
    assert_eq!(sanitize::strip_controls("\x1b]52;c;BASE64\x07"), "]52;c;BASE64");
    assert_eq!(sanitize::sanitize_text("\x1b[/x]\x07\n\tcafé\u{80}", false), "\\[/x]  café");
    assert_eq!(sanitize::rpm_summary_text(3, 0, 1, "failed"), "3 updates, advisory data unavailable, 1 selected");
}
#[test]
fn security_and_preview_classification() {
    let mut item = UpdateItem { name: "pkg".into(), arch: "noarch".into(), ..Default::default() };
    item.advisories = vec![Advisory { r#type: SECURITY.into(), severity: "low".into(), ..Default::default() }, Advisory { r#type: SECURITY.into(), severity: "IMPORTANT".into(), ..Default::default() }, Advisory { r#type: BUGFIX.into(), severity: "Critical".into(), ..Default::default() }];
    assert_eq!(item.key(), "pkg.noarch");
    assert!(item.is_security());
    assert_eq!(item.severity(), "IMPORTANT");
    let tx = TransactionItem { object_type: "Package".into(), action: "Install".into(), name: "dep".into(), evr: "1".into(), arch: "x86_64".into() };
    assert_eq!(classify_preview(&[tx], &[], true), (true, vec!["extra install dep-1.x86_64".into()]));
}
#[test]
fn palette_and_restart() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../overlay/usr/share/AvalonOS/palette.env");
    assert_eq!(palette::load_palette(&path).unwrap()["AVALONOS_NEON"], "#39FF14");
    let status = restart::parse_restart(r#"[{"type":"reboot","reboot_required":true,"packages":[{"name":"kernel"},"kernel","glibc"]}]"#, 0);
    assert!(status.reboot_required);
    assert_eq!(status.reasons, ["kernel", "glibc"]);
    assert_eq!(restart::parse_restart("invalid", 2).error, "needs-restarting gave no JSON (rc=2)");
}
