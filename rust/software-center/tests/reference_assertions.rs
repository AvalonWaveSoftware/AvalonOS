use software_center::{backend::*, fake::FakeBackend, restart, sanitize};

fn item(action: &str, name: &str, arch: &str) -> TransactionItem {
    TransactionItem { object_type: "Package".into(), action: action.into(), name: name.into(), evr: "1-1".into(), arch: arch.into() }
}
#[test]
fn selected_preview_lists_all_actions_and_reasons() {
    let mut fake = FakeBackend::new();
    fake.preview_items = Some(["Upgrade", "Install", "Replaced", "Obsoleted"].iter().map(|action| item(action, "chosen", "x86_64")).collect());
    let preview = fake.preview_update(&["chosen.x86_64".into()]).unwrap();
    assert_eq!(preview.items.iter().map(|i| i.action.as_str()).collect::<Vec<_>>(), ["Upgrade", "Install", "Replaced", "Obsoleted"]);
    assert!(preview.ok && preview.needs_confirm && !preview.beyond_selection.is_empty());
    fake.preview_items = Some(["Upgrade", "Install", "Replaced"].iter().map(|action| item(action, "chosen", "x86_64")).collect());
    let preview = fake.preview_update(&["chosen.x86_64".into()]).unwrap();
    assert!(preview.ok && !preview.needs_confirm && preview.beyond_selection.is_empty());
    for (action, name) in [("Remove", "chosen"), ("Downgrade", "chosen"), ("Install", "extra"), ("Upgrade", "extra")] {
        fake.preview_items = Some(vec![item(action, name, "x86_64")]);
        let preview = fake.preview_update(&["chosen.x86_64".into()]).unwrap();
        assert!(preview.ok && preview.needs_confirm && !preview.beyond_selection.is_empty());
    }
    fake.preview_items = Some(vec![item("Upgrade", "arbitrary", "x86_64"), item("Replaced", "arbitrary", "x86_64")]);
    assert!(!fake.preview_full_update().unwrap().needs_confirm);
    fake.cancel_preview();
    fake.preview_items = Some(vec![item("Install", "not-an-available-upgrade", "x86_64")]);
    assert!(fake.preview_full_update().unwrap().needs_confirm);
    for arch in ["x86_64", "i686"] {
        let (_, reasons) = classify_preview(&[item("Upgrade", "chosen", "x86_64"), item("Replaced", "old", arch)], &["chosen.x86_64".into()], false);
        assert_eq!(reasons, [format!("obsoleted old-1-1.{arch}")]);
    }
}
#[test]
fn advisory_failure_keeps_the_rows_and_reports_unknown() {
    let mut fake = FakeBackend::new();
    let before = fake.list_updates().unwrap();
    fake.fail_advisories = true;
    let after = fake.list_updates().unwrap();
    assert_eq!(before.iter().map(UpdateItem::key).collect::<Vec<_>>(), after.iter().map(UpdateItem::key).collect::<Vec<_>>());
    assert!(!fake.advisory_error.is_empty());
    let text = sanitize::rpm_summary_text(after.len(), 0, 1, &fake.advisory_error);
    assert_eq!(text, format!("{} updates, advisory data unavailable, 1 selected", after.len()));
    assert!(!text.contains("0 security"));
    assert_eq!(sanitize::rpm_summary_text(3, 2, 1, ""), "3 updates, 2 security, 1 selected");
}
#[test]
fn reference_sanitize_and_restart_examples() {
    assert_eq!(sanitize::strip_controls("openssl-libs café SECURITY"), "openssl-libs café SECURITY");
    assert_eq!(sanitize::strip_controls("\x1b]0;title\x07\x1b[31m"), "]0;title[31m");
    assert_eq!(sanitize::sanitize_text("\x1b[/x]\x07\n\tcafé\u{80}", true), "\\[/x]\n\tcafé");
    for input in ["[/x]", "[bold]x[/bold]", "[link=https://evil]x[/link]", "café"] {
        assert_eq!(sanitize::sanitize_text(input, true), sanitize::escape_markup(input));
    }
    let status = restart::parse_restart(r#"[{"type":"reboot","reboot_required":true,"packages":[{"name":"kernel-core"},"glibc"]}]"#, 1);
    assert!(status.reboot_required && status.error.is_empty());
    assert_eq!(status.reasons, ["kernel-core", "glibc"]);
    assert!(!restart::parse_restart(r#"[{"type":"reboot","reboot_required":false,"packages":[]}]"#, 0).reboot_required);
    let bad = restart::parse_restart("oops", 2);
    assert!(!bad.reboot_required && !bad.error.is_empty());
}

#[test]
fn severity_and_flatpak_key_match_reference() {
    let advisory = |id: &str, kind: &str, severity: &str| Advisory {
        advisory_id: id.into(), r#type: kind.into(), severity: severity.into(), title: String::new()
    };
    let advisories = vec![advisory("1", SECURITY, "low"), advisory("2", SECURITY, "Moderate"), advisory("3", BUGFIX, "Critical"), advisory("4", SECURITY, "IMPORTANT"), advisory("5", SECURITY, "unknown")];
    let mut update = UpdateItem { name: "pkg".into(), arch: "noarch".into(), advisories, ..Default::default() };
    assert_eq!(update.key(), "pkg.noarch");
    assert!(update.is_security());
    assert_eq!(update.severity(), "IMPORTANT");
    update.advisories.insert(0, advisory("x", SECURITY, "Critical"));
    assert_eq!(update.severity(), "Critical");
    update.advisories = vec![advisory("x", BUGFIX, "Critical")];
    assert!(!update.is_security() && update.severity().is_empty());
    let flatpak = FlatpakUpdate { r#ref: "app/example/x86_64/stable".into(), installation: "user".into(), ..Default::default() };
    assert_eq!(flatpak.key(), "user:app/example/x86_64/stable");
}
