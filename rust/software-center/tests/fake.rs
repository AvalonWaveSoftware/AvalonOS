use software_center::{backend::*, fake::*};
#[test]
fn rpm_fake_transactions_and_info() {
    let mut b = FakeBackend::default();
    let items = b.list_updates().unwrap();
    assert_eq!(items.len(), 5);
    assert_eq!(items.iter().filter(|u| u.is_security()).count(), 2);
    let key = items[0].key();
    assert!(b.package_info(&key).unwrap().changelog[0].text.contains("Fix the thing"));
    assert!(b.package_info("missing").is_err());
    assert!(b.update_packages(&["missing".into()], None).is_err());
    b.deny_auth = true;
    assert!(matches!(b.update_packages(&[key.clone()], None), Err(BackendError::AuthorizationDenied(_))));
    b.fail_with = Some("resolver failed".into());
    assert_eq!(b.update_packages(&[key.clone()], None).unwrap().message, "resolver failed");
    assert_eq!(b.list_updates().unwrap().len(), 5);
    let mut progress = Vec::new();
    b.update_packages(&[key], Some(&mut |m, f| progress.push((m.to_owned(), f)))).unwrap();
    assert!(!progress.is_empty());
    assert_eq!(b.list_updates().unwrap().len(), 4);
    assert!(b.full_system_update(None).unwrap().ok);
    assert!(b.list_updates().unwrap().is_empty());
    b.close(); b.close(); assert!(b.closed);
}
#[test]
fn preview_and_fake_flatpak() {
    let mut b = FakeBackend::default();
    assert!(b.commit_preview(None).is_err());
    let key = b.list_updates().unwrap()[0].key();
    assert!(b.preview_update(&[key.clone()]).unwrap().ok);
    b.cancel_preview(); b.cancel_preview();
    assert!(b.commit_preview(None).is_err());
    b.preview_update(&[key.clone()]).unwrap();
    b.commit_preview(None).unwrap();
    assert!(!b.list_updates().unwrap().iter().any(|u| u.key() == key));
    assert!(b.commit_preview(None).is_err());
    let mut fp = FakeFlatpakBackend::default();
    let key = fp.list_updates().unwrap()[0].key();
    fp.fail_with = Some("failed".into());
    assert!(!fp.update(&[key], None).unwrap().ok);
    assert_eq!(fp.list_updates().unwrap().len(), 1);
    assert!(fp.update(&[], None).unwrap().ok);
    assert!(fp.list_updates().unwrap().is_empty());
    let mut r = FakeRestart::default(); assert!(!r.check().reboot_required);
    r.status = RestartStatus { reboot_required: true, reasons: vec!["kernel".into()], error: String::new() };
    assert_eq!(r.check().reasons, ["kernel"]); assert_eq!(r.calls, 2);
}
#[test]
fn preview_actions_and_multilib() {
    let item = |action: &str, name: &str, arch: &str| TransactionItem { object_type: "Package".into(), action: action.into(), name: name.into(), evr: "1-1".into(), arch: arch.into() };
    let chosen = vec!["chosen.x86_64".into()];
    assert!(!classify_preview(&[item("Upgrade", "chosen", "x86_64"), item("Install", "chosen", "x86_64"), item("Replaced", "chosen", "x86_64")], &chosen, false).0);
    for action in ["Remove", "Downgrade", "Obsoleted"] { assert!(classify_preview(&[item(action, "chosen", "x86_64")], &chosen, false).0); }
    for action in ["Upgrade", "Install"] { assert!(classify_preview(&[item(action, "extra", "x86_64")], &chosen, false).0); }
    assert_eq!(classify_preview(&[item("Upgrade", "chosen", "x86_64"), item("Replaced", "chosen", "i686")], &chosen, false).1, ["obsoleted chosen-1-1.i686"]);
    assert!(!classify_preview(&[item("Upgrade", "chosen", "x86_64"), item("Replaced", "chosen", "x86_64")], &[], true).0);
}
