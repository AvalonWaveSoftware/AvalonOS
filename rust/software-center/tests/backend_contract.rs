use software_center::{backend::{Backend, FlatpakBackend}, fake::{FakeBackend, FakeFlatpakBackend}};

#[test]
fn backend_trait_includes_ui_operations_and_advisory_error() {
    let mut rpm: Box<dyn Backend + Send> = Box::new(FakeBackend::new());
    rpm.refresh(None).unwrap();
    let updates = rpm.list_updates().unwrap();
    assert!(rpm.advisory_error().is_empty());
    assert!(!updates.is_empty());
    let key = updates[0].key();
    assert!(!rpm.package_info(&key).unwrap().changelog.is_empty());
    assert!(rpm.preview_update(&[key]).unwrap().ok);
    rpm.cancel_preview();
    assert!(rpm.preview_full_update().unwrap().ok);
    rpm.cancel_preview();
    rpm.close();
    let mut flatpak: Box<dyn FlatpakBackend + Send> = Box::new(FakeFlatpakBackend::new());
    assert!(!flatpak.list_updates().unwrap().is_empty());
}
