use software_center::{backend::FlatpakBackend, flatpak::FlatpakCliBackend};

#[test]
fn invalid_flatpak_keys_are_rejected_before_execution() {
    let mut backend = FlatpakCliBackend::new();
    for key in ["system:--evil", "root:app/a/b/c", "user:app/a/b", "system:"] {
        assert!(backend.update(&[key.into()], None).is_err());
    }
}
