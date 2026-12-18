//! Assertions carried from test_polkit_and_dropin.py and test_no_gpgcheck_disable.py.
use std::{fs, path::PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
#[test]
fn shipped_polkit_rule_and_dropin_match_reference() {
    let rule_name = "50-avalonos-update-center.rules";
    assert!(rule_name < "org.rpm.dnf.v0.rules" && rule_name.starts_with("50-"));
    let rule = fs::read_to_string(root().join("overlay/usr/share/polkit-1/rules.d").join(rule_name)).unwrap();
    for expected in ["org.rpm.dnf.v0.rpm.Repo.confirm_key", "org.rpm.dnf.v0.base.Config.override", "polkit.Result.NO", "subject.user === \"root\"", "NOT_HANDLED"] {
        assert!(rule.contains(expected), "missing {expected}");
    }
    let dropin = root().join("overlay/usr/share/dnf5/libdnf.conf.d/50-avalonos-update-center.conf");
    let text = fs::read_to_string(dropin).unwrap();
    for expected in ["[main]", "optional_metadata_types", "other"] {
        assert!(text.contains(expected), "missing {expected}");
    }
    let spec = fs::read_to_string(root().join("packaging/rpm/avalonos.spec")).unwrap();
    let package = spec.split("%package software-center\n").nth(1).expect("software-center package").split("%description software-center\n").next().expect("software-center description");
    assert!(!package.contains("dnf5daemon-server-polkit"));
    let files = spec.split("%files software-center\n").nth(1).expect("software-center file list").split("\n%if ").next().expect("end of file list");
    for shipped in ["polkit-1/rules.d/50-avalonos-update-center.rules", "polkit-1/rules.d/50-avalonos-update-center-stop.rules", "dnf5/libdnf.conf.d/50-avalonos-update-center.conf"] {
        assert!(files.contains(shipped), "missing shipped file {shipped}");
    }
}
#[cfg(feature = "test-hooks")]
#[test]
fn daemon_options_never_allow_signature_overrides() {
    use software_center::dnf5daemon::ALLOWED_OPTION_KEYS;
    assert!(!ALLOWED_OPTION_KEYS.contains(&"config"));
    assert!(ALLOWED_OPTION_KEYS.iter().all(|key| !key.contains("gpg")));
}

#[test]
fn rust_backend_does_not_contain_signature_bypass_options() {
    let pattern = regex::Regex::new(r"(?i)no[-_]?gpg|nogpgcheck|gpgcheck\s*[=:]\s*['\x22]?(0|false|no)|pkg_gpgcheck|localpkg_gpgcheck|repo_gpgcheck|skip[-_]?(signature|digest)|nosignature|nodigest|--no-verify|allow[-_]?untrusted|insecure").unwrap();
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    for file in ["backend.rs", "dnf5daemon.rs", "fake.rs", "flatpak.rs", "helper_backend.rs", "helper_client.rs", "helper_shutdown.rs", "palette.rs", "process.rs", "restart.rs", "sanitize.rs"] {
        let text = fs::read_to_string(src.join(file)).unwrap();
        assert!(!pattern.is_match(&text), "signature bypass in {file}");
    }
}

#[test]
fn palette_is_the_shared_theme_source() {
    let palette = fs::read_to_string(root().join("overlay/usr/share/AvalonOS/palette.env")).unwrap();
    let css = fs::read_to_string(root().join("overlay/usr/share/AvalonOS/palette.css")).unwrap().to_lowercase();
    let waybar = fs::read_to_string(root().join("overlay/etc/xdg/avalonos/waybar/style.css")).unwrap();
    assert!(palette.contains("source of truth (ADR 0016)"));
    assert!(waybar.contains("@import url(\"/usr/share/AvalonOS/palette.css\")"));
    for line in palette.lines() {
        if let Some((key, value)) = line.trim().split_once('=') {
            if key.starts_with("AVALONOS_") && value.starts_with('#') {
                assert!(css.contains(&value.to_lowercase()), "{key}");
            }
        }
    }
}

#[test]
fn backend_is_notify_only_and_never_invokes_reboot_operations() {
    let forbidden = regex::Regex::new(r"\b(reboot|poweroff|shutdown|halt)\b\s*\(|systemctl|loginctl|org\.freedesktop\.login1").unwrap();
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    for file in ["backend.rs", "dnf5daemon.rs", "fake.rs", "flatpak.rs", "helper_backend.rs", "helper_client.rs", "helper_shutdown.rs", "palette.rs", "process.rs", "restart.rs", "sanitize.rs"] {
        let text = fs::read_to_string(src.join(file)).unwrap();
        assert!(!forbidden.is_match(&text), "power operation in {file}");
    }
}
