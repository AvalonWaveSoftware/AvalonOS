//! Run the Flatpak hook in a child process so environment changes cannot race tests.
use std::{fs, os::unix::fs::PermissionsExt, process::Command};
use software_center::{backend::FlatpakBackend, flatpak::FlatpakCliBackend};

#[test]
fn flatpak_listing_and_update_argv() {
    if std::env::var_os("UC_FLATPAK_TEST_CHILD").is_some() {
        let mut backend = FlatpakCliBackend::new();
        let updates = backend.list_updates().unwrap();
        assert_eq!(updates.iter().map(|u| u.key()).collect::<Vec<_>>(), [
            "system:app/md.obsidian.Obsidian/x86_64/stable",
            "system:runtime/org.freedesktop.Platform/x86_64/25.08",
        ]);
        assert!(backend.update(&["system:--evil".into()], None).is_err());
        assert!(backend.update(&["root:app/a/b/c".into()], None).is_err());
        assert!(backend.update(&[updates[0].key()], None).unwrap().ok);
        assert!(backend.update(&[], None).unwrap().ok);
        return;
    }
    let dir = std::env::temp_dir().join(format!("uc-flatpak-process-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let script = dir.join("flatpak");
    let log = dir.join("argv");
    assert!(script.is_absolute());
    fs::write(&script, r##"#!/bin/sh
# The runner clears the environment; derive the log path from the explicitly
# passed absolute executable path instead of relying on an inherited variable.
[ "${UC_TEST_ARGV+x}" != x ] || exit 1
[ "$PATH" = /usr/sbin:/usr/bin ] || exit 1
[ "$LC_ALL" = C.UTF-8 ] || exit 1
printf '%s\n' "$*" >> "${0%/*}/argv" || exit 1
if [ "$1" = remote-ls ] && [ "$3" = --system ]; then
    printf 'app/md.obsidian.Obsidian/x86_64/stable\tmd.obsidian.Obsidian\tObsidian\tstable\tflathub\t1.10.2\n'
    printf 'runtime/org.freedesktop.Platform/x86_64/25.08\torg.freedesktop.Platform\tFreedesktop Platform\t25.08\tflathub\t\n'
fi
"##).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "flatpak_listing_and_update_argv"])
        .env("UC_FLATPAK_TEST_CHILD", "1")
        .env("UC_TEST_ARGV", "must-not-be-inherited")
        .env("AVALONOS_TEST_HOOKS", "1")
        .env("AVALONOS_FLATPAK", &script)
        .status().unwrap();
    assert!(status.success());
    let calls = fs::read_to_string(&log).unwrap();
    let lines: Vec<_> = calls.lines().collect();
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[0], "remote-ls --updates --system --columns=ref,application,name,branch,origin,version");
    assert_eq!(lines[1], "remote-ls --updates --user --columns=ref,application,name,branch,origin,version");
    assert_eq!(lines[2], "update --system --noninteractive -y app/md.obsidian.Obsidian/x86_64/stable");
    assert_eq!(lines[3], "update --system --noninteractive -y");
    assert_eq!(lines[4], "update --user --noninteractive -y");
    let bypass = regex::Regex::new(r"(?i)no[-_]?gpg|nogpgcheck|gpgcheck\s*[=:]\s*['\x22]?(0|false|no)|pkg_gpgcheck|localpkg_gpgcheck|repo_gpgcheck|skip[-_]?(signature|digest)|nosignature|nodigest|--no-verify|allow[-_]?untrusted|insecure").unwrap();
    assert!(!calls.contains("--no-"));
    assert!(!bypass.is_match(&calls));
    fs::remove_dir_all(dir).unwrap();
}
