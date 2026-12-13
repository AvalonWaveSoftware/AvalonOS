use std::{fs, os::unix::fs::PermissionsExt, process::Command};
use software_center::restart;

#[test]
fn restart_hook_runs_exact_argv_and_parses_rc_one() {
    if std::env::var_os("UC_RESTART_TEST_CHILD").is_some() {
        let status = restart::check_restart();
        assert!(status.reboot_required);
        assert!(status.error.is_empty());
        assert_eq!(status.reasons, ["kernel-core", "glibc"]);
        return;
    }
    let dir = std::env::temp_dir().join(format!("uc-restart-process-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let script = dir.join("dnf5");
    let log = dir.join("argv");
    assert!(script.is_absolute());
    fs::write(&script, r##"#!/bin/sh
[ "${UC_TEST_ARGV+x}" != x ] || exit 2
[ "$PATH" = /usr/sbin:/usr/bin ] || exit 2
[ "$LC_ALL" = C.UTF-8 ] || exit 2
printf '%s\n' "$@" > "${0%/*}/argv" || exit 2
printf '%s\n' '[{"type":"reboot","reboot_required":true,"packages":[{"name":"kernel-core"},"glibc"]}]'
exit 1
"##).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "restart_hook_runs_exact_argv_and_parses_rc_one"])
        .env("UC_RESTART_TEST_CHILD", "1")
        .env("UC_TEST_ARGV", "must-not-be-inherited")
        .env("AVALONOS_TEST_HOOKS", "1")
        .env("AVALONOS_DNF5", &script)
        .status().unwrap();
    assert!(status.success());
    assert_eq!(fs::read_to_string(&log).unwrap().lines().collect::<Vec<_>>(), ["-q", "--disablerepo=*", "needs-restarting", "--json"]);
    fs::remove_dir_all(dir).unwrap();
}
