//! Isolated lifecycle tests corresponding to the original net-menu regression tests.
use net_menu_core::*;
use std::collections::BTreeMap;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

const SSID: &str = "public-test-ssid";
const OLD: &str = "12345678-1234-1234-1234-123456789ab0";
const USER: &str = "12345678-1234-1234-1234-123456789ab1";

#[derive(Default)]
struct Fake {
    mode: String,
    secret: String,
    created: String,
    log: Vec<Vec<String>>,
    attempts: BTreeMap<String, usize>,
    passwd_paths: Vec<PathBuf>,
}
impl Runner for Fake {
    fn run(&mut self, argv: &[String], _timeout: Duration) -> io::Result<CommandResult> {
        assert!(!argv.iter().any(|s| s.contains(&self.secret)));
        assert!(!argv.iter().any(|s| s == "--password" || s == "--passphrase"));
        self.log.push(argv.to_vec());
        let mut result = CommandResult::default();
        let is = |prefix: &[&str]| argv.iter().map(String::as_str).zip(prefix).all(|(a, b)| a == *b) && argv.len() >= prefix.len();
        if is(&["nmcli", "connection", "add"]) {
            let pos = argv.iter().position(|s| s == "connection.uuid").unwrap();
            self.created = argv[pos + 1].clone();
            if self.mode == "add-error" { return Err(io::Error::other("add failed")); }
            if self.mode == "add-fail" { result.rc = 1; result.stderr = "test add failure".into(); }
        } else if is(&["systemctl", "is-active", "iwd"]) {
            if self.mode == "inactive" { result.rc = 3; result.stdout = "inactive".into(); }
            else { result.stdout = "active".into(); }
        } else if is(&["iwctl", "--", "known-networks"]) {
            let name = &argv[3];
            assert!(name.starts_with(&format!("{SSID}.")));
            if argv[4] == "forget" {
                let count = self.attempts.entry(name.clone()).or_default();
                *count += 1;
                if self.mode == "denied" || *count > 1 {
                    result.rc = 1;
                    result.stderr = if self.mode == "denied" { "not permitted" } else { "No network with specified parameters was found" }.into();
                }
            } else {
                assert_eq!(argv[4], "show");
                result.rc = 1;
                result.stderr = "No network with specified parameters was found".into();
            }
        } else if is(&["nmcli", "-w", "25", "connection", "up", "uuid"]) {
            assert_eq!(argv[6], self.created);
            assert_eq!(argv[7], "passwd-file");
            let path = PathBuf::from(&argv[8]);
            assert_eq!(path.parent().unwrap(), std::path::Path::new(&std::env::var("XDG_RUNTIME_DIR").unwrap()));
            assert!(path.file_name().unwrap().to_string_lossy().starts_with("avalonos-nm-"));
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::read(&path).unwrap(), format!("802-11-wireless-security.psk:{}\n", self.secret).as_bytes());
            self.passwd_paths.push(path);
            if self.mode == "up-error" { return Err(io::Error::other("up failed")); }
            if self.mode == "up-fail" { result.rc = 1; result.stderr = "test connection failure".into(); }
        } else if is(&["nmcli", "-t", "-f", "UUID,TYPE", "connection", "show"]) {
            result.stdout = format!("{OLD}:802-11-wireless\n{USER}:802-11-wireless\n");
        } else if is(&["nmcli", "-e", "no", "-g", "802-11-wireless.ssid"]) {
            result.stdout = format!("{SSID}\n");
        } else if is(&["nmcli", "connection", "delete", "uuid"]) {
            assert!(argv[4] == OLD || argv[4] == self.created);
        } else {
            panic!("unexpected test command: {argv:?}");
        }
        Ok(result)
    }
}

fn child_env_test(name: &str, mode: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env("AOS_CORE_TEST_MODE", mode)
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("XDG_STATE_HOME", tmp.path())
        .env("HOME", tmp.path())
        .status().unwrap();
    assert!(status.success());
}

#[test]
fn wifi_lifecycle() {
    let Ok(mode) = std::env::var("AOS_CORE_TEST_MODE") else {
        for mode in ["success", "up-fail", "up-error", "add-fail", "add-error", "inactive", "denied"] {
            child_env_test("wifi_lifecycle", mode);
        }
        return;
    };
    let secret_value = format!("public-test-{}: with spaces!", "psk");
    let secret = Secret::new(secret_value.clone());
    let mut fake = Fake { mode: mode.clone(), secret: secret_value, ..Default::default() };
    if mode == "success" { remember_menu_profile(OLD); }
    let result = connect_wifi(&mut fake, SSID, Some(&secret));
    if mode == "add-error" || mode == "up-error" { assert!(result.is_err()); }
    else { assert_eq!(result.unwrap().0, mode == "success"); }
    assert!(fake.passwd_paths.iter().all(|p| !p.exists()));
    assert!(std::fs::read_dir(runtime_dir().unwrap()).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with("avalonos-nm-")));
    let deleted: Vec<_> = fake.log.iter().filter(|a| a.len() >= 5 && a[1] == "connection" && a[2] == "delete").map(|a| a[4].as_str()).collect();
    assert!(!deleted.contains(&USER));
    if mode == "success" {
        assert_eq!(deleted, vec![OLD]);
        assert_eq!(fake.passwd_paths.len(), 1);
        assert!(fake.attempts.values().all(|n| *n == 2));
        assert_eq!(fake.attempts.len(), 3);
        assert!(menu_profile_uuids().contains(&fake.created));
        assert!(!menu_profile_uuids().contains(OLD));
    } else {
        assert!(deleted.contains(&fake.created.as_str()));
        assert!(!menu_profile_uuids().contains(&fake.created));
        if ["add-fail", "add-error", "inactive", "denied"].contains(&mode.as_str()) { assert!(fake.passwd_paths.is_empty()); }
    }
}

#[test]
fn stale_cleanup_and_registry() {
    if std::env::var("AOS_CORE_TEST_MODE").is_err() {
        child_env_test("stale_cleanup_and_registry", "registry");
        return;
    }
    let root = runtime_dir().unwrap();
    let stale = root.join("avalonos-nm-stale");
    let keep = root.join("unrelated-file");
    std::fs::write(&stale, b"stale").unwrap();
    std::fs::write(&keep, b"keep").unwrap();
    _clear_stale_nm_tempfiles().unwrap();
    assert!(!stale.exists());
    assert!(keep.exists());
    remember_menu_profile(OLD);
    remember_menu_profile("invalid");
    assert_eq!(menu_profile_uuids().len(), 1);
    forget_menu_profile(OLD);
    assert!(menu_profile_uuids().is_empty());
}

#[derive(Default)]
struct VpnFake {
    secret: String,
    cert: bool,
    fail_up: bool,
    created: String,
    log: Vec<Vec<String>>,
    path: Option<PathBuf>,
}
impl Runner for VpnFake {
    fn run(&mut self, argv: &[String], _: Duration) -> io::Result<CommandResult> {
        assert!(!argv.iter().any(|arg| arg.contains(&self.secret)));
        self.log.push(argv.to_vec());
        let mut result = CommandResult::default();
        if argv.get(1).map(String::as_str) == Some("connection") && argv.get(2).map(String::as_str) == Some("add") {
            let uuid = argv.iter().position(|x| x == "connection.uuid").unwrap();
            self.created = argv[uuid + 1].clone();
            let index = argv.iter().position(|x| x == "vpn.data").unwrap();
            let data = &argv[index + 1];
            for part in ["ikev2=insist", "leftmodecfgclient=yes", "narrowing=yes", "leftsubnet=0.0.0.0/0"] { assert!(data.contains(part)); }
            if self.cert {
                for part in ["leftcert=public-test-nss-nick", "leftid=%fromcert", "rightca=%same"] { assert!(data.contains(part)); }
                assert!(!data.contains("private-key"));
            } else {
                assert!(data.contains("authby=secret"));
                assert!(data.contains("pskvalue-flags=2"));
            }
        } else if argv.iter().any(|s| s == "vpn.data") {
            result.stdout = if self.cert { "right=host,leftcert=public-test-nss-nick" } else { "right=host,authby=secret" }.into();
        } else if argv.iter().any(|s| s == "up") {
            assert_eq!(argv[6], self.created);
            if self.cert {
                assert!(!argv.iter().any(|s| s == "passwd-file"));
            } else {
                let index = argv.iter().position(|s| s == "passwd-file").unwrap();
                let path = PathBuf::from(&argv[index + 1]);
                assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
                assert_eq!(std::fs::read(&path).unwrap(), format!("vpn.secrets.pskvalue:{}\n", self.secret).as_bytes());
                self.path = Some(path);
            }
            if self.fail_up { result.rc = 1; result.stderr = "test failure".into(); }
        } else if argv.get(2).map(String::as_str) == Some("delete") {
            assert_eq!(argv[4], self.created);
        } else {
            panic!("unexpected VPN test command: {argv:?}");
        }
        Ok(result)
    }
}

#[test]
fn vpn_lifecycle() {
    let Ok(mode) = std::env::var("AOS_CORE_TEST_MODE") else {
        for mode in ["psk", "certificate", "psk-fail", "certificate-fail"] {
            child_env_test("vpn_lifecycle", mode);
        }
        return;
    };
    let secret_text = format!("public-test-vpn-{}!", "psk");
    let secret = Secret::new(secret_text.clone());
    let cert = mode.starts_with("certificate");
    let mut fake = VpnFake { secret: secret_text, cert, fail_up: mode.ends_with("-fail"), ..Default::default() };
    let kind = if cert { "certificate" } else { "psk" };
    let (ok, _) = configure_and_connect_libreswan(&mut fake, "public-test-vpn", "203.0.113.10", kind, "", "public-test-nss-nick", if cert { None } else { Some(&secret) }, None).unwrap();
    assert_eq!(ok, !fake.fail_up);
    assert!(fake.path.as_ref().is_none_or(|path| !path.exists()));
    let deleted = fake.log.iter().filter(|a| a.get(2).is_some_and(|s| s == "delete")).count();
    assert_eq!(deleted, usize::from(fake.fail_up));
    assert_eq!(menu_profile_uuids().contains(&fake.created), !fake.fail_up);
}

#[test]
fn existing_vpn_psk_and_disconnect() {
    if std::env::var("AOS_CORE_TEST_MODE").is_err() {
        child_env_test("existing_vpn_psk_and_disconnect", "existing");
        return;
    }
    struct Existing { secret: String, path: Option<PathBuf>, calls: Vec<Vec<String>> }
    impl Runner for Existing {
        fn run(&mut self, argv: &[String], _: Duration) -> io::Result<CommandResult> {
            assert!(!argv.iter().any(|s| s.contains(&self.secret)));
            self.calls.push(argv.to_vec());
            let mut result = CommandResult::default();
            if argv.iter().any(|s| s == "vpn.data") { result.stdout = "right=host,authby=secret".into(); }
            else if argv.iter().any(|s| s == "passwd-file") {
                let i = argv.iter().position(|s| s == "passwd-file").unwrap();
                let path = PathBuf::from(&argv[i + 1]);
                assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
                assert_eq!(std::fs::read(&path).unwrap(), format!("vpn.secrets.pskvalue:{}\n", self.secret).as_bytes());
                self.path = Some(path);
            } else { assert_eq!(&argv[..4], ["nmcli", "connection", "down", "uuid"]); }
            Ok(result)
        }
    }
    let value = format!("public-test-vpn-{}!", "psk");
    let secret = Secret::new(value.clone());
    let mut fake = Existing { secret: value, path: None, calls: Vec::new() };
    assert!(connect_libreswan(&mut fake, OLD, Some(&secret), None).unwrap().0);
    assert!(!fake.path.as_ref().unwrap().exists());
    assert!(disconnect_libreswan(&mut fake, OLD).unwrap().0);
    assert_eq!(fake.calls.last().unwrap()[4], OLD);
}

#[test]
fn missing_runtime_has_no_temporary_fallback() {
    if std::env::var("AOS_CORE_TEST_MODE").is_err() {
        for value in [None, Some("")] {
            let mut child = Command::new(std::env::current_exe().unwrap());
            child.args(["--exact", "missing_runtime_has_no_temporary_fallback", "--nocapture"])
                .env("AOS_CORE_TEST_MODE", "missing-runtime");
            if let Some(value) = value { child.env("XDG_RUNTIME_DIR", value); }
            else { child.env_remove("XDG_RUNTIME_DIR"); }
            assert!(child.status().unwrap().success());
        }
        return;
    }
    assert_eq!(runtime_dir().unwrap_err(), "avalonos-net-menu: XDG_RUNTIME_DIR is not set");
    let value = format!("public-test-{}: with spaces!", "psk");
    let secret = Secret::new(value.clone());
    let mut runner = Fake { secret: value, ..Default::default() };
    assert_eq!(connect_wifi(&mut runner, SSID, Some(&secret)).unwrap(), (false, "XDG_RUNTIME_DIR is not set".into()));
    assert!(runner.log.is_empty());
}
