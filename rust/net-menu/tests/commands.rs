use net_menu_core::*;
use std::collections::VecDeque;
use std::io;
use std::time::Duration;

struct Fake { answers: VecDeque<CommandResult>, log: Vec<Vec<String>> }
impl Fake {
    fn new(answers: &[(&str, i32, &str)]) -> Self {
        Self { answers: answers.iter().map(|(out, rc, err)| CommandResult { stdout: (*out).into(), rc: *rc, stderr: (*err).into() }).collect(), log: Vec::new() }
    }
}
impl Runner for Fake {
    fn run(&mut self, argv: &[String], _: Duration) -> io::Result<CommandResult> {
        self.log.push(argv.to_vec());
        self.answers.pop_front().ok_or_else(|| io::Error::other("unexpected command"))
    }
}
#[test]
fn uuid_selection_queries_unescaped_ssid() {
    let mut fake = Fake::new(&[("id:802-11-wireless\n",0,""), ("QA:Colon:Net\n",0,"")]);
    assert_eq!(wifi_uuids_for_ssid(&mut fake, "QA:Colon:Net"), vec!["id"]);
    assert_eq!(fake.log[1], ["nmcli", "-e", "no", "-g", "802-11-wireless.ssid", "connection", "show", "uuid", "id"]);
}
#[test]
fn iwd_is_fail_closed_if_inactive() {
    let mut fake = Fake::new(&[("inactive",3,"")]);
    assert!(!forget_iwd_known_network(&mut fake, "-h"));
    assert_eq!(fake.log.len(), 1);
}
#[test]
fn vpn_refuses_eap_and_unreadable_profiles() {
    let mut fake = Fake::new(&[]);
    let secret = Secret::new("public test value");
    assert_eq!(connect_libreswan(&mut fake, "id", None, Some(&secret)).unwrap().1, EAP_USERNAME_PASSWORD_UNSUPPORTED);
    assert!(fake.log.is_empty());
    let mut fake = Fake::new(&[("",0,"")]);
    assert_eq!(connect_libreswan(&mut fake, "id", Some(&secret), None).unwrap().1, "unsupported or unreadable VPN authentication type");
    assert_eq!(fake.log.len(), 1);
}
#[test]
fn vpn_listing_queries_each_property_in_get_mode() {
    let mut fake = Fake::new(&[("id:vpn:Name\\: test\n",0,""), (LIBRESWAN_SERVICE,0,""), ("right=host, authby=secret",0,"")]);
    let rows = list_libreswan_profiles(&mut fake);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "Name: test");
    assert_eq!(rows[0].kind, "psk");
    assert_eq!(&fake.log[1][1..4], ["-e", "no", "-g"]);
    assert_eq!(&fake.log[2][1..4], ["-e", "no", "-g"]);
}
#[test]
fn access_points_keep_active_and_sort() {
    let mut fake = Fake::new(&[("*:Home:WPA2:20\n:Other:--:90\n:Home:WPA2:80\n",0,"")]);
    let rows = list_aps(&mut fake);
    // Python replaces an active row with a stronger later row.
    assert_eq!(rows[0].ssid, "Other");
    assert_eq!(rows[1].signal, 80);
    assert!(rows[0].open);
}
#[test]
fn registry_rejects_symlink_and_filters_lines() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    let path = dir.path().join("registry");
    std::fs::write(&target, "keep").unwrap();
    symlink(&target, &path).unwrap();
    let uuid = "12345678-1234-1234-1234-123456789abc";
    let values = [uuid.to_owned(), "invalid".to_owned()].into_iter().collect();
    _write_registry(&path, &values).unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    assert!(_read_registry_lines(&path).is_empty());
    std::fs::remove_file(&path).unwrap();
    _write_registry(&path, &values).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(_read_registry_lines(&path).len(), 1);
}

#[test]
fn system_runner_captures_and_times_out() {
    let mut runner = SystemRunner;
    let argv = vec!["/bin/sh".into(), "-c".into(), "printf '  output  '; printf diagnostic >&2; exit 7".into()];
    let result = runner.run(&argv, Duration::from_secs(5)).unwrap();
    assert_eq!(result.rc, 7);
    assert_eq!(result.stdout, "  output  ");
    assert_eq!(result.stderr, "diagnostic");
    let timeout = vec!["/bin/sh".into(), "-c".into(), "exec sleep 2".into()];
    assert_eq!(runner.run(&timeout, Duration::from_millis(50)).err().unwrap().kind(), io::ErrorKind::TimedOut);
    assert_eq!(run(&mut runner, &["/nonexistent/aos-test-command"], true, 1), Ok(String::new()));
    assert_eq!(run(&mut runner, &["/nonexistent/aos-test-command"], false, 1), Err(1));
}

#[test]
fn invalid_connection_inputs_do_not_call_the_runner() {
    let mut fake = Fake::new(&[]);
    for value in ["short", "bad\npassword", "bad\0password"] {
        let password = Secret::new(value);
        assert_eq!(connect_wifi(&mut fake, "public-test-ssid", Some(&password)).unwrap(), (false, "invalid password".into()));
    }
    for gateway in ["bad host", "host,inject=value", "host\ncommand"] {
        assert_eq!(add_libreswan_connection(&mut fake, "vpn", gateway, "psk", "", "").unwrap().1, "invalid name or gateway");
    }
    assert_eq!(add_libreswan_connection(&mut fake, "vpn", "host", "eap", "user", "").unwrap().1, EAP_USERNAME_PASSWORD_UNSUPPORTED);
    assert!(fake.log.is_empty());
}

#[test]
fn iwd_option_like_names_require_absence_confirmation() {
    for ssid in ["-hSSID", "--other"] {
        for behavior in ["real", "help", "absent"] {
            let mut responses = vec![("active", 0, "")];
            for _ in 0..3 {
                match behavior {
                    "real" => responses.extend([("", 0, ""), ("", 1, "No network with specified parameters was found"), ("active", 0, ""), ("", 1, "No network with specified parameters was found")]),
                    "absent" => responses.extend([("", 1, "No network with specified parameters was found"), ("active", 0, ""), ("", 1, "No network with specified parameters was found")]),
                    _ => responses.extend([("help", 0, ""), ("help", 0, "")]),
                }
            }
            let mut fake = Fake::new(&responses);
            assert_eq!(forget_iwd_known_network(&mut fake, ssid), behavior != "help");
            for argv in fake.log.iter().filter(|argv| argv[0] == "iwctl") {
                assert_eq!(&argv[..3], ["iwctl", "--", "known-networks"]);
                assert_ne!(argv[3], "--");
                assert!(argv[3].starts_with(&format!("{ssid}.")));
            }
            for kind in ["psk", "open", "8021x"] {
                let qualified = format!("{ssid}.{kind}");
                let count = fake.log.iter().filter(|a| a.len() == 5 && a[3] == qualified && a[4] == "forget").count();
                assert_eq!(count, if behavior == "absent" { 1 } else { 2 });
            }
        }
    }
}

#[test]
fn third_party_vpn_data_is_unknown_or_eap_and_not_activated() {
    let mut unknown = Fake::new(&[("id:vpn:third-party\n", 0, ""), (LIBRESWAN_SERVICE, 0, ""), ("", 0, "")]);
    assert_eq!(list_libreswan_profiles(&mut unknown)[0].kind, "unknown");
    let mut eap = Fake::new(&[("LEFTXAUTHUSER=alice", 0, "")]);
    assert_eq!(connect_libreswan(&mut eap, "id", None, None).unwrap(), (false, EAP_USERNAME_PASSWORD_UNSUPPORTED.into()));
    assert!(!eap.log.iter().any(|a| a.iter().any(|s| s == "up" || s == "passwd-file")));
}

#[test]
fn known_network_show_distinguishes_absence_from_probe_failure() {
    let mut absent = Fake::new(&[("", 1, "No network with specified parameters was found")]);
    assert_eq!(known_network_show_present(&mut absent, "name.psk"), Some(false));
    let mut failure = Fake::new(&[("", 1, "device not available")]);
    assert_eq!(known_network_show_present(&mut failure, "name.psk"), None);
    assert_eq!(known_network_show_present(&mut failure, ""), None);
}

#[test]
fn open_network_activates_saved_uuid() {
    let uuid = "12345678-1234-1234-1234-123456789abc";
    let mut fake = Fake::new(&[("12345678-1234-1234-1234-123456789abc:802-11-wireless\n", 0, ""), ("public-test-ssid\n", 0, ""), ("", 0, "")]);
    assert_eq!(connect_wifi(&mut fake, "public-test-ssid", None).unwrap(), (true, String::new()));
    assert_eq!(fake.log[2], ["nmcli", "-w", "25", "connection", "up", "uuid", uuid]);
    assert_eq!(fake.log.len(), 3);
}

#[test]
fn system_runner_rejects_invalid_utf8_for_nmcli_style_commands() {
    let mut runner = SystemRunner;
    let args = vec!["/bin/sh".into(), "-c".into(), "printf '\\377'".into()];
    let error = runner.run(&args, Duration::from_secs(5)).err().expect("invalid UTF-8 must fail");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn vpn_raw_auth_preserves_python_case_collision_order() {
    for (raw, expected) in [
        ("LEFTCERT=, leftcert=nickname", "certificate"),
        ("leftcert=nickname, LEFTCERT=", "psk"),
        ("leftcert=first, LEFTCERT=, leftcert=last", "psk"),
        ("right=host, XAUTHUSER=, leftcert=nick", "certificate"),
    ] {
        let mut fake = Fake::new(&[(raw, 0, "")]);
        assert_eq!(vpn_auth_kind_for_uuid(&mut fake, "id"), expected);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn spawn_creates_a_new_session_without_a_shell_wrapper() {
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::{getsid, Pid};
    use std::time::Instant;

    let temporary = tempfile::tempdir().unwrap();
    let pidfile = temporary.path().join("child.pid");
    let name = pidfile.to_str().unwrap();
    spawn(&["/bin/sh", "-c", "echo $$ > \"$1\"; exec sleep 5", "session-test", name]).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let pid = loop {
        if let Ok(value) = std::fs::read_to_string(&pidfile) {
            if let Ok(pid) = value.trim().parse::<i32>() { break Pid::from_raw(pid); }
        }
        assert!(Instant::now() < deadline, "spawned test child did not start");
        std::thread::sleep(Duration::from_millis(10));
    };
    let session = getsid(Some(pid));
    let _ = kill(pid, Signal::SIGTERM);
    assert_eq!(session.unwrap(), pid);
    assert!(spawn(&["/nonexistent/aos-test-command"]).is_err());
}
