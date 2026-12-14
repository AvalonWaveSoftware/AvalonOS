//! Scripted conversations against a private bus, never the host system bus.
#![cfg(feature = "test-hooks")]
use std::{fs, io::{BufRead, BufReader}, process::{Child, Command, Stdio}, thread, time::{Duration, Instant}};
use software_center::{backend::{Backend, BackendError}, dnf5daemon::{Dnf5DaemonBackend, ALLOWED_OPTION_KEYS}};
use zbus::blocking::connection::Builder;

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
struct Processes { bus: Child, service: Child, log: std::path::PathBuf, address: String }
impl Drop for Processes {
    fn drop(&mut self) {
        let _ = self.service.kill(); let _ = self.service.wait();
        let _ = self.bus.kill(); let _ = self.bus.wait();
        let _ = fs::remove_file(&self.log);
    }
}
fn start(scenario: &str) -> (std::sync::MutexGuard<'static, ()>, Dnf5DaemonBackend, Processes) {
    // The guard is the first binding so it drops after the backend. Dropping
    // Processes first used to unlock while the signal thread was still alive.
    let lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut bus = Command::new("dbus-daemon").args(["--session", "--nofork", "--print-address=1"]).stdout(Stdio::piped()).spawn().expect("private dbus-daemon");
    let mut address = String::new();
    BufReader::new(bus.stdout.take().unwrap()).read_line(&mut address).unwrap();
    let address = address.trim();
    let log = std::env::temp_dir().join(format!("uc-dnf-{}-{scenario}.jsonl", std::process::id()));
    let _ = fs::remove_file(&log);
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/dnf_service.py");
    let mut service = Command::new("python3").arg(script).arg(address).arg(&log).arg(scenario).stdout(Stdio::piped()).spawn().expect("fake daemon");
    let mut ready = String::new();
    BufReader::new(service.stdout.take().unwrap()).read_line(&mut ready).unwrap();
    let processes = Processes { bus, service, log, address: address.to_owned() };
    assert_eq!(ready.trim(), "READY");
    let client = Builder::address(address).unwrap().method_timeout(Duration::from_secs(5)).build().unwrap();
    (lock, Dnf5DaemonBackend::with_mocked_bus(client, None), processes)
}
fn calls(processes: &Processes) -> Vec<serde_json::Value> {
    fs::read_to_string(&processes.log).unwrap_or_default().lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}
fn has(calls: &[serde_json::Value], name: &str) -> bool { calls.iter().any(|call| call["method"] == name) }
// `pthread_setname_np` runs in the new thread after `spawn` returns, and a
// joined thread stays in `/proc` until it is scheduled to exit. One sample is
// a race under the rpm profile. Wait until the count matches.
fn listener_count() -> usize {
    let mut count = 0usize;
    for entry in fs::read_dir("/proc/self/task").expect("read /proc/self/task") {
        let entry = entry.expect("read /proc/self/task entry");
        // The task can exit between readdir and the comm read.
        let Ok(name) = fs::read_to_string(entry.path().join("comm")) else { continue };
        if name.trim() == "uc-dnf-signals" { count += 1; }
    }
    count
}
fn await_listeners(expected: usize) -> usize {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let count = listener_count();
        if count == expected || Instant::now() >= deadline { return count; }
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn discovery_preview_commit_and_exact_wire_signatures() {
    let (_lock, mut backend, processes) = start("normal");
    backend.refresh(None).unwrap();
    let updates = backend.list_updates().unwrap();
    assert_eq!(updates.iter().map(|u| u.key()).collect::<Vec<_>>(), ["openssl-libs.x86_64", "vim-data.noarch"]);
    assert_eq!(updates[0].installed_evr, "1:3.5.1-1.fc44");
    assert_eq!(updates[0].available_evr, "1:3.5.1-3.fc44");
    assert_eq!(updates[0].repo_id, "updates");
    assert_eq!(updates[0].download_size, 2400000);
    assert!(updates[0].is_security());
    assert_eq!(updates[0].severity(), "Critical");
    assert_eq!(updates[0].advisories[0].advisory_id, "FEDORA-2026-sec1");
    assert!(!updates[1].is_security());
    assert_eq!(updates[1].advisories[0].r#type, "bugfix");
    assert_eq!(updates[1].advisories[0].severity, "");
    let info = backend.package_info("openssl-libs.x86_64").unwrap();
    assert_eq!(info.changelog_source, "installed");
    assert_eq!(info.changelog[0].text, "- old");
    assert_eq!(info.available_evr, "1:3.5.1-3.fc44");
    assert_eq!(info.installed_evr, "1:3.5.1-1.fc44");
    let info_calls = calls(&processes);
    let filtered = info_calls.iter().filter(|c| c["method"] == "list" && c["interface"] == "org.rpm.dnf.v0.rpm.Rpm" && c["args"][0].get("patterns").is_some()).collect::<Vec<_>>();
    assert_eq!(filtered.len(), 2);
    assert!(filtered.iter().all(|c| c["args"][0]["patterns"] == serde_json::json!(["openssl-libs"]) && c["args"][0]["with_filenames"] == false));
    assert!(backend.package_info("nosuch.x86_64").is_err());
    assert!(backend.package_info("noarch").is_err());
    let preview = backend.preview_update(&["vim-data.noarch".into(), "openssl-libs.x86_64".into()]).unwrap();
    assert_eq!(preview.items.iter().map(|i| i.action.as_str()).collect::<Vec<_>>(), ["Upgrade", "Replaced"]);
    assert!(!preview.needs_confirm);
    assert!(!has(&calls(&processes), "do_transaction"));
    let mut seen = Vec::new();
    let result = backend.commit_preview(Some(&mut |message, fraction| seen.push((message.to_owned(), fraction)))).unwrap();
    assert!(result.ok);
    assert_eq!(result.upgraded, ["openssl-libs-1:3.5.1-3.fc44.x86_64"]);
    assert!(seen.iter().any(|(m, f)| m == "Installing openssl-libs-1:3.5.1-3.fc44.x86_64" && *f == Some(0.5)));
    assert!(seen.iter().all(|(m, _)| !m.contains("someone-else")));
    backend.close(); backend.close();
    let calls = calls(&processes);
    for call in &calls {
        let method = call["method"].as_str().unwrap();
        let expected = match method { "open_session" | "list" | "resolve" | "do_transaction" => "a{sv}", "close_session" => "o", "clean_with_options" => "sa{sv}", "upgrade" => "asa{sv}", "read_all_repos" | "reset" | "get_transaction_problems_string" => "", "confirm_key" => "sb", _ => panic!("unexpected method {method}") };
        assert_eq!(call["signature"], expected, "{method}");
        for arg in call["args"].as_array().unwrap() { if let Some(options) = arg.as_object() { for key in options.keys() { assert!(ALLOWED_OPTION_KEYS.contains(&key.as_str()), "{method}: {key}"); } } }
    }
    let scopes: Vec<_> = calls.iter().filter(|c| c["method"] == "list" && c["interface"] == "org.rpm.dnf.v0.rpm.Rpm").take(2).map(|c| c["args"][0]["scope"].as_str().unwrap()).collect();
    assert_eq!(scopes, ["upgrades", "upgradable"]);
    let sequence: Vec<_> = calls.iter().filter_map(|c| c["method"].as_str()).filter(|m| ["upgrade", "resolve", "do_transaction"].contains(m)).collect();
    assert_eq!(sequence, ["upgrade", "resolve", "do_transaction"]);
    assert!(software_center::dnf5daemon::TIMEOUT_MS >= 60 * 60 * 1000);
    let upgrade = calls.iter().find(|c| c["method"] == "upgrade").unwrap();
    assert_eq!(upgrade["args"][0], serde_json::json!(["openssl-libs.x86_64", "vim-data.noarch"]));
    let transaction = calls.iter().find(|c| c["method"] == "do_transaction").unwrap();
    assert_eq!(transaction["args"][0], serde_json::json!({"interactive":true, "comment":"AvalonOS Update Center"}));
    assert!(has(&calls, "close_session"));
}

#[test]
fn failed_resolution_denial_and_advisory_failure() {
    let (_lock, mut backend, process) = start("resolve_failure");
    let result = backend.update_packages(&["openssl-libs.x86_64".into()], None).unwrap();
    assert!(!result.ok); assert_eq!(result.details, ["nothing provides libfoo"]);
    assert!(has(&calls(&process), "reset")); assert!(!has(&calls(&process), "do_transaction"));
    drop(backend); drop(process); drop(_lock);
    let (_lock, mut backend, process) = start("denied");
    assert!(matches!(backend.update_packages(&["openssl-libs.x86_64".into()], None), Err(BackendError::AuthorizationDenied(_))));
    drop(backend); drop(process); drop(_lock);
    let (_lock, mut backend, process) = start("advisory_failure");
    assert_eq!(backend.list_updates().unwrap().len(), 2);
    assert!(backend.advisory_error.contains("advisory data unavailable"));
    backend.close(); drop(process);
}

#[test]
fn refresh_cache_failure_and_key_refusal() {
    let (_lock, mut backend, process) = start("cache");
    let error = backend.refresh(None).unwrap_err().to_string();
    assert!(error.contains("could not be expired") && error.contains("Cannot iterate"));
    assert!(!has(&calls(&process), "read_all_repos"));
    assert!(has(&calls(&process), "close_session"));
    drop(backend); drop(process); drop(_lock);
    let (_lock, mut backend, process) = start("absent_cache");
    backend.refresh(None).unwrap();
    assert!(has(&calls(&process), "read_all_repos"));
    drop(backend); drop(process); drop(_lock);
    let (_lock, mut backend, process) = start("refresh_key");
    let error = backend.refresh(None).unwrap_err().to_string();
    assert!(error.contains("repository key not trusted/imported: FPR"));
    drop(backend); drop(process); drop(_lock);
    let (_lock, mut backend, process) = start("unmatched");
    let error = backend.list_updates().unwrap_err().to_string();
    assert!(error.contains("incomplete update data"));
    drop(backend); drop(process); drop(_lock);
    let (_lock, mut backend, process) = start("key_request");
    let error = backend.update_packages(&["openssl-libs.x86_64".into()], None).unwrap_err().to_string();
    assert!(error.contains("repository key not trusted/imported: FPR"));
    let deadline = Instant::now() + Duration::from_secs(2);
    while !has(&calls(&process), "confirm_key") && Instant::now() < deadline { thread::sleep(Duration::from_millis(10)); }
    let calls = calls(&process);
    let confirm = calls.iter().find(|c| c["method"] == "confirm_key").unwrap();
    assert_eq!(confirm["args"], serde_json::json!(["ABCD1234", false]));
    assert_eq!(backend.refused_keys, ["FPR"]);
}

#[test]
fn package_info_and_preview_finish_key_refusal() {
    let (_lock, mut backend, process) = start("info_key");
    let error = backend.package_info("openssl-libs.x86_64").unwrap_err().to_string();
    assert!(error.contains("repository key not trusted/imported: FPR"), "{error}");
    let calls = calls(&process);
    let confirm = calls.iter().find(|c| c["method"] == "confirm_key").unwrap();
    assert_eq!(confirm["args"], serde_json::json!(["ABCD1234", false]));
    drop(backend); drop(process); drop(_lock);
    let (_lock, mut backend, process) = start("info_key_u64");
    let error = backend.package_info("openssl-libs.x86_64").unwrap_err().to_string();
    assert!(error.contains("repository key not trusted/imported: FPR"), "{error}");
    drop(backend); drop(process); drop(_lock);
    let (_lock, mut backend, process) = start("info_key_bad");
    let error = backend.package_info("openssl-libs.x86_64").unwrap_err().to_string();
    assert!(error.contains("repository key not trusted/imported: unreadable repository key"), "{error}");
    drop(backend); drop(process); drop(_lock);
    let (_lock, mut backend, _process) = start("preview_key");
    let error = backend.preview_update(&["openssl-libs.x86_64".into()]).unwrap_err().to_string();
    assert!(error.contains("repository key not trusted/imported: FPR"), "{error}");
    drop(backend);
}

#[test]
fn invalid_specs_full_update_and_idempotent_close() {
    let (_lock, mut backend, process) = start("normal");
    for bad in ["../x.rpm", "http://evil/x.rpm", "/tmp/x.rpm", "*", "-x.y", "noarchsep", "a?.b"] {
        assert!(backend.update_packages(&[bad.into()], None).is_err());
    }
    assert!(!has(&calls(&process), "upgrade"));
    assert!(backend.full_system_update(None).unwrap().ok);
    let calls = calls(&process);
    let upgrade = calls.iter().find(|c| c["method"] == "upgrade").unwrap();
    assert_eq!(upgrade["args"][0], serde_json::json!([]));
    assert_eq!(calls.iter().filter(|c| c["method"] == "close_session").count(), 1);
    backend.close(); backend.close();
    assert_eq!(self::calls(&process).iter().filter(|c| c["method"] == "close_session").count(), 1);
}

#[test]
fn close_stops_listener_before_reopening_session() {
    let (_lock, mut backend, process) = start("normal");
    // list_updates joins the listener before returning so a refusal cannot sit
    // on a detached thread. Repeating that, then close, must not leak a thread.
    for _ in 0..3 {
        assert_eq!(backend.list_updates().unwrap().len(), 2);
        assert_eq!(await_listeners(0), 0, "list_updates left a signal listener running");
        backend.close();
        assert_eq!(await_listeners(0), 0, "listener survived close_session");
    }
    // preview keeps the session listener. close must stop it before the next session.
    assert!(backend.preview_full_update().unwrap().ok);
    assert_eq!(await_listeners(1), 1, "preview did not keep the signal listener");
    backend.close();
    assert_eq!(await_listeners(0), 0, "listener survived close_session");
    assert_eq!(backend.list_updates().unwrap().len(), 2);
    assert_eq!(await_listeners(0), 0, "reopen leaked a signal listener");
    backend.close();
    assert_eq!(await_listeners(0), 0, "listener survived close_session");
    let calls = calls(&process);
    assert_eq!(calls.iter().filter(|c| c["method"] == "open_session").count(), 5);
    assert_eq!(calls.iter().filter(|c| c["method"] == "close_session").count(), 5);
}

#[test]
fn refresh_reopens_the_session_after_external_changes() {
    let (_lock, mut backend, process) = start("normal");
    assert_eq!(backend.list_updates().unwrap().len(), 2);
    let connection = Builder::address(process.address.as_str()).unwrap().build().unwrap();
    let control = zbus::blocking::Proxy::new(&connection, "org.rpm.dnf.v0", "/org/rpm/dnf/v0", "org.rpm.dnf.v0.TestControl").unwrap();
    let _: () = control.call("AddOutside", &()).unwrap();
    assert_eq!(backend.list_updates().unwrap().len(), 2);
    backend.refresh(None).unwrap();
    assert!(backend.list_updates().unwrap().iter().any(|u| u.key() == "outside.x86_64"));
    let recorded = calls(&process);
    assert_eq!(recorded.iter().filter(|c| c["method"] == "open_session").count(), 2);
    assert_eq!(recorded.iter().filter(|c| c["method"] == "close_session").count(), 1);
    assert!(recorded.iter().any(|c| c["method"] == "clean_with_options" && c["args"][0] == "expire-cache"));
    backend.close();
}

#[test]
fn changelog_fallback_obsolete_and_control_stripping() {
    let (_lock, mut backend, process) = start("new_changelog");
    let info = backend.package_info("openssl-libs.x86_64").unwrap();
    assert_eq!(info.changelog_source, "available");
    assert_eq!(info.changelog[0].text, "- CVE fix");
    backend.close(); drop(process); drop(_lock);
    let (_lock, mut backend, process) = start("obsolete");
    let preview = backend.preview_update(&["openssl-libs.x86_64".into()]).unwrap();
    assert!(preview.needs_confirm && preview.beyond_selection.contains(&"obsoleted old-1.i686".into()));
    backend.close(); drop(process); drop(_lock);
    let (_lock, mut backend, process) = start("controls");
    let names: Vec<_> = backend.list_updates().unwrap().into_iter().map(|u| u.name).collect();
    assert!(names.iter().any(|n| n == "badpkg"));
    assert!(names.iter().all(|n| !n.contains('\x1b')));
    let mut messages = Vec::new();
    // The mock emits a real repo_key_import_request during the transaction.
    // Refusal fails closed after the progress lines have been recorded.
    let update_error = backend.full_system_update(Some(&mut |message, _| messages.push(message.to_owned()))).unwrap_err().to_string();
    assert!(update_error.contains("repository key not trusted/imported: FPR"));
    assert!(!update_error.contains('\x1b') && !update_error.contains('\x07'));
    let cleaned = messages.iter().filter(|message| message.contains("before]0;titleafter")).count();
    assert_eq!(cleaned, 3);
    assert!(messages.iter().all(|message| !message.contains('\x1b') && !message.contains('\x07')));
    let error = backend.refresh(Some(&mut |message, _| messages.push(message.to_owned()))).unwrap_err().to_string();
    assert!(error.contains("before]0;titleafter"));
    assert!(!error.contains('\x1b') && !error.contains('\x07'));
    backend.close(); drop(process);
}

#[test]
fn missing_service_maps_to_unavailable() {
    let (_lock, mut backend, mut process) = start("normal");
    process.service.kill().unwrap();
    process.service.wait().unwrap();
    assert!(matches!(backend.list_updates(), Err(BackendError::Unavailable(_))));
    drop(backend); drop(process); drop(_lock);
}

#[test]
fn progress_panic_waits_for_transaction_and_session_close_before_helper_stop() {
    use software_center::helper_shutdown::{stop_with_bus, SystemdBus};

    struct Stops { units: Vec<String> }
    impl SystemdBus for Stops {
        fn active(&mut self, _: &str, _: Instant) -> Result<bool, String> { Ok(true) }
        fn stop(&mut self, unit: &str, _: Instant) -> Result<(), String> {
            self.units.push(unit.to_owned());
            Ok(())
        }
    }

    let (_lock, mut backend, process) = start("panic_progress");
    backend.preview_update(&["openssl-libs.x86_64".into()]).unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = backend.commit_preview(Some(&mut |message, _| {
            if message.starts_with("Installing ") { panic!("synthetic progress callback panic"); }
        }));
    }));
    assert!(panic.is_err());
    let events = calls(&process);
    let method = |name: &str| events.iter().position(|event| event["method"] == name).expect(name);
    assert!(method("do_transaction") < method("transaction_finished"));
    assert!(method("transaction_finished") < method("close_session"));
    let mut systemd = Stops { units: Vec::new() };
    let state = software_center::helper_shutdown::transaction_state();
    let errors = stop_with_bus(&mut systemd, &state, Instant::now() + Duration::from_secs(3));
    assert!(errors.is_empty());
    assert_eq!(systemd.units, ["dnf5daemon-server.service", "flatpak-system-helper.service"]);
}

#[test]
fn unloaded_avalonos_repo_fails_closed_across_all_operations() {
    let (_lock, mut backend, process) = start("avalonos_unloaded");
    for error in [
        backend.refresh(None).unwrap_err().to_string(),
        backend.list_updates().unwrap_err().to_string(),
        backend.package_info("openssl-libs.x86_64").unwrap_err().to_string(),
        backend.preview_update(&["openssl-libs.x86_64".into()]).unwrap_err().to_string(),
        backend.preview_full_update().unwrap_err().to_string(),
        backend.update_packages(&["openssl-libs.x86_64".into()], None).unwrap_err().to_string(),
        backend.full_system_update(None).unwrap_err().to_string(),
    ] {
        assert!(error.contains("avalonos") && error.contains("could not be loaded"), "{error}");
    }
    let recorded = calls(&process);
    assert!(!recorded.iter().any(|c| c["interface"] == "org.rpm.dnf.v0.rpm.Rpm" && c["method"] == "list"));
    assert!(!has(&recorded, "upgrade"));
    assert!(!has(&recorded, "resolve"));
    assert!(!has(&recorded, "do_transaction"));
    let repo_list = recorded.iter().find(|c| c["interface"] == "org.rpm.dnf.v0.rpm.Repo" && c["method"] == "list").expect("Repo.list call");
    assert_eq!(repo_list["signature"], "a{sv}");
    assert_eq!(repo_list["args"][0]["enable_disable"], "all");
    assert_eq!(repo_list["args"][0]["patterns"], serde_json::json!(["avalonos"]));
    assert_eq!(repo_list["args"][0]["repo_attrs"], serde_json::json!(["id", "enabled", "cache_updated", "pkgs"]));
    assert_eq!(repo_list["args"][0]["interactive"], true);
    assert_eq!(recorded.iter().filter(|c| c["method"] == "close_session").count(), 7);
    assert_eq!(await_listeners(0), 0);
    drop(backend); drop(process); drop(_lock);

    // Even when no other updates exist, unloaded [avalonos] must error instead of reporting empty/"Nothing to update."
    let (_lock, mut backend, process) = start("avalonos_empty_unloaded");
    assert!(backend.list_updates().unwrap_err().to_string().contains("avalonos"));
    assert!(backend.preview_full_update().unwrap_err().to_string().contains("avalonos"));
    assert!(backend.full_system_update(None).unwrap_err().to_string().contains("avalonos"));
    assert!(!has(&calls(&process), "do_transaction"));
    drop(backend); drop(process); drop(_lock);

    // Expired on-disk cache still has cache_updated > 0, but pkgs == 0 when skipped.
    let (_lock, mut backend, process) = start("avalonos_expired_unloaded");
    assert!(backend.refresh(None).unwrap_err().to_string().contains("avalonos"));
    assert!(backend.list_updates().unwrap_err().to_string().contains("avalonos"));
    assert!(backend.full_system_update(None).unwrap_err().to_string().contains("avalonos"));
    assert!(!has(&calls(&process), "do_transaction"));
    drop(backend); drop(process); drop(_lock);
}

#[test]
fn avalonos_download_error_malformed_reply_and_disabled_repo() {
    let (_lock, mut backend, process) = start("avalonos_download_error");
    for error in [
        backend.refresh(None).unwrap_err().to_string(),
        backend.list_updates().unwrap_err().to_string(),
        backend.full_system_update(None).unwrap_err().to_string(),
    ] {
        assert!(error.contains("avalonos") && error.contains("Cannot download repomd.xml"), "{error}");
        assert!(!error.contains('\x1b') && !error.contains('\x07'), "{error}");
    }
    assert!(!has(&calls(&process), "do_transaction"));
    assert_eq!(await_listeners(0), 0);
    drop(backend); drop(process); drop(_lock);

    let (_lock, mut backend, process) = start("avalonos_malformed");
    let error = backend.list_updates().unwrap_err().to_string();
    assert!(error.contains("malformed repository metadata reply"), "{error}");
    assert!(!has(&calls(&process), "do_transaction"));
    drop(backend); drop(process); drop(_lock);

    // When [avalonos] is explicitly disabled in config, normal operations still succeed.
    let (_lock, mut backend, _process) = start("avalonos_disabled");
    backend.refresh(None).unwrap();
    assert_eq!(backend.list_updates().unwrap().len(), 2);
    assert!(backend.preview_full_update().unwrap().ok);
    backend.close();
}

#[test]
fn avalonos_failure_after_preview_blocks_commit() {
    // Second Repo.list (re-verify before the transaction) reports [avalonos] unloaded.
    let (_lock, mut backend, process) = start("avalonos_late_unloaded");
    let error = backend.update_packages(&["openssl-libs.x86_64".into()], None).unwrap_err().to_string();
    assert!(error.contains("avalonos"), "{error}");
    let recorded = calls(&process);
    assert!(!has(&recorded, "do_transaction"));
    assert!(recorded.iter().filter(|c| c["interface"] == "org.rpm.dnf.v0.rpm.Repo" && c["method"] == "list").count() >= 2);
    drop(backend); drop(process); drop(_lock);

    // A download_end failure signalled after the preview's Repo.list must stop the commit.
    let (_lock, mut backend, process) = start("avalonos_late_signal");
    // Preview must succeed so the failure is caught by commit's own gate, not by preview.
    backend.preview_update(&["openssl-libs.x86_64".into()]).expect("preview must succeed");
    let error = backend.commit_preview(None).map(|r| r.message).unwrap_err().to_string();
    assert!(error.contains("late failure") || error.contains("avalonos"), "{error}");
    let recorded = calls(&process);
    assert!(recorded.iter().filter(|c| c["interface"] == "org.rpm.dnf.v0.rpm.Repo" && c["method"] == "list").count() >= 2);
    assert!(!error.contains("Nothing to update"));
    assert!(!has(&calls(&process), "do_transaction"));
    drop(backend); drop(process); drop(_lock);
}
