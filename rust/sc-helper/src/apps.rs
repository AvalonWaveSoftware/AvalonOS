use sc_helper::rpm_parse;
use crate::core::{self, Runner};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WARNING: &str = "Warning: older versions may have known security problems.";
const LIMIT: u64 = 8 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)] names: Vec<String>,
    #[serde(default)] kind: Option<String>,
    #[serde(default)] with_docs: Option<bool>,
    #[serde(default)] history_id: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry { id: String, verb: String, names: Vec<String>, kind: String, time: u64, before: Vec<String>, #[serde(default)] uid: u32, #[serde(default = "default_result")] result: String }
fn default_result() -> String { "ok".into() }
#[derive(Debug)]
pub struct Error { pub code: &'static str, pub detail: String }
fn err(code: &'static str, detail: &str) -> Error { Error { code, detail: detail.into() } }
fn call(r: &dyn Runner, program: &'static str, args: Vec<String>) -> Result<std::process::Output, Error> {
    r.run(program, &args, None, Duration::from_secs(1800)).map_err(|_| err("command-failed", "Unable to run package manager"))
}
fn require_trusted(r: &dyn Runner, selection: &[String]) -> Result<(), Error> {
    sc_helper::repo_keys::ensure_trusted_for(|prog, args| {
        let owned: Vec<String> = args.iter().copied().map(str::to_owned).collect();
        let out = r.run(prog, &owned, None, Duration::from_secs(120)).map_err(|_| ())?;
        if !out.status.success() { return Err(()); }
        Ok(out.stdout)
    }, selection).map_err(|error| err(if error.message.starts_with("repository key not yet trusted:") { "untrusted-key" } else { "command-failed" }, &error.message))
}
fn dnf(r: &dyn Runner, tail: &[String]) -> Result<std::process::Output, Error> {
    let mode = if tail.iter().any(|a| a == "repoquery") { Some("--assumeno") } else if tail.iter().any(|a| a == "--assumeno") { None } else { Some("-y") };
    let mut args: Vec<String> = ["--setopt=avalonos.skip_if_unavailable=0", "--setopt=sslverify=1"].iter().map(|s| s.to_string()).collect();
    if mode == Some("-y") {
        let mut selection = args.clone();
        selection.extend(sc_helper::repository_arguments(tail).map_err(|_| err("command-failed", "Invalid repository options"))?);
        let refresh = sc_helper::metadata_refresh_args(&selection);
        let out = call(r, core::DNF5, refresh)?;
        if !sc_helper::metadata_refresh_ok(&out) { return Err(err("command-failed", "Repository metadata refresh refused")); }
        args.push("--setopt=metadata_expire=never".into());
        args.push("--setopt=cacheonly=metadata".into());
    }
    if let Some(mode) = mode { args.push(mode.into()); }
    args.extend_from_slice(tail);
    let out = call(r, core::DNF5, args)?;
    if sc_helper::avalonos_repo_failed(&out.stdout, &out.stderr) { return Err(err("command-failed", "avalonos repository failed")); }
    Ok(out)
}
fn strings(xs: &[&str]) -> Vec<String> { xs.iter().map(|s| s.to_string()).collect() }
fn text(out: &[u8]) -> Result<&str, Error> { std::str::from_utf8(out).map_err(|_| err("command-failed", "Invalid package manager output")) }
fn valid_ref(s: &str) -> bool {
    s.len() <= 1024 && regex::Regex::new(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]*){0,3}$").map_or(false, |r| r.is_match(s))
}
fn valid_refs(names: &[String]) -> bool { !names.is_empty() && names.len() <= 200 && names.iter().map(|s| s.len()).sum::<usize>() <= 65536 && names.iter().all(|s| valid_ref(s)) }
fn exact_names(r: &dyn Runner, names: &[String]) -> Result<(), Error> {
    for name in names {
        let mut a = strings(&["repoquery", "--qf", "%{name}\\n", "--"]); a.push(name.clone());
        let out = dnf(r, &a)?;
        if !out.status.success() { return Err(err("invalid-input", "Package name could not be resolved")); }
        let lines: Vec<_> = text(&out.stdout)?.lines().collect();
        if lines.len() != 1 || lines[0] != name { return Err(err("invalid-input", "Package name must resolve exactly once")); }
    }
    Ok(())
}
fn protected(root: &Path, names: &[String]) -> Result<(), Error> {
    let mut patterns = vec!["avalonos".to_string(), "avalonos-*".into(), "dnf5".into(), "rpm".into(), "systemd".into(), "kernel*".into()];
    let dir = root.join("etc/dnf/protected.d");
    match fs::read_dir(dir) {
        Ok(entries) => for entry in entries {
            let entry = entry.map_err(|_| err("protected-check-failed", "Cannot read protected packages"))?;
            if entry.path().extension().and_then(|s| s.to_str()) != Some("conf") { continue; }
            let mut f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(entry.path()).map_err(|_| err("protected-check-failed", "Cannot open protected package list"))?;
            let meta = f.metadata().map_err(|_| err("protected-check-failed", "Cannot inspect protected package list"))?;
            if !meta.is_file() || meta.len() > 65536 { return Err(err("protected-check-failed", "Invalid protected package list")); }
            let mut data = String::new(); f.read_to_string(&mut data).map_err(|_| err("protected-check-failed", "Invalid protected package list"))?;
            for line in data.lines() { let line = line.split('#').next().unwrap_or("").trim(); if !line.is_empty() { patterns.push(line.to_string()); } }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err(err("protected-check-failed", "Cannot read protected packages")),
    }
    for pattern in patterns {
        if pattern.len() > 255 || !pattern.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-*?".contains(&b)) { return Err(err("protected-check-failed", "Invalid protected package pattern")); }
        let re = format!("^{}$", regex::escape(&pattern).replace("\\*", ".*").replace("\\?", "."));
        let matcher = regex::Regex::new(&re).map_err(|_| err("protected-check-failed", "Invalid protected package pattern"))?;
        for name in names { if matcher.is_match(name) { return Err(err("protected", &format!("{name} matches protected package rule {pattern}"))); } }
    }
    Ok(())
}
// Parse transaction table rows only within explicit dnf5 action sections; reject unknown layouts.
fn replacement_check(root: &Path, r: &dyn Runner, verb: &str, names: &[String], docs: bool) -> Result<(), Error> {
    let mut a = Vec::new(); if verb == "install" { a.push(if docs { "--setopt=tsflags=" } else { "--setopt=tsflags=nodocs" }.into()); }
    a.extend(strings(&[verb, "--assumeno", "--"])); a.extend_from_slice(names);
    let out = dnf(r, &a)?; let output = text(&out.stdout)?;
    if !out.status.success() && !(out.status.code() == Some(1) && (output.contains("Operation aborted") || output.contains("Is this ok"))) { return Err(err("preview-failed", "Transaction preview failed")); }
    let rows = rpm_parse::parse_rpm(output).map_err(|_| err("preview-failed", "Unrecognized transaction preview"))?;
    let removed: Vec<String> = rows.iter().filter(|row| row.action == "remove" || row.action == "replace").map(|row| row.name.clone()).collect();
    protected(root, &removed)?;
    if !removed.is_empty() { return Err(err("replaces-system-package", "Preview removes or replaces installed packages")); }
    for row in rows.iter().filter(|row| row.action == "install" || row.action == "upgrade") {
        let repo = row.repo.as_str();
        let name = row.name.as_str();
        if repo.starts_with("avalonos-sc-") {
            // Refuse any already-installed package with this name, including one whose
            // original repository is no longer enabled.
            let installed = call(r, core::RPM, strings(&["-q", "--qf", "%{NAME}\\n", "--", name]))?;
            if installed.status.success() {
                if text(&installed.stdout)?.lines().any(|line| line == name) { return Err(err("replaces-system-package", &format!("{} from {} would replace an installed package", name, repo))); }
                return Err(err("preview-failed", "Unexpected installed package query output"));
            }
            if installed.status.code() != Some(1) || !text(&installed.stdout)?.contains("is not installed") { return Err(err("preview-failed", "Cannot check installed package")); }
            let a = strings(&["repoquery", "--repo=fedora", "--repo=updates", "--repo=avalonos", "--qf", "%{name}\\n", "--", name]);
            let result = dnf(r, &a)?;
            if !result.status.success() { return Err(err("preview-failed", "Cannot check system repositories")); }
            if text(&result.stdout)?.lines().any(|line| line == name) { return Err(err("replaces-system-package", &format!("{} from {} would replace a system package", name, repo))); }
        }
    }
    Ok(())
}
fn installed(r: &dyn Runner, names: &[String]) -> Result<Vec<String>, Error> {
    let mut before = Vec::new();
    for name in names {
        let a = strings(&["-q", "--qf", "%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\\n", "--", name]);
        let out = call(r, core::RPM, a)?;
        if !out.status.success() { return Err(err("command-failed", "Cannot determine installed package versions")); }
        for line in text(&out.stdout)?.lines() { if !sc_helper::valid_names(&[line.to_string()]) { return Err(err("command-failed", "Invalid installed package version")); } before.push(line.to_string()); }
    }
    if before.is_empty() || before.len() > 200 { return Err(err("command-failed", "Missing installed package versions")); }
    Ok(before)
}
fn load_history(root: &Path, id: &str) -> Result<Entry, Error> {
    if id.is_empty() || id.len() > 40 || !id.bytes().all(|b| b.is_ascii_digit()) { return Err(err("invalid-input", "Invalid history id")); }
    let f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(root.join("var/lib/avalonos/software-center/history.jsonl")).map_err(|_| err("history-failed", "Cannot open history"))?;
    let m = f.metadata().map_err(|_| err("history-failed", "Cannot inspect history"))?;
    if !m.is_file() || m.uid() != nix::unistd::geteuid().as_raw() || m.nlink() != 1 || m.mode() & 0o077 != 0 || m.len() > LIMIT { return Err(err("history-failed", "Unsafe or oversized history")); }
    let mut data = String::new(); f.take(LIMIT + 1).read_to_string(&mut data).map_err(|_| err("history-failed", "Cannot read history"))?;
    if data.len() as u64 > LIMIT { return Err(err("history-failed", "History too large")); }
    let mut found = None;
    for line in data.lines() { if let Ok(entry) = serde_json::from_str::<Entry>(line) { if entry.id == id { if found.is_some() { return Err(err("history-failed", "Duplicate history id")); } found = Some(entry); } } }
    let entry = found.ok_or_else(|| err("invalid-input", "History entry not found"))?;
    if entry.result != "ok" { return Err(err("invalid-input", "History entry cannot be undone")); }
    Ok(entry)
}
fn save_history(root: &Path, verb: &str, names: &[String], kind: &str, before: &[String], uid: u32, result: &str) -> Result<Entry, Error> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| err("history-failed", "System clock invalid"))?;
    let entry = Entry { id: now.as_nanos().to_string(), verb: verb.into(), names: names.to_vec(), kind: kind.into(), time: now.as_secs(), before: before.to_vec(), uid, result: result.into() };
    core::history_append(root, &serde_json::to_value(&entry).map_err(|_| err("history-failed", "Cannot encode history"))?).map_err(|_| err("history-failed", "Transaction succeeded but history could not be saved"))?;
    Ok(entry)
}
pub fn execute(root: &Path, r: &dyn Runner, verb: &str, request: Request, uid: u32) -> Result<serde_json::Value, Error> {
    let undo = verb == "undo";
    if undo && (!request.names.is_empty() || request.kind.is_some() || request.with_docs.is_some() || request.history_id.is_none()) || !undo && (request.history_id.is_some() || (verb != "install" && request.with_docs.is_some())) { return Err(err("invalid-input", "Fields do not match verb")); }
    let (action, names, kind, old_before) = if undo {
        let entry = load_history(root, request.history_id.as_deref().unwrap_or(""))?;
        let action = match entry.verb.as_str() { "install" => "remove", "remove" => "install", "update" if entry.kind == "rpm" => "downgrade", _ => return Err(err("invalid-input", "History entry cannot be undone")) };
        (action.to_string(), entry.names, entry.kind, entry.before)
    } else { (verb.to_string(), request.names, request.kind.ok_or_else(|| err("invalid-input", "Missing kind"))?, Vec::new()) };
    if !["install", "remove", "update", "downgrade"].contains(&action.as_str()) || !["rpm", "flatpak"].contains(&kind.as_str()) { return Err(err("invalid-input", "Invalid verb or kind")); }
    if kind == "rpm" {
        if !sc_helper::valid_names(&names) { return Err(err("invalid-input", "Invalid package names")); }
        if action == "downgrade" && (old_before.is_empty() || !sc_helper::valid_names(&old_before)) { return Err(err("invalid-input", "Invalid recorded versions")); }
    } else if !valid_refs(&names) { return Err(err("invalid-input", "Invalid Flatpak references")); }
    if action == "install" || action == "update" { core::scan_gate(r).map_err(|_| err("scan-failed", "Configuration scan failed"))?; }
    if kind == "rpm" {
        exact_names(r, &names)?;
        if action == "remove" { protected(root, &names)?; }
        if action == "install" || action == "update" { replacement_check(root, r, if action == "update" { "upgrade" } else { "install" }, &names, request.with_docs.unwrap_or(false))?; }
    }
    let before = if kind == "rpm" && (action == "remove" || action == "update") { installed(r, &names)? } else { Vec::new() };
    let out = if kind == "rpm" {
        let mut a = Vec::new(); if action == "install" { a.push(if request.with_docs.unwrap_or(false) { "--setopt=tsflags=" } else { "--setopt=tsflags=nodocs" }.into()); }
        a.push(if action == "update" { "upgrade".into() } else { action.clone() }); a.push("--".into());
        a.extend_from_slice(if action == "downgrade" { &old_before } else { &names });
        let mut selected = strings(&["--setopt=avalonos.skip_if_unavailable=0", "--setopt=sslverify=1"]);
        selected.extend(sc_helper::repository_arguments(&a).map_err(|_| err("command-failed", "Invalid repository options"))?);
        require_trusted(r, &selected)?; dnf(r, &a)
    } else {
        let mut a = strings(&[if action == "remove" { "uninstall" } else { &action }, "--system", "--noninteractive", "--"]); a.extend_from_slice(&names); call(r, core::FLATPAK, a)
    };
    let history_verb = if undo { "undo" } else { verb };
    let failure = match out {
        Ok(out) if out.status.success() => None,
        Ok(_) => Some(("failed", err("transaction-failed", "Package transaction failed"))),
        Err(error) => Some(("unknown", error)),
    };
    if let Some((result, error)) = failure {
        let _ = save_history(root, history_verb, &names, &kind, &before, uid, result);
        return Err(error);
    }
    let entry = save_history(root, history_verb, &names, &kind, &before, uid, "ok")?;
    Ok(serde_json::json!({"history_id":entry.id, "message":if undo { WARNING } else { "Transaction completed" }}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn refresh_precedes_each_transaction_and_refusal_stops_it() {
        struct Guard { calls: std::cell::RefCell<Vec<Vec<String>>>, refuse: bool }
        impl Runner for Guard {
            fn run(&self, _: &'static str, a: &[String], _: Option<&[u8]>, _: Duration) -> Result<std::process::Output, core::CoreError> {
                use std::os::unix::process::ExitStatusExt;
                assert!(a.iter().any(|v| v == "--setopt=avalonos.skip_if_unavailable=0"), "missing override: {a:?}");
                self.calls.borrow_mut().push(a.to_vec());
                Ok(std::process::Output { status: std::process::ExitStatus::from_raw(0), stdout: vec![], stderr: if self.refuse { b"Failed to download metadata for repository fedora".to_vec() } else { vec![] } })
            }
        }
        for refuse in [false, true] {
            let guard = Guard { calls: std::cell::RefCell::new(vec![]), refuse };
            assert_eq!(dnf(&guard, &["reinstall".into(), "pkg".into()]).is_err(), refuse);
            let calls = guard.calls.borrow();
            assert_eq!(calls[0], sc_helper::METADATA_REFRESH.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>());
            assert_eq!(calls.len(), if refuse { 1 } else { 2 });
            if !refuse { assert!(calls[1].contains(&"--setopt=metadata_expire=never".to_owned())); assert!(calls[1].contains(&"-y".to_owned())); }
        }
    }
    #[test] fn read_only_dnf_arguments_refuse_prompts() {
        struct Capture(std::cell::RefCell<Vec<String>>);
        impl Runner for Capture {
            fn run(&self, _: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<std::process::Output, core::CoreError> {
                use std::os::unix::process::ExitStatusExt;
                assert!(args.iter().any(|v| v == "--setopt=avalonos.skip_if_unavailable=0"), "missing override: {args:?}");
                *self.0.borrow_mut() = args.to_vec();
                Ok(std::process::Output { status: std::process::ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] })
            }
        }
        let capture = Capture(std::cell::RefCell::new(Vec::new()));
        for (command, expected_mode) in [("repoquery", "--assumeno"), ("install", "-y"), ("remove", "-y"), ("upgrade", "-y"), ("reinstall", "-y"), ("downgrade", "-y")] {
            dnf(&capture, &[command.into()]).unwrap();
            assert!(capture.0.borrow().iter().any(|a| a == expected_mode));
        }
    }
    #[test] fn avalonos_repository_text_fails_even_when_dnf_exits_zero() {
        struct Script { stderr: &'static [u8] }
        impl Runner for Script {
            fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<std::process::Output, core::CoreError> {
                use std::os::unix::process::ExitStatusExt;
                Ok(std::process::Output { status: std::process::ExitStatus::from_raw(0), stdout: vec![], stderr: self.stderr.to_vec() })
            }
        }
        let failed = dnf(&Script { stderr: b"Skipping repositories: fedora, avalonos, updates\n" }, &["repoquery".into()]).unwrap_err();
        assert_eq!(failed.code, "command-failed");
        assert_eq!(failed.detail, "avalonos repository failed");
        assert!(dnf(&Script { stderr: b"Skipping repositories: avalonos-testing\n" }, &["repoquery".into()]).is_ok());
        assert!(dnf(&Script { stderr: b"Error loading repo \"myavalonos\" (skipping due to \"skip_if_unavailable=true\"):\n" }, &["repoquery".into()]).is_ok());
    }

    use std::cell::RefCell;
    use std::os::unix::process::ExitStatusExt;
    struct Fake { calls: RefCell<Vec<(String, Vec<String>)>>, replace: bool, ambiguous: bool, transaction_failure: Option<bool>, hostile_dump: bool }
    impl Runner for Fake {
        fn run(&self, prog: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<std::process::Output, core::CoreError> {
            self.calls.borrow_mut().push((prog.into(), args.to_vec()));
            if args.iter().any(|a| a == sc_helper::repo_keys::DUMP_ARG) {
                let stdout = if self.hostile_dump {
                    b"======== \"fedora\" repository configuration: ========\nenabled = 1\ngpgkey = https://example.invalid/key\n".to_vec()
                } else {
                    sc_helper::repo_keys::BENIGN_DUMP.as_bytes().to_vec()
                };
                return Ok(std::process::Output { status: std::process::ExitStatus::from_raw(0), stdout, stderr: vec![] });
            }
            let transaction = (prog == core::DNF5 && args.iter().any(|a| ["install", "remove", "upgrade", "downgrade"].contains(&a.as_str())) && !args.iter().any(|a| a == "--assumeno")) || prog == core::FLATPAK;
            if transaction && self.transaction_failure == Some(true) { return Err(core::CoreError::Timeout); }
            let output = if prog == core::RPM && args.iter().any(|a| a == "%{NAME}\\n") { "demo\n".to_string() }
            else if prog == core::RPM { "demo-0:1-1.x86_64\n".to_string() }
            else if args.iter().any(|a| a == "repoquery") {
                if args.iter().any(|a| a == "--repo=fedora") { if self.replace { "demo\n".into() } else { String::new() } }
                else if self.ambiguous { "demo\ndemo\n".into() } else { format!("{}\n", args.last().unwrap()) }
            } else if args.iter().any(|a| a == "--assumeno") {
                if self.replace { "Installing:\n demo x86_64 1-1 avalonos-sc-test 10k\n\nTransaction Summary:\nOperation aborted\n".into() } else { "Nothing to do.\n".into() }
            } else { String::new() };
            Ok(std::process::Output { status: std::process::ExitStatus::from_raw(if transaction && self.transaction_failure == Some(false) { 1 << 8 } else { 0 }), stdout: output.into_bytes(), stderr: vec![] })
        }
    }
    fn fake() -> Fake { Fake { calls: RefCell::new(Vec::new()), replace: false, ambiguous: false, transaction_failure: None, hostile_dump: false } }
    fn root() -> tempfile::TempDir { let d = tempfile::tempdir().unwrap(); fs::create_dir_all(d.path().join("var/lib/avalonos")).unwrap(); d }
    fn request(names: &[&str], kind: &str) -> Request { Request { names: strings(names), kind: Some(kind.into()), with_docs: None, history_id: None } }
    fn history(d: &tempfile::TempDir) -> Vec<serde_json::Value> {
        let data = fs::read_to_string(d.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
        data.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }
    fn undo_request(id: &str) -> Request {
        Request { names: vec![], kind: None, with_docs: None, history_id: Some(id.into()) }
    }
    #[test] fn real_upgrade_preview_accepts_replacing_rows() {
        struct Preview;
        impl Runner for Preview {
            fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<std::process::Output, core::CoreError> {
                Ok(std::process::Output { status: std::process::ExitStatus::from_raw(0), stdout: include_str!("../tests/fixtures/dnf5-5.4.9-upgrade-assumeno.txt").as_bytes().to_vec(), stderr: vec![] })
            }
        }
        assert!(replacement_check(Path::new("/nonexistent"), &Preview, "upgrade", &["curl".into()], false).is_ok());
    }
    #[test] fn preview_rejects_removal_and_obsoletes() {
        struct Preview(&'static str);
        impl Runner for Preview {
            fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<std::process::Output, core::CoreError> {
                Ok(std::process::Output { status: std::process::ExitStatus::from_raw(0), stdout: self.0.as_bytes().to_vec(), stderr: vec![] })
            }
        }
        for (text, expected_code) in [
            ("Removing:\n systemd x86_64 1-1 fedora 1 KiB\nTransaction Summary:\n", "protected"),
            ("Replacing:\n curl x86_64 1-1 fedora 1 KiB\nTransaction Summary:\n", "replaces-system-package"),
            ("Upgrading:\n new x86_64 1-1 updates 1 KiB\n replacing curl x86_64 1-1 fedora 1 KiB\nTransaction Summary:\n", "replaces-system-package"),
            ("Upgrading:\n new x86_64 2-1 updates 1 KiB\n replacing new x86_64 1-1 @System 1 KiB\n replacing systemd x86_64 1-1 @System 1 KiB\nTransaction Summary:\n", "protected"),
            ("Upgrading:\n new x86_64 2-1 updates 1 KiB\n replacing new x86_64 1-1 @System 1 KiB\n replacing curl x86_64 1-1 @System 1 KiB\nTransaction Summary:\n", "replaces-system-package"),
        ] {
            let e = replacement_check(Path::new("/nonexistent"), &Preview(text), "upgrade", &["new".into()], false).unwrap_err();
            assert_eq!(e.code, expected_code, "unexpected code for {text:?}");
        }
    }
    #[test] fn scan_gate_controls_install_and_update() {
        struct Scan { status: i32, inner: Fake }
        impl Runner for Scan {
            fn run(&self, prog: &'static str, args: &[String], input: Option<&[u8]>, timeout: Duration) -> Result<std::process::Output, core::CoreError> {
                if prog == core::SCAN {
                    self.inner.calls.borrow_mut().push((prog.into(), args.to_vec()));
                    return Ok(std::process::Output { status: std::process::ExitStatus::from_raw(self.status), stdout: vec![], stderr: vec![] });
                }
                self.inner.run(prog, args, input, timeout)
            }
        }
        for kind in ["rpm", "flatpak"] {
            for verb in ["install", "update"] {
                for status in [0, 1 << 8, 2 << 8, 127 << 8, 9] {
                    let d = root();
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(d.path().join("var/lib/avalonos"), fs::Permissions::from_mode(0o755)).unwrap();
                    let runner = Scan { status, inner: fake() };
                    let result = execute(d.path(), &runner, verb, request(&["demo"], kind), 42);
                    let calls = runner.inner.calls.borrow();
                    assert_eq!(calls.first().map(|(p, _)| p.as_str()), Some(core::SCAN));
                    if status == 0 || status == 1 << 8 {
                        assert!(result.is_ok(), "kind={kind} verb={verb} status={status} err={result:?}");
                    } else {
                        assert_eq!(result.unwrap_err().code, "scan-failed");
                        assert!(!calls.iter().any(|(p, _)| p == core::DNF5 || p == core::FLATPAK), "package manager ran despite scan failure");
                    }
                }
            }
        }
    }
    #[test] fn transaction_failures_are_recorded_and_cannot_be_undone() {
        for kind in ["rpm", "flatpak"] {
            for (runner_error, expected_result, expected_error) in [(false, "failed", "transaction-failed"), (true, "unknown", "command-failed")] {
                let d = root();
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(d.path().join("var/lib/avalonos"), fs::Permissions::from_mode(0o755)).unwrap();
                let mut r = fake(); r.transaction_failure = Some(runner_error);
                let error = execute(d.path(), &r, "install", request(&["demo"], kind), 42).unwrap_err();
                assert_eq!(error.code, expected_error);
                let entries = history(&d); assert_eq!(entries.len(), 1);
                let entry = &entries[0];
                assert_eq!(entry["result"], expected_result); assert_eq!(entry["verb"], "install");
                assert_eq!(entry["names"], serde_json::json!(["demo"])); assert_eq!(entry["kind"], kind);
                assert_eq!(entry["uid"], 42); assert_eq!(entry["before"], serde_json::json!([]));
                assert!(entry["time"].as_u64().is_some());
                let calls = r.calls.borrow().len();
                let error = execute(d.path(), &r, "undo", undo_request(entry["id"].as_str().unwrap()), 42).unwrap_err();
                assert_eq!(error.code, "invalid-input"); assert_eq!(error.detail, "History entry cannot be undone");
                assert_eq!(r.calls.borrow().len(), calls);
            }
        }
    }
    #[test] fn legacy_history_can_be_undone_but_explicit_empty_result_cannot() {
        let d = root(); let r = fake();
        use std::os::unix::fs::PermissionsExt;
        let parent = d.path().join("var/lib/avalonos");
        let base = parent.join("software-center"); fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let path = base.join("history.jsonl");
        use std::io::Write;
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();
        writeln!(file, r#"{{"id":"1","verb":"install","names":["demo"],"kind":"flatpak","time":0,"before":[]}}"#).unwrap();
        writeln!(file, r#"{{"id":"2","verb":"install","names":["demo"],"kind":"flatpak","time":0,"before":[],"result":""}}"#).unwrap();
        drop(file);
        assert_eq!(execute(d.path(), &r, "undo", undo_request("2"), 42).unwrap_err().detail, "History entry cannot be undone");
        assert_eq!(execute(d.path(), &r, "undo", undo_request("1"), 42).unwrap()["message"], WARNING);
    }
    #[test] fn failure_history_append_cannot_mask_transaction_error() {
        for runner_error in [false, true] {
            let d = root();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(d.path().join("var/lib/avalonos"), fs::Permissions::from_mode(0o755)).unwrap();
            fs::write(d.path().join("var/lib/avalonos/software-center"), "block").unwrap();
            let mut r = fake(); r.transaction_failure = Some(runner_error);
            let error = execute(d.path(), &r, "install", request(&["demo"], "rpm"), 42).unwrap_err();
            assert_eq!(error.code, if runner_error { "command-failed" } else { "transaction-failed" });
            assert_eq!(error.detail, if runner_error { "Unable to run package manager" } else { "Package transaction failed" });
        }
    }
    #[test] fn verbs_and_undo() {
        let d = root(); let r = fake();
        let mut req = request(&["demo"], "rpm"); req.with_docs = Some(true);
        let result = execute(d.path(), &r, "install", req, 1000).unwrap();
        assert!(r.calls.borrow().iter().any(|(_, a)| a.contains(&"--setopt=tsflags=".into()) && !a.contains(&"--assumeno".into())));
        let id = result["history_id"].as_str().unwrap().to_string();
        let undo = Request { names: vec![], kind: None, with_docs: None, history_id: Some(id) };
        assert_eq!(execute(d.path(), &r, "undo", undo, 1000).unwrap()["message"], WARNING);
        let result = execute(d.path(), &r, "update", request(&["demo"], "rpm"), 1000).unwrap();
        let undo = Request { names: vec![], kind: None, with_docs: None, history_id: Some(result["history_id"].as_str().unwrap().into()) };
        execute(d.path(), &r, "undo", undo, 1000).unwrap();
        assert!(r.calls.borrow().iter().any(|(_, a)| a.contains(&"downgrade".into()) && a.contains(&"demo-0:1-1.x86_64".into())));
        let removed = execute(d.path(), &r, "remove", request(&["demo"], "rpm"), 1000).unwrap();
        let undo = Request { names: vec![], kind: None, with_docs: None, history_id: Some(removed["history_id"].as_str().unwrap().into()) };
        execute(d.path(), &r, "undo", undo, 1000).unwrap();
        for verb in ["install", "remove", "update"] { execute(d.path(), &r, verb, request(&["org.example.App/x86_64/stable"], "flatpak"), 1000).unwrap(); }
    }
    #[test] fn install_docs_choice_applies_to_preview_and_transaction() {
        for choice in [None, Some(false), Some(true)] {
            let d = root(); let r = fake(); let mut req = request(&["demo"], "rpm"); req.with_docs = choice;
            execute(d.path(), &r, "install", req, 42).unwrap();
            let expected = if choice == Some(true) { "--setopt=tsflags=" } else { "--setopt=tsflags=nodocs" };
            let calls = r.calls.borrow();
            let installs: Vec<_> = calls.iter().filter(|(p, a)| p == core::DNF5 && a.iter().any(|v| v == "install")).collect();
            assert_eq!(installs.len(), 2);
            assert!(installs.iter().all(|(_, a)| a.iter().any(|v| v == expected)));
            let history = fs::read_to_string(d.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
            let entries: Vec<serde_json::Value> = history.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
            assert_eq!(entries.len(), 1); assert_eq!(entries[0]["uid"], 42); assert_eq!(entries[0]["result"], "ok");
        }
    }
    #[test] fn history_failure_does_not_reverse_install() {
        let d = root(); fs::write(d.path().join("var/lib/avalonos/software-center"), "block").unwrap();
        let r = fake(); assert_eq!(execute(d.path(), &r, "install", request(&["demo"], "rpm"), 42).unwrap_err().code, "history-failed");
        assert!(r.calls.borrow().iter().any(|(_, a)| a.iter().any(|v| v == "install") && !a.iter().any(|v| v == "--assumeno")));
        assert!(!r.calls.borrow().iter().any(|(_, a)| a.iter().any(|v| v == "remove")));
    }
    #[test] fn untrusted_key_refuses_before_the_transaction() {
        let d = root();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(d.path().join("var/lib/avalonos"), fs::Permissions::from_mode(0o755)).unwrap();
        let mut r = fake();
        r.hostile_dump = true;
        let error = execute(d.path(), &r, "install", request(&["demo"], "rpm"), 42).unwrap_err();
        assert_eq!(error.code, "untrusted-key");
        assert_eq!(error.detail, sc_helper::repo_keys::untrusted_message("fedora", sc_helper::repo_keys::UNSUPPORTED_LOCATION));
        assert!(!r.calls.borrow().iter().any(|(p, a)| p == core::DNF5 && a.iter().any(|v| v == "install") && !a.iter().any(|v| v == "--assumeno")));
        assert!(!r.calls.borrow().iter().any(|(p, _)| p == sc_helper::repo_keys::GPG));
        let history = d.path().join("var/lib/avalonos/software-center/history.jsonl");
        assert!(!history.exists());
    }
    #[test] fn refusals() {
        let d = root(); let r = fake();
        assert_eq!(execute(d.path(), &r, "install", request(&["-bad"], "rpm"), 1000).unwrap_err().code, "invalid-input");
        assert_eq!(execute(d.path(), &r, "install", request(&["bad/ref/$"], "flatpak"), 1000).unwrap_err().code, "invalid-input");
        assert_eq!(execute(d.path(), &r, "remove", request(&["kernel-core"], "rpm"), 1000).unwrap_err().code, "protected");
        fs::create_dir_all(d.path().join("etc/dnf/protected.d")).unwrap(); fs::write(d.path().join("etc/dnf/protected.d/local.conf"), "demo*\n").unwrap();
        assert_eq!(execute(d.path(), &r, "remove", request(&["demo"], "rpm"), 1000).unwrap_err().code, "protected");
        let mut r = fake(); r.ambiguous = true;
        assert_eq!(execute(d.path(), &r, "install", request(&["demo"], "rpm"), 1000).unwrap_err().code, "invalid-input");
        r.ambiguous = false; r.replace = true;
        assert_eq!(execute(d.path(), &r, "install", request(&["demo"], "rpm"), 1000).unwrap_err().code, "replaces-system-package");
        assert_eq!(execute(d.path(), &r, "update", request(&["demo"], "rpm"), 1000).unwrap_err().code, "replaces-system-package");
        assert!(!d.path().join("var/lib/avalonos/software-center/history.jsonl").exists());
        assert!(serde_json::from_str::<Request>(r#"{"names":[],"extra":1}"#).is_err());
        assert_eq!(execute(d.path(), &r, "undo", Request { names: vec![], kind: None, with_docs: None, history_id: Some("../x".into()) }, 1000).unwrap_err().code, "invalid-input");
    }
}
