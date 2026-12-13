//! Resolve and apply the reviewed system update transaction.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;
use serde::{Deserialize, Serialize};
use crate::core::{self, CoreError, Runner};
use sc_helper::rpm_parse::{parse_rpm, token, repo, Rpm};

const TIMEOUT: Duration = Duration::from_secs(600);
const MAX_ITEMS: usize = 200;
const VERIFY_QF: &str = "--queryformat=%{full_nevra}\\t%{nevra}\\t%{from_repo}\\n";
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Flatpak { #[serde(rename = "ref")] reference: String, remote: String, current_commit: String, new_commit: String, more_access: Vec<String> }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Plan { rpm: Vec<Rpm>, flatpak: Vec<Flatpak>, sources: BTreeMap<String, usize>, third_party: Vec<String>, components: usize }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

trait LogSink { fn log(&self, message: &str); }
struct SystemLog;
fn write_log(message: &str, writer: &mut dyn Write, journal: impl FnOnce(&str)) {
    let clean: String = message.chars().map(|c| if c.is_control() { '?' } else { c }).collect();
    let _ = writeln!(writer, "{clean}");
    journal(&clean);
}
impl LogSink for SystemLog {
    fn log(&self, message: &str) {
        write_log(message, &mut io::stderr().lock(), |clean| {
            if let Ok(socket) = std::os::unix::net::UnixDatagram::unbound() {
                if socket.set_nonblocking(true).is_ok() {
                    let entry = format!("SYSLOG_IDENTIFIER=sc-update-all\nPRIORITY=3\nMESSAGE={clean}\n");
                    let _ = socket.send_to(entry.as_bytes(), "/run/systemd/journal/socket");
                }
            }
        });
    }
}

fn reference(s: &str) -> bool {
    let parts: Vec<_> = s.split('/').collect();
    parts.len() == 4 && ["app", "runtime"].contains(&parts[0]) && parts[1..].iter().all(|p| token(p, "", 255)) && s.len() <= 1024
}
fn commit(s: &str) -> bool { s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) }
fn output(runner: &dyn Runner, program: &'static str, args: Vec<String>, assumeno: bool) -> Result<String, CoreError> {
    let out = runner.run(program, &args, None, TIMEOUT)?;
    if !out.status.success() && !(assumeno && out.status.code() == Some(1)) { return Err(CoreError::Invalid("command failed")); }
    String::from_utf8(out.stdout).map_err(|_| CoreError::Invalid("invalid command output"))
}
fn args(items: &[&str]) -> Vec<String> { items.iter().map(|s| (*s).to_owned()).collect() }
fn dnf(items: &[&str]) -> Vec<String> {
    let mut a = args(&["-y", "--setopt=skip_if_unavailable=0", "--setopt=sslverify=1"]);
    a.extend(args(items)); a
}

fn metadata(text: &str) -> Result<BTreeSet<String>, CoreError> {
    let mut context = false; let mut out = BTreeSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') { context = line == "[Context]"; continue; }
        if !context || line.is_empty() || line.starts_with('#') { continue; }
        let (key, values) = line.split_once('=').ok_or(CoreError::Invalid("invalid metadata"))?;
        if !token(key, "", 128) { return Err(CoreError::Invalid("invalid permission key")); }
        for value in values.split(';').filter(|v| !v.is_empty()) {
            if value.len() > 1024 || value.chars().any(|c| c.is_control()) { return Err(CoreError::Invalid("invalid permission")); }
            out.insert(format!("{key}={value}"));
        }
    }
    Ok(out)
}
fn resolve(runner: &dyn Runner) -> Result<Plan, CoreError> {
    let rpm = parse_rpm(&output(runner, core::DNF5, dnf(&["upgrade", "--assumeno", "--"]), true)?).map_err(CoreError::Invalid)?;
    // Check both available built-in packages and the installed package's origin.
    for p in rpm.iter().filter(|p| p.repo.starts_with("avalonos-sc-")) {
        let available = output(runner, core::DNF5, dnf(&["repoquery", "--available", "--repo=fedora,updates,avalonos", "--queryformat=%{name}\\n", "--", &p.name]), false)?;
        if available.lines().any(|s| s.trim() == p.name) { return Err(CoreError::Invalid("source would replace a system package")); }
        let installed = output(runner, core::DNF5, dnf(&["repoquery", "--installed", "--queryformat=%{from_repo}\\n", "--", &p.name]), false)?;
        if installed.lines().any(|s| s.trim() != p.repo) { return Err(CoreError::Invalid("source would replace a system package")); }
    }
    let listing = output(runner, core::FLATPAK, args(&["remote-ls", "--system", "--updates", "--columns=ref,origin,commit"]), false)?;
    let mut flatpak = Vec::new();
    for line in listing.lines().filter(|l| !l.trim().is_empty()) {
        let fields: Vec<_> = line.split('\t').map(str::trim).collect();
        if fields.len() != 3 || !reference(fields[0]) || !repo(fields[1]) || !commit(fields[2]) { return Err(CoreError::Invalid("invalid flatpak listing")); }
        let (rf, remote, new) = (fields[0], fields[1], fields[2]);
        let current = output(runner, core::FLATPAK, args(&["info", "--system", "--show-commit", rf]), false)?.trim().to_owned();
        if !commit(&current) { return Err(CoreError::Invalid("invalid installed commit")); }
        let old = metadata(&output(runner, core::FLATPAK, args(&["info", "--system", "-m", rf]), false)?)?;
        let next = metadata(&output(runner, core::FLATPAK, args(&["remote-info", "--system", "-m", remote, rf]), false)?)?;
        let mut more_access: Vec<String> = next.difference(&old).filter(|s| !s.split_once('=').is_some_and(|(_, v)| v.starts_with('!'))).cloned().collect();
        more_access.extend(old.difference(&next).filter(|s| s.split_once('=').is_some_and(|(_, v)| v.starts_with('!'))).map(|s| format!("removed restriction: {s}")));
        more_access.sort();
        flatpak.push(Flatpak { reference: rf.into(), remote: remote.into(), current_commit: current, new_commit: new.into(), more_access });
        if flatpak.len() > MAX_ITEMS { return Err(CoreError::Invalid("too many flatpaks")); }
    }
    flatpak.sort();
    if flatpak.windows(2).any(|w| w[0].reference == w[1].reference) { return Err(CoreError::Invalid("duplicate flatpak")); }
    let mut sources = BTreeMap::new();
    for source in rpm.iter().map(|p| &p.repo).chain(flatpak.iter().map(|p| &p.remote)) {
        let count = sources.entry(source.clone()).or_insert(0usize);
        *count = count.checked_add(1).ok_or(CoreError::Invalid("source count overflow"))?;
    }
    let third_party = sources.keys().filter(|s| s.starts_with("avalonos-sc-")).cloned().collect();
    // RPM package classification is not available from the transaction table; count all RPMs as components.
    let components = rpm.len().checked_add(flatpak.iter().filter(|f| f.reference.starts_with("runtime/")).count()).ok_or(CoreError::Invalid("component count overflow"))?;
    Ok(Plan { rpm, flatpak, sources, third_party, components })
}

fn verify_installed<'a>(runner: &dyn Runner, expected: &'a [Rpm]) -> Result<(), (&'static str, &'a Rpm)> {
    for p in expected {
        let argv = dnf(&["repoquery", "--installed", VERIFY_QF, "--", &p.nevra]);
        let out = match output(runner, core::DNF5, argv, false) {
            Ok(text) => text,
            Err(_) => return Err(("query-failed", p)),
        };
        if out.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
            return Err(("invalid-output", p));
        }
        let lines: Vec<&str> = out.lines().collect();
        if lines.len() != 1 {
            return Err(("unexpected-row-count", p));
        }
        let fields: Vec<&str> = lines[0].split('\t').collect();
        if fields.len() != 3 {
            return Err(("invalid-output", p));
        }
        let (full_nevra, nevra, from_repo) = (fields[0].trim(), fields[1].trim(), fields[2].trim());
        if full_nevra != p.nevra && nevra != p.nevra {
            return Err(("nevra-mismatch", p));
        }
        if !repo(from_repo) || from_repo != p.repo {
            return Err(("repo-mismatch", p));
        }
    }
    Ok(())
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct Counts { updated: usize, failed: usize }
#[derive(Debug, Serialize, PartialEq, Eq)]
struct Outcome { rpm: Counts, flatpak: Counts, scan: core::ScanVerdict }
#[derive(Debug, PartialEq, Eq)]
struct ApplyReport { outcome: Outcome, verified: bool }
fn apply_with_log(runner: &dyn Runner, reviewed: &Plan, sink: &dyn LogSink) -> Result<Option<ApplyReport>, CoreError> {
    let scan = core::scan_gate(runner)?;
    let fresh = resolve(runner)?;
    if &fresh != reviewed { return Ok(None); }
    let mut result = Outcome { rpm: Counts { updated: 0, failed: 0 }, flatpak: Counts { updated: 0, failed: 0 }, scan };
    if !fresh.rpm.is_empty() {
        // Removal and replacement transactions cannot be expressed safely as pinned upgrades.
        if fresh.rpm.iter().any(|p| p.action != "upgrade" && p.action != "install") { return Err(CoreError::Invalid("unsupported transaction action")); }
        let mut argv = dnf(&["--setopt=cacheonly=metadata", "upgrade", "--"]);
        argv.extend(fresh.rpm.iter().map(|p| p.nevra.clone()));
        match runner.run(core::DNF5, &argv, None, TIMEOUT) {
            Ok(out) if out.status.success() => match verify_installed(runner, &fresh.rpm) {
                Ok(()) => result.rpm.updated = fresh.rpm.len(),
                Err((reason, pkg)) => {
                    result.rpm.failed = fresh.rpm.len();
                    result.flatpak.failed = fresh.flatpak.len();
                    sink.log(&format!(
                        "sc-update-all: post-transaction verification failed reason={reason} package={} expected_nevra={} expected_repo={}",
                        pkg.name, pkg.nevra, pkg.repo
                    ));
                    return Ok(Some(ApplyReport { outcome: result, verified: false }));
                }
            },
            _ => result.rpm.failed = fresh.rpm.len(),
        }
    }
    for p in &fresh.flatpak {
        let argv = vec!["update".into(), "--system".into(), "--noninteractive".into(), format!("--commit={}", p.new_commit), p.reference.clone()];
        match runner.run(core::FLATPAK, &argv, None, TIMEOUT) {
            Ok(out) if out.status.success() => result.flatpak.updated = result.flatpak.updated.saturating_add(1),
            _ => result.flatpak.failed = result.flatpak.failed.saturating_add(1),
        }
    }
    Ok(Some(ApplyReport { outcome: result, verified: true }))
}
fn apply_and_record(runner: &dyn Runner, root: &Path, uid: u32, plan: &Plan, sink: &dyn LogSink) -> i32 {
    match apply_with_log(runner, plan, sink) {
        Ok(None) => failure("plan-drift", "Updates changed; review them again", core::EXIT_DRIFT),
        Err(_) => failure("update-failed", "Unable to verify updates safely", core::EXIT_FAIL),
        Ok(Some(report)) => {
            let outcome = report.outcome;
            let ok = report.verified && outcome.rpm.failed == 0 && outcome.flatpak.failed == 0;
            let status = if !report.verified { "failed" } else if ok { "ok" } else { "partial" };
            let history = serde_json::json!({"verb":"update-all", "uid":uid, "plan":plan, "result":status, "outcome":outcome});
            let logged = core::history_append(root, &history).is_ok();
            let code = if !logged { "history-failed" } else { status };
            core::result(ok && logged, code, serde_json::json!(outcome));
            if ok && logged { core::EXIT_OK } else { core::EXIT_FAIL }
        }
    }
}
fn failure(code: &str, message: &str, exit: i32) -> i32 { core::result(false, code, serde_json::json!(message)); exit }
pub fn dispatch(runner: &dyn Runner, root: &Path, uid: u32, verb: &str) -> i32 {
    match verb {
        "update-all-plan" => {
            if core::read_request::<Empty>(4 * 1024 * 1024).is_err() { return failure("invalid-input", "Invalid request", core::EXIT_INVALID); }
            match resolve(runner) {
                Ok(plan) => { core::result(true, "ok", serde_json::json!(plan)); core::EXIT_OK }
                Err(_) => failure("resolve-failed", "Unable to resolve updates safely", core::EXIT_FAIL),
            }
        }
        "update-all" => {
            let plan = match core::read_request::<Plan>(4 * 1024 * 1024) {
                Ok(p) => p, Err(_) => return failure("invalid-input", "Invalid plan", core::EXIT_INVALID),
            };
            let _lock = match core::HelperLock::acquire(root) { Ok(lock) => lock, Err(_) => return failure("lock-failed", "Unable to acquire lock", core::EXIT_FAIL) };
            core::progress("Checking the reviewed updates");
            apply_and_record(runner, root, uid, &plan, &SystemLog)
        }
        _ => failure("invalid-input", "Unknown verb", core::EXIT_INVALID),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::fs;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};
    const TABLE: &str = "Package                 Arch       Version           Repository        Size\nUpgrading:\n bash                    x86_64     5.2.32-1.fc41    updates           2.0 MiB\n nano                    x86_64     8.1-1.fc41       fedora            800 KiB\n\nTransaction Summary:\n Upgrading: 2 packages\n";
    struct CaptureLog(RefCell<Vec<String>>);
    impl CaptureLog { fn new() -> Self { Self(RefCell::new(Vec::new())) } }
    impl LogSink for CaptureLog { fn log(&self, message: &str) { self.0.borrow_mut().push(message.to_owned()); } }
    enum VerifyMode { Match, NevraMismatch, RepoMismatch, Empty, QueryFail }
    struct Fake { calls: RefCell<Vec<(String, Vec<String>)>>, fail_update: bool, scan_rc: i32, verify: VerifyMode, table: &'static str }
    impl Runner for Fake {
        fn run(&self, prog: &'static str, argv: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
            self.calls.borrow_mut().push((prog.into(), argv.to_vec()));
            let is_update = prog == core::FLATPAK && argv.first().map(String::as_str) == Some("update");
            let is_verify = prog == core::DNF5 && argv.iter().any(|x| x == VERIFY_QF);
            if is_verify && matches!(self.verify, VerifyMode::QueryFail) {
                return Ok(Output { status: ExitStatus::from_raw(1 << 8), stdout: vec![], stderr: vec![] });
            }
            let text = if prog == core::DNF5 && argv.iter().any(|x| x == "--assumeno") { self.table.to_owned() }
                else if is_verify {
                    let target = argv.last().map(String::as_str).unwrap_or("");
                    match self.verify {
                        VerifyMode::Match => match target {
                            "bash-5.2.32-1.fc41.x86_64" => "bash-0:5.2.32-1.fc41.x86_64\tbash-5.2.32-1.fc41.x86_64\tupdates\n".into(),
                            "nano-8.1-1.fc41.x86_64" => "nano-0:8.1-1.fc41.x86_64\tnano-8.1-1.fc41.x86_64\tfedora\n".into(),
                            "curl-0:8.18.0-17.fc44.x86_64" => "curl-0:8.18.0-17.fc44.x86_64\tcurl-8.18.0-17.fc44.x86_64\tupdates\n".into(),
                            _ => String::new(),
                        },
                        VerifyMode::NevraMismatch => "bash-0:5.2.33-1.fc41.x86_64\tbash-5.2.33-1.fc41.x86_64\tupdates\n".into(),
                        VerifyMode::RepoMismatch => "bash-0:5.2.32-1.fc41.x86_64\tbash-5.2.32-1.fc41.x86_64\tavalonos-sc-other\n".into(),
                        VerifyMode::Empty => String::new(),
                        VerifyMode::QueryFail => String::new(),
                    }
                }
                else if prog == core::FLATPAK && argv.first().map(String::as_str) == Some("remote-ls") { format!("app/org.example.App/x86_64/stable\tflathub\t{}\n", "b".repeat(64)) }
                else if argv.iter().any(|x| x == "--show-commit") { "a".repeat(64) }
                else if argv.iter().any(|x| x == "-m") { "[Context]\nshared=network;\n".into() }
                else { String::new() };
            Ok(Output { status: ExitStatus::from_raw(if prog == core::SCAN { self.scan_rc << 8 } else if is_update && self.fail_update { 1 << 8 } else { 0 }), stdout: text.into_bytes(), stderr: vec![] })
        }
    }
    fn fake(fail_update: bool) -> Fake { Fake { calls: RefCell::new(Vec::new()), fail_update, scan_rc: 0, verify: VerifyMode::Match, table: TABLE } }
    fn apply(runner: &dyn Runner, reviewed: &Plan) -> Result<Option<Outcome>, CoreError> {
        Ok(apply_with_log(runner, reviewed, &CaptureLog::new())?.map(|r| r.outcome))
    }
    #[test] fn parses_dnf_54_transaction_table() {
        let p = parse_rpm(TABLE).unwrap();
        assert_eq!(p.len(), 2); assert_eq!(p[0].nevra, "bash-5.2.32-1.fc41.x86_64"); assert_eq!(p[0].repo, "updates");
        assert!(parse_rpm("Upgrading:\n bad row\nTransaction Summary:\n").is_err());
        assert!(parse_rpm("Error: failed").is_err());
    }
    #[test] fn real_dnf_54_replacing_rows_are_not_plan_items() {
        let rows = parse_rpm(include_str!("../tests/fixtures/dnf5-5.4.9-upgrade-assumeno.txt")).unwrap();
        let mut expected = [
            ("curl", "curl-0:8.18.0-17.fc44.x86_64", "upgrade"),
            ("dnf5", "dnf5-0:5.4.9.0-1.fc44.x86_64", "upgrade"),
            ("dnf5-plugins", "dnf5-plugins-0:5.4.9.0-1.fc44.x86_64", "upgrade"),
            ("fedora-release-common", "fedora-release-common-0:44-19.noarch", "upgrade"),
            ("fedora-release-container", "fedora-release-container-0:44-19.noarch", "upgrade"),
            ("fedora-release-identity-container", "fedora-release-identity-container-0:44-19.noarch", "upgrade"),
            ("gnutls", "gnutls-0:3.8.14-1.fc44.x86_64", "upgrade"),
            ("krb5-libs", "krb5-libs-0:1.22.3-1.fc44.x86_64", "upgrade"),
            ("libcurl", "libcurl-0:8.18.0-17.fc44.x86_64", "upgrade"),
            ("libdnf5", "libdnf5-0:5.4.9.0-1.fc44.x86_64", "upgrade"),
            ("libdnf5-cli", "libdnf5-cli-0:5.4.9.0-1.fc44.x86_64", "upgrade"),
            ("librepo", "librepo-0:1.22.1-1.fc44.x86_64", "upgrade"),
            ("p11-kit", "p11-kit-0:0.26.6-1.fc44.x86_64", "upgrade"),
            ("p11-kit-trust", "p11-kit-trust-0:0.26.6-1.fc44.x86_64", "upgrade"),
            ("rpm-sequoia", "rpm-sequoia-0:1.10.3-2.fc44.x86_64", "upgrade"),
            ("tpm2-tss", "tpm2-tss-0:4.1.7-1.fc44.x86_64", "upgrade"),
            ("tzdata", "tzdata-0:2026f-1.fc44.noarch", "upgrade"),
            ("vim-data", "vim-data-2:9.2.1302-3.fc44.noarch", "upgrade"),
            ("vim-minimal", "vim-minimal-2:9.2.1302-3.fc44.x86_64", "upgrade"),
            ("libdnf5-plugin-expired-pgp-keys", "libdnf5-plugin-expired-pgp-keys-0:5.4.9.0-1.fc44.x86_64", "install"),
        ];
        expected.sort();
        assert_eq!(rows.len(), expected.len());
        for ((name, nevra, action), row) in expected.iter().zip(&rows) {
            assert_eq!((&row.name[..], &row.nevra[..], &row.action[..], &row.repo[..]), (*name, *nevra, *action, "updates"));
        }
    }
    #[test] fn replacing_rows_are_strict() {
        let good = "Upgrading:
 pkg x86_64 1-1 updates 1 KiB
 replacing pkg x86_64 0-1 @System 1 KiB
Transaction Summary:
";
        assert_eq!(parse_rpm(good).unwrap().len(), 1);
        assert_eq!(parse_rpm(&good.replace("1 KiB\nTransaction", "1KiB\nTransaction")).unwrap().len(), 1);
        for bad in [
            "Upgrading:
 replacing pkg x86_64 0-1 repo 1 KiB
Transaction Summary:
".to_string(),
            good.replace("Upgrading:", "Installing:"),
            good.replace("@System 1 KiB", "@System 1 KiB extra"),
            good.replace("replacing pkg", "replacing p$g"),
            good.replace("@System", "@bad/repo"),
            good.replace("replacing pkg", "replacing p\0kg"),
            good.replace("replacing pkg", "replacing p\u{000b}kg"),
            good.replace(" replacing pkg", "\n replacing pkg"),
            good.replace("Transaction Summary:", "Mystery:
Transaction Summary:"),
        ] { assert!(parse_rpm(&bad).is_err(), "accepted {bad:?}"); }
        for (title, action) in [("Installing dependencies", "install"), ("Installing weak dependencies", "install"), ("Removing dependent packages", "remove"), ("Removing unused dependencies", "remove")] {
            let input = format!("{title}:\n pkg x86_64 1-1 updates 1 KiB\nTransaction Summary:\n");
            assert_eq!(parse_rpm(&input).unwrap()[0].action, action);
        }
        for title in ["Downgrading", "Reinstalling", "Replacing"] {
            assert_eq!(parse_rpm(&good.replace("Upgrading", title)).unwrap().len(), 1);
        }
    }
    #[test] fn third_party_origins_are_allowlisted_per_instance() {
        struct Origin(&'static str, &'static str);
        impl Runner for Origin {
            fn run(&self, prog: &'static str, argv: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
                let text = if prog == core::DNF5 && argv.iter().any(|s| s == "--assumeno") { "Upgrading:\n curl x86_64 1-1 avalonos-sc-test 1 KiB\nTransaction Summary:\n" }
                    else if argv.iter().any(|s| s == "--queryformat=%{name}\\n") { self.0 }
                    else if argv.iter().any(|s| s == "--queryformat=%{from_repo}\\n") { self.1 } else { "" };
                Ok(Output { status: ExitStatus::from_raw(0), stdout: text.as_bytes().to_vec(), stderr: vec![] })
            }
        }
        assert!(resolve(&Origin("other\ncurl\n", "")).is_err());
        for origin in ["e33125d85c654555a7face5fa3ab1e20\n", "rpmfusion\n", "fedora-cisco-openh264\n", "avalonos-sc-test\nupdates\n"] { assert!(resolve(&Origin("other\nother\n", origin)).is_err()); }
        assert!(resolve(&Origin("other\n", "avalonos-sc-test\navalonos-sc-test\n")).is_ok());
    }
    #[test] fn apply_uses_metadata_cacheonly_and_verifies_installed() {
        let mut f = fake(false);
        f.table = "Package Arch Version Repository Size\nUpgrading:\n curl x86_64 0:8.18.0-17.fc44 updates 480.1 KiB\nTransaction Summary:\n";
        let plan = resolve(&f).unwrap();
        let log = CaptureLog::new();
        let report = apply_with_log(&f, &plan, &log).unwrap().unwrap();
        assert!(report.verified);
        assert_eq!(report.outcome.rpm, Counts { updated: 1, failed: 0 });
        assert!(log.0.borrow().is_empty());
        let calls = f.calls.borrow();
        let apply_call = calls.iter().find(|(p, a)| p == core::DNF5 && a.iter().any(|x| x == "upgrade") && !a.iter().any(|x| x == "--assumeno")).unwrap();
        assert!(apply_call.1.iter().any(|x| x == "--setopt=cacheonly=metadata"));
        assert!(!apply_call.1.iter().any(|x| x == "--cacheonly"));
        assert!(calls.iter().any(|(p, a)| p == core::DNF5 && a.iter().any(|x| x == VERIFY_QF) && a.last().map(String::as_str) == Some("curl-0:8.18.0-17.fc44.x86_64")));
    }
    #[test] fn post_transaction_mismatch_fails_closed_and_logs() {
        for (mode, expected_reason) in [
            (VerifyMode::NevraMismatch, "nevra-mismatch"),
            (VerifyMode::RepoMismatch, "repo-mismatch"),
            (VerifyMode::Empty, "unexpected-row-count"),
            (VerifyMode::QueryFail, "query-failed"),
        ] {
            let mut f = fake(false);
            let plan = resolve(&f).unwrap();
            f.calls.borrow_mut().clear();
            f.verify = mode;
            let log = CaptureLog::new();
            let d = tempfile::tempdir().unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::create_dir_all(d.path().join("var/lib/avalonos")).unwrap();
            fs::set_permissions(d.path().join("var/lib/avalonos"), fs::Permissions::from_mode(0o755)).unwrap();
            let exit = apply_and_record(&f, d.path(), 1000, &plan, &log);
            assert_eq!(exit, core::EXIT_FAIL);
            let logs = log.0.borrow();
            assert_eq!(logs.len(), 1);
            assert!(logs[0].contains("post-transaction verification failed"));
            assert!(logs[0].contains(expected_reason));
            assert!(!f.calls.borrow().iter().any(|(p, a)| *p == core::FLATPAK && a.first().map(String::as_str) == Some("update")));
            let history_text = fs::read_to_string(d.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
            let entry: serde_json::Value = serde_json::from_str(history_text.trim()).unwrap();
            assert_eq!(entry["result"], "failed");
            assert_eq!(entry["outcome"]["rpm"]["updated"], 0);
            assert_eq!(entry["outcome"]["rpm"]["failed"], 2);
        }
    }
    #[test] fn write_log_sanitizes_control_characters() {
        let mut buf = Vec::new();
        let mut captured = String::new();
        write_log("line1\nline2\x1b[31m", &mut buf, |s| captured = s.to_owned());
        assert_eq!(captured, "line1?line2?[31m");
        assert_eq!(String::from_utf8(buf).unwrap(), "line1?line2?[31m\n");
    }
    #[test] fn drift_stops_all_mutations() {
        let f = fake(false); let mut plan = resolve(&f).unwrap(); plan.rpm[0].nevra.push('x');
        f.calls.borrow_mut().clear(); assert!(apply(&f, &plan).unwrap().is_none());
        assert!(!f.calls.borrow().iter().any(|(p, a)| (*p == core::FLATPAK && a.first().map(String::as_str) == Some("update")) || (*p == core::DNF5 && a.iter().any(|x| x == "upgrade") && !a.iter().any(|x| x == "--assumeno"))));
    }
    #[test] fn reports_each_ecosystem() {
        let f = fake(true); let plan = resolve(&f).unwrap(); let out = apply(&f, &plan).unwrap().unwrap();
        assert_eq!(out, Outcome { rpm: Counts { updated: 2, failed: 0 }, flatpak: Counts { updated: 0, failed: 1 }, scan: core::ScanVerdict::Pass });
    }
    #[test] fn scan_warning_proceeds_and_failure_stops_before_dnf() {
        let mut f = fake(false); let plan = resolve(&f).unwrap();
        f.calls.borrow_mut().clear(); f.scan_rc = 1;
        let out = apply(&f, &plan).unwrap().unwrap();
        assert_eq!(serde_json::to_value(&out).unwrap()["scan"], "warn");
        assert!(f.calls.borrow().iter().any(|(p, a)| p == core::DNF5 && a.iter().any(|x| x == "upgrade") && !a.iter().any(|x| x == "--assumeno")));
        f.calls.borrow_mut().clear(); f.scan_rc = 2;
        assert!(matches!(apply(&f, &plan), Err(CoreError::ScanError)));
        assert!(!f.calls.borrow().iter().any(|(p, _)| p == core::DNF5));
    }
    #[test] fn permissions_diff_and_schema() {
        let old = metadata("[Context]\nshared=network;\n").unwrap();
        let new = metadata("[Context]\nshared=network;ipc;\n").unwrap();
        assert_eq!(new.difference(&old).cloned().collect::<Vec<_>>(), vec!["shared=ipc"]);
        assert!(serde_json::from_str::<Empty>("{\"extra\":1}").is_err());
    }
}
