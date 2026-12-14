//! Resolve and apply the reviewed system update transaction.
// Included by both sc-update-all and sc-update-list. Each binary uses a
// different subset, the same way core.rs does.
#![allow(dead_code)]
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
    if program == core::DNF5 && sc_helper::avalonos_repo_failed(&out.stdout, &out.stderr) { return Err(CoreError::Invalid("avalonos repository failed")); }
    if !out.status.success() && !(assumeno && out.status.code() == Some(1)) { return Err(CoreError::Invalid("command failed")); }
    String::from_utf8(out.stdout).map_err(|_| CoreError::Invalid("invalid command output"))
}
fn args(items: &[&str]) -> Vec<String> { items.iter().map(|s| (*s).to_owned()).collect() }
fn dnf(items: &[&str]) -> Vec<String> {
    let mut a = args(&["--setopt=avalonos.skip_if_unavailable=0", "--setopt=sslverify=1"]);
    if items.contains(&"repoquery") { a.push("--assumeno".into()); }
    else if !items.contains(&"--assumeno") { a.push("--setopt=metadata_expire=never".into()); a.push("-y".into()); }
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
fn require_trusted(runner: &dyn Runner, selection: &[String]) -> Result<(), CoreError> {
    sc_helper::repo_keys::ensure_trusted_for(|prog, args| {
        let owned: Vec<String> = args.iter().copied().map(str::to_owned).collect();
        let out = runner.run(prog, &owned, None, TIMEOUT).map_err(|_| ())?;
        if !out.status.success() { return Err(()); }
        Ok(out.stdout)
    }, selection).map_err(|error| CoreError::Untrusted(error.message))
}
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
        let selection = sc_helper::repository_arguments(&argv).map_err(CoreError::Invalid)?;
        require_trusted(runner, &selection)?;
        let refresh = sc_helper::metadata_refresh_args(&selection);
        let out = runner.run(core::DNF5, &refresh, None, TIMEOUT)?;
        if !sc_helper::metadata_refresh_ok(&out) { return Err(CoreError::Invalid("repository metadata refresh refused")); }
        match runner.run(core::DNF5, &argv, None, TIMEOUT) {
            Ok(out) if out.status.success() && sc_helper::avalonos_repo_failed(&out.stdout, &out.stderr) => {
                result.rpm.failed = fresh.rpm.len();
                result.flatpak.failed = fresh.flatpak.len();
                sink.log("sc-update-all: avalonos repository failed during transaction");
                return Ok(Some(ApplyReport { outcome: result, verified: false }));
            }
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
        Err(CoreError::Untrusted(message)) => failure("untrusted-key", &message, core::EXIT_FAIL),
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

const DETAIL_MAX: usize = 64 * 1024;
const INSTALLED_QF: &str = "--queryformat=%{name}\\t%{arch}\\t%{evr}\\n";
const UPGRADES_QF: &str = "--queryformat=%{name}\\t%{arch}\\t%{evr}\\t%{repoid}\\n";

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PendingPackage {
    pub name: String,
    pub arch: String,
    pub installed_evr: String,
    pub available_evr: String,
    pub repo: String,
    pub action: String,
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PendingList { pub count: usize, pub packages: Vec<PendingPackage> }
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListRequest {}

pub fn parse_list_request(bytes: &[u8]) -> Result<(), CoreError> {
    if bytes.len() > 4096 { return Err(CoreError::Invalid("request too large")); }
    let _: ListRequest = serde_json::from_slice(bytes)?;
    Ok(())
}

pub fn list_failure(err: CoreError) -> (&'static str, &'static str, i32) {
    match err {
        CoreError::OutputLimit => ("output-limit", "output limit exceeded", core::EXIT_FAIL),
        CoreError::Timeout => ("resolve-failed", "timed out", core::EXIT_FAIL),
        CoreError::Unauthorized => ("unauthorized", "Caller authorization failed", core::EXIT_FAIL),
        CoreError::Invalid("avalonos repository failed") | CoreError::Invalid("command failed") => ("resolve-failed", "Unable to query updates; check the avalonos repository", core::EXIT_FAIL),
        CoreError::Json(_) => ("invalid-input", "Invalid request", core::EXIT_INVALID),
        CoreError::Invalid(msg) if msg == "request too large" || msg == "request limit" => ("invalid-input", "Invalid request", core::EXIT_INVALID),
        _ => ("resolve-failed", "Unable to resolve updates safely", core::EXIT_FAIL),
    }
}

// RPM epoch/version/release comparison. Copied from the daemon join so an
// installonly package keeps its newest installed EVR. A leading epoch is part
// of the value: 1:1.0-1 is newer than 0:1.0-1 and is not equal to 2:1.0-1.
fn rpmvercmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    loop {
        while i < a.len() && !a[i].is_ascii_alphanumeric() && a[i] != b'~' && a[i] != b'^' { i += 1; }
        while j < b.len() && !b[j].is_ascii_alphanumeric() && b[j] != b'~' && b[j] != b'^' { j += 1; }
        if a.get(i) == Some(&b'~') || b.get(j) == Some(&b'~') {
            if a.get(i) != Some(&b'~') { return Ordering::Greater; }
            if b.get(j) != Some(&b'~') { return Ordering::Less; }
            i += 1; j += 1; continue;
        }
        if a.get(i) == Some(&b'^') || b.get(j) == Some(&b'^') {
            if i == a.len() { return Ordering::Less; }
            if j == b.len() { return Ordering::Greater; }
            if a[i] != b'^' { return Ordering::Greater; }
            if b[j] != b'^' { return Ordering::Less; }
            i += 1; j += 1; continue;
        }
        if i == a.len() || j == b.len() { return (a.len() - i).cmp(&(b.len() - j)); }
        let numeric = a[i].is_ascii_digit();
        let (start_i, start_j) = (i, j);
        while i < a.len() && if numeric { a[i].is_ascii_digit() } else { a[i].is_ascii_alphabetic() } { i += 1; }
        while j < b.len() && if numeric { b[j].is_ascii_digit() } else { b[j].is_ascii_alphabetic() } { j += 1; }
        if j == start_j { return if numeric { Ordering::Greater } else { Ordering::Less }; }
        let (mut x, mut y) = (&a[start_i..i], &b[start_j..j]);
        if numeric {
            while x.first() == Some(&b'0') { x = &x[1..]; }
            while y.first() == Some(&b'0') { y = &y[1..]; }
            let cmp = x.len().cmp(&y.len()); if cmp != Ordering::Equal { return cmp; }
        }
        let cmp = x.cmp(y); if cmp != Ordering::Equal { return cmp; }
    }
}
fn evrcmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn parts(s: &str) -> (&str, &str, &str) {
        let (epoch, vr) = s.split_once(':').unwrap_or(("0", s));
        let (version, release) = vr.rsplit_once('-').unwrap_or((vr, ""));
        (epoch, version, release)
    }
    let (ae, av, ar) = parts(a); let (be, bv, br) = parts(b);
    rpmvercmp(ae, be).then_with(|| rpmvercmp(av, bv)).then_with(|| rpmvercmp(ar, br))
}

fn query_rows(text: &str, width: usize) -> Result<Vec<Vec<String>>, CoreError> {
    if text.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
        return Err(CoreError::Invalid("invalid command output"));
    }
    let mut rows = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() { continue; }
        let fields: Vec<String> = line.split('\t').map(|s| s.trim().to_owned()).collect();
        if fields.len() != width || fields.iter().any(|f| f.is_empty()) {
            return Err(CoreError::Invalid("invalid command output"));
        }
        rows.push(fields);
    }
    Ok(rows)
}
fn valid_nevra_fields(name: &str, arch: &str, evr: &str) -> bool {
    sc_helper::valid_names(&[name.to_owned()]) && token(arch, "", 64) && token(evr, ":~^", 255)
}
fn parse_installed(text: &str) -> Result<BTreeMap<(String, String), String>, CoreError> {
    let mut map: BTreeMap<(String, String), String> = BTreeMap::new();
    for fields in query_rows(text, 3)? {
        let (name, arch, evr) = (&fields[0], &fields[1], &fields[2]);
        if !valid_nevra_fields(name, arch, evr) { return Err(CoreError::Invalid("invalid command output")); }
        let key = (name.to_string(), arch.to_string());
        let replace = match map.get(&key) {
            Some(old) => evrcmp(evr, old).is_gt(),
            None => true,
        };
        if replace { map.insert(key, evr.to_string()); }
    }
    Ok(map)
}
fn parse_upgrades(text: &str) -> Result<BTreeMap<(String, String), (String, String)>, CoreError> {
    let mut map = BTreeMap::new();
    for fields in query_rows(text, 4)? {
        let (name, arch, evr, repoid) = (&fields[0], &fields[1], &fields[2], &fields[3]);
        if !valid_nevra_fields(name, arch, evr) || !repo(repoid) { return Err(CoreError::Invalid("invalid command output")); }
        let key = (name.clone(), arch.clone());
        if map.contains_key(&key) { return Err(CoreError::Invalid("duplicate EVR")); }
        map.insert(key, (evr.clone(), repoid.clone()));
    }
    Ok(map)
}
fn finish_list(packages: Vec<PendingPackage>) -> Result<PendingList, CoreError> {
    if packages.len() > MAX_ITEMS || packages.iter().any(|p| p.action != "upgrade") {
        return Err(CoreError::Invalid("invalid update list"));
    }
    let list = PendingList { count: packages.len(), packages };
    if list.count != list.packages.len() { return Err(CoreError::Invalid("invalid update list")); }
    let bytes = serde_json::to_vec(&list)?;
    if bytes.len() > DETAIL_MAX { return Err(CoreError::OutputLimit); }
    Ok(list)
}

/// Pending RPM upgrades from the same solver as update-all, with repoquery EVRs.
/// `dispatch` does not call this. The list binary does.
pub fn list_pending(runner: &dyn Runner) -> Result<PendingList, CoreError> {
    core::scan_gate(runner)?;
    let rpm = parse_rpm(&output(runner, core::DNF5, dnf(&["upgrade", "--assumeno", "--"]), true)?).map_err(CoreError::Invalid)?;
    let installed = parse_installed(&output(runner, core::DNF5, dnf(&["repoquery", "--installed", INSTALLED_QF]), false)?)?;
    let upgrades = parse_upgrades(&output(runner, core::DNF5, dnf(&["repoquery", "--upgrades", "--latest-limit=1", UPGRADES_QF]), false)?)?;
    let mut seen = BTreeSet::new();
    let mut packages = Vec::new();
    for rpm in rpm.iter().filter(|p| p.action == "upgrade") {
        let key = (rpm.name.clone(), rpm.arch.clone());
        if !seen.insert(key.clone()) { return Err(CoreError::Invalid("duplicate EVR")); }
        let installed_evr = installed.get(&key).cloned().ok_or(CoreError::Invalid("missing installed package"))?;
        let (available_evr, repo_id) = upgrades.get(&key).cloned().ok_or(CoreError::Invalid("missing upgrade"))?;
        let solver_evr = rpm.nevra.strip_prefix(&format!("{}-", rpm.name))
            .and_then(|s| s.strip_suffix(&format!(".{}", rpm.arch)))
            .ok_or(CoreError::Invalid("invalid solver package"))?;
        fn normalized_evr(evr: &str) -> ( &str, &str ) {
            evr.split_once(':').unwrap_or(("0", evr))
        }
        if normalized_evr(solver_evr) != normalized_evr(&available_evr) || rpm.repo != repo_id {
            return Err(CoreError::Invalid("solver candidate mismatch"));
        }
        packages.push(PendingPackage { name: rpm.name.clone(), arch: rpm.arch.clone(), installed_evr, available_evr, repo: repo_id, action: "upgrade".into() });
    }
    finish_list(packages)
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
    struct Fake { calls: RefCell<Vec<(String, Vec<String>)>>, fail_update: bool, scan_rc: i32, verify: VerifyMode, table: String, installed_qf: String, upgrades_qf: String, fail_listing: bool, hostile_dump: bool }
    impl Runner for Fake {
        fn run(&self, prog: &'static str, argv: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
            if prog == core::DNF5 {
                assert!(argv.iter().any(|arg| arg == "--setopt=avalonos.skip_if_unavailable=0"), "missing override: {argv:?}");
            }
            self.calls.borrow_mut().push((prog.into(), argv.to_vec()));
            if argv.iter().any(|arg| arg == sc_helper::repo_keys::DUMP_ARG) {
                let stdout = if self.hostile_dump {
                    b"======== \"fedora\" repository configuration: ========\nenabled = 1\ngpgkey = https://example.invalid/key\n".to_vec()
                } else {
                    sc_helper::repo_keys::BENIGN_DUMP.as_bytes().to_vec()
                };
                return Ok(Output { status: ExitStatus::from_raw(0), stdout, stderr: vec![] });
            }
            let is_update = prog == core::FLATPAK && argv.first().map(String::as_str) == Some("update");
            let is_verify = prog == core::DNF5 && argv.iter().any(|x| x == VERIFY_QF);
            let listing_failed = prog == core::FLATPAK && argv.first().map(String::as_str) == Some("remote-ls") && self.fail_listing;
            if is_verify && matches!(self.verify, VerifyMode::QueryFail) {
                return Ok(Output { status: ExitStatus::from_raw(1 << 8), stdout: vec![], stderr: vec![] });
            }
            let text = if prog == core::DNF5 && argv.iter().any(|x| x == "upgrade") && argv.iter().any(|x| x == "--assumeno") { self.table.clone() }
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
                else if prog == core::DNF5 && argv.iter().any(|x| x == "--upgrades") { self.upgrades_qf.clone() }
                else if prog == core::DNF5 && argv.iter().any(|x| x == "--installed") && argv.iter().any(|x| x.contains("%{evr}")) { self.installed_qf.clone() }
                else if prog == core::FLATPAK && argv.first().map(String::as_str) == Some("remote-ls") { format!("app/org.example.App/x86_64/stable\tflathub\t{}\n", "b".repeat(64)) }
                else if argv.iter().any(|x| x == "--show-commit") { "a".repeat(64) }
                else if argv.iter().any(|x| x == "-m") { "[Context]\nshared=network;\n".into() }
                else { String::new() };
            Ok(Output { status: ExitStatus::from_raw(if prog == core::SCAN { self.scan_rc << 8 } else if is_update && self.fail_update || listing_failed { 1 << 8 } else { 0 }), stdout: text.into_bytes(), stderr: vec![] })
        }
    }
    fn fake(fail_update: bool) -> Fake { Fake { calls: RefCell::new(Vec::new()), fail_update, scan_rc: 0, verify: VerifyMode::Match, table: TABLE.to_owned(), installed_qf: String::new(), upgrades_qf: String::new(), fail_listing: false, hostile_dump: false } }
    fn apply(runner: &dyn Runner, reviewed: &Plan) -> Result<Option<Outcome>, CoreError> {
        Ok(apply_with_log(runner, reviewed, &CaptureLog::new())?.map(|r| r.outcome))
    }
    #[test] fn dnf_repo_loading_argv_always_overrides_skip() {
        for tail in [
            &["upgrade", "--assumeno", "--"][..],
            &["repoquery", "--available", "--repo=fedora,updates,avalonos"],
            &["repoquery", "--installed", INSTALLED_QF],
            &["repoquery", "--upgrades", "--latest-limit=1", UPGRADES_QF],
            &["repoquery", "--installed", VERIFY_QF],
            &["upgrade", "--"],
        ] {
            let argv = dnf(tail);
            assert_eq!(argv.first().map(String::as_str), Some("--setopt=avalonos.skip_if_unavailable=0"));
            let selection = sc_helper::repository_arguments(&argv).unwrap();
            let refresh = sc_helper::metadata_refresh_args(&selection);
            assert!(refresh.iter().any(|arg| arg == "--setopt=avalonos.skip_if_unavailable=0"));
        }
    }
    #[test] fn list_scans_before_fixed_dnf_queries_and_stops_on_fatal_scan() {
        let mut f = fake(false); f.scan_rc = 2;
        assert!(list_pending(&f).is_err());
        assert!(f.calls.borrow().iter().all(|(program, _)| program != core::DNF5));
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
                let text = if prog == core::DNF5 && argv.iter().any(|s| s == "upgrade") && argv.iter().any(|s| s == "--assumeno") { "Upgrading:\n curl x86_64 1-1 avalonos-sc-test 1 KiB\nTransaction Summary:\n" }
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
        f.table = "Package Arch Version Repository Size\nUpgrading:\n curl x86_64 0:8.18.0-17.fc44 updates 480.1 KiB\nTransaction Summary:\n".to_owned();
        let plan = resolve(&f).unwrap();
        let log = CaptureLog::new();
        let report = apply_with_log(&f, &plan, &log).unwrap().unwrap();
        assert!(report.verified);
        assert_eq!(report.outcome.rpm, Counts { updated: 1, failed: 0 });
        assert!(log.0.borrow().is_empty());
        let calls = f.calls.borrow();
        let apply_call = calls.iter().find(|(p, a)| p == core::DNF5 && a.iter().any(|x| x == "upgrade") && !a.iter().any(|x| x == "--assumeno")).unwrap();
        let index = calls.iter().position(|(_, a)| a == &apply_call.1).unwrap();
        assert_eq!(calls[index - 1].1, args(sc_helper::METADATA_REFRESH));
        assert!(apply_call.1.iter().any(|x| x == "--setopt=metadata_expire=never"));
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
    #[test] fn transaction_repository_diagnostic_stops_flatpak() {
        struct Diagnostic { inner: Fake, message: &'static str }
        impl Runner for Diagnostic {
            fn run(&self, p: &'static str, a: &[String], i: Option<&[u8]>, t: Duration) -> Result<Output, CoreError> {
                let mut out = self.inner.run(p, a, i, t)?;
                if p == core::DNF5 && a.iter().any(|v| v == "-y") { out.stderr = self.message.as_bytes().to_vec(); }
                Ok(out)
            }
        }
        for (id, verified) in [("avalonos", false), ("avalonos-testing", true)] {
            let message = if id == "avalonos" { "Error loading repo \"avalonos\" (skipping due to \"skip_if_unavailable=true\"):\n" } else { "Error loading repo \"avalonos-testing\" (skipping due to \"skip_if_unavailable=true\"):\n" };
            let runner = Diagnostic { inner: fake(false), message };
            let plan = resolve(&runner).unwrap();
            let report = apply_with_log(&runner, &plan, &CaptureLog::new()).unwrap().unwrap();
            assert_eq!(report.verified, verified);
            if !verified { assert!(!runner.inner.calls.borrow().iter().any(|(p, a)| p == core::FLATPAK && a.first().map(String::as_str) == Some("update"))); }
        }
    }
    #[test] fn metadata_refusal_stops_transaction() {
        struct Refusal(Fake);
        impl Runner for Refusal {
            fn run(&self, p: &'static str, a: &[String], i: Option<&[u8]>, t: Duration) -> Result<Output, CoreError> {
                let mut out = self.0.run(p, a, i, t)?;
                if a.iter().any(|v| v == "makecache") { out.stderr = b"Importing OpenPGP key\n".to_vec(); }
                Ok(out)
            }
        }
        let runner = Refusal(fake(false));
        let plan = resolve(&runner).unwrap();
        assert!(apply_with_log(&runner, &plan, &CaptureLog::new()).is_err());
        assert!(!runner.0.calls.borrow().iter().any(|(_, a)| a.iter().any(|v| v == "-y")));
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
    #[test] fn untrusted_key_refuses_before_upgrade() {
        let mut f = fake(false);
        f.hostile_dump = true;
        let plan = resolve(&f).unwrap();
        let err = apply_with_log(&f, &plan, &CaptureLog::new()).unwrap_err();
        assert!(matches!(err, CoreError::Untrusted(message) if message == sc_helper::repo_keys::untrusted_message("fedora", sc_helper::repo_keys::UNSUPPORTED_LOCATION)));
        assert!(!f.calls.borrow().iter().any(|(p, a)| p == core::DNF5 && a.iter().any(|x| x == "upgrade") && !a.iter().any(|x| x == "--assumeno")));
        assert!(!f.calls.borrow().iter().any(|(p, _)| p == sc_helper::repo_keys::GPG));
    }
    #[test] fn permissions_diff_and_schema() {
        let old = metadata("[Context]\nshared=network;\n").unwrap();
        let new = metadata("[Context]\nshared=network;ipc;\n").unwrap();
        assert_eq!(new.difference(&old).cloned().collect::<Vec<_>>(), vec!["shared=ipc"]);
        assert!(serde_json::from_str::<Empty>("{\"extra\":1}").is_err());
    }
    fn short_failure(err: CoreError) {
        let (code, detail, exit) = list_failure(err);
        assert!(!code.is_empty());
        assert!(!detail.contains('[') && !detail.contains("packages") && detail.len() < 80);
        assert!(exit == core::EXIT_FAIL || exit == core::EXIT_INVALID);
    }
    #[test] fn list_request_rejects_extra_keys_and_oversize() {
        assert!(parse_list_request(b"{}").is_ok());
        assert!(parse_list_request(br#"{"extra":1}"#).is_err());
        assert!(parse_list_request(&vec![b' '; 4097]).is_err());
        short_failure(CoreError::Json(serde_json::from_str::<serde_json::Value>("").unwrap_err()));
        short_failure(CoreError::Invalid("request too large"));
    }
    #[test] fn empty_plan_is_a_zero_list_and_still_queries() {
        let mut f = fake(false);
        f.table = "Nothing to do.\n".into();
        let list = list_pending(&f).unwrap();
        assert_eq!(list.count, 0);
        assert!(list.packages.is_empty());
        let calls = f.calls.borrow();
        assert!(calls.iter().any(|(p, a)| p == core::DNF5 && a == &dnf(&["repoquery", "--installed", INSTALLED_QF])));
        assert!(calls.iter().any(|(p, a)| p == core::DNF5 && a == &dnf(&["repoquery", "--upgrades", "--latest-limit=1", UPGRADES_QF])));
    }
    #[test] fn repoquery_evr_keeps_epoch_that_the_table_omits() {
        let mut f = fake(false);
        f.table = "Package Arch Version Repository Size\nUpgrading:\n openssl-libs x86_64 1:3.5.1-3.fc44 updates 1.0 MiB\nTransaction Summary:\n".into();
        f.installed_qf = "openssl-libs\tx86_64\t1:3.5.1-1.fc44\n".into();
        f.upgrades_qf = "openssl-libs\tx86_64\t1:3.5.1-3.fc44\tupdates\n".into();
        let list = list_pending(&f).unwrap();
        assert_eq!(list.count, 1);
        assert_eq!(list.packages[0].available_evr, "1:3.5.1-3.fc44");
        assert_eq!(list.packages[0].installed_evr, "1:3.5.1-1.fc44");
        assert_eq!(list.packages[0].repo, "updates");
        assert_eq!(list.packages[0].action, "upgrade");
        let calls = f.calls.borrow();
        let installed = dnf(&["repoquery", "--installed", INSTALLED_QF]);
        let upgrades = dnf(&["repoquery", "--upgrades", "--latest-limit=1", UPGRADES_QF]);
        assert!(calls.iter().any(|(p, a)| p == core::DNF5 && a == &installed));
        assert!(calls.iter().any(|(p, a)| p == core::DNF5 && a == &upgrades));
        assert!(installed.iter().chain(upgrades.iter()).all(|arg| arg != "openssl-libs"));
        assert!(calls.iter().filter(|(p, a)| p == core::DNF5 && a.iter().any(|x| x == "upgrade")).all(|(_, a)| a.iter().any(|x| x == "--assumeno")));
    }
    #[test] fn query_arguments_and_solver_identity_are_checked() {
        let query = dnf(&["repoquery", "--upgrades"]);
        assert!(query.iter().any(|a| a == "--assumeno"));
        assert!(!query.iter().any(|a| a == "-y"));
        assert!(dnf(&["upgrade", "--"]).iter().any(|a| a == "-y"));
        let mut f = fake(false);
        f.table = "Upgrading:\n pkg x86_64 0:2-1 updates 1 KiB\nTransaction Summary:\n".into();
        f.installed_qf = "pkg\tx86_64\t1-1\n".into();
        f.upgrades_qf = "pkg\tx86_64\t2-1\tupdates\n".into();
        assert!(list_pending(&f).is_ok());
        for candidate in ["3-1\tupdates", "1:2-1\tupdates", "2-1\tfedora"] {
            f.upgrades_qf = format!("pkg\tx86_64\t{candidate}\n");
            assert!(list_pending(&f).is_err());
        }
    }
    #[test] fn installonly_keeps_newest_installed_evr() {
        let mut f = fake(false);
        f.table = "Upgrading:\n kernel-core x86_64 0:6.17.8-300.fc44 updates 1 MiB\nTransaction Summary:\n".into();
        f.installed_qf = "kernel-core\tx86_64\t0:6.17.4-300.fc44\nkernel-core\tx86_64\t0:6.17.7-300.fc44\n".into();
        f.upgrades_qf = "kernel-core\tx86_64\t0:6.17.8-300.fc44\tupdates\n".into();
        let list = list_pending(&f).unwrap();
        assert_eq!(list.packages[0].installed_evr, "0:6.17.7-300.fc44");
        f.installed_qf = "pkg\tx86_64\t0:1.0-1\npkg\tx86_64\t1:1.0-1\n".into();
        f.table = "Upgrading:\n pkg x86_64 1:1.0-2 updates 1 KiB\nTransaction Summary:\n".into();
        f.upgrades_qf = "pkg\tx86_64\t1:1.0-2\tupdates\n".into();
        assert_eq!(list_pending(&f).unwrap().packages[0].installed_evr, "1:1.0-1");
    }
    #[test] fn duplicate_available_evr_and_a_miss_are_errors() {
        let mut f = fake(false);
        f.table = "Upgrading:\n openssl-libs x86_64 1:3.5.1-3.fc44 updates 1 MiB\nTransaction Summary:\n".into();
        f.installed_qf = "openssl-libs\tx86_64\t1:3.5.1-1.fc44\n".into();
        f.upgrades_qf = "openssl-libs\tx86_64\t1:3.5.1-3.fc44\tupdates\nopenssl-libs\tx86_64\t1:3.5.1-4.fc44\tupdates\n".into();
        assert!(matches!(list_pending(&f), Err(CoreError::Invalid("duplicate EVR"))));
        short_failure(CoreError::Invalid("duplicate EVR"));
        f.upgrades_qf.clear();
        assert!(matches!(list_pending(&f), Err(CoreError::Invalid(_))));
        f.table = "Upgrading:\n openssl-libs x86_64 1:3.5.1-3.fc44 updates 1 MiB\n openssl-libs x86_64 1:3.5.1-4.fc44 updates 1 MiB\nTransaction Summary:\n".into();
        f.upgrades_qf = "openssl-libs\tx86_64\t1:3.5.1-3.fc44\tupdates\n".into();
        assert!(matches!(list_pending(&f), Err(CoreError::Invalid("duplicate EVR"))));
    }
    #[test] fn non_upgrade_rows_are_not_emitted() {
        let mut f = fake(false);
        f.table = "Upgrading:\n openssl-libs x86_64 1:3.5.1-3.fc44 updates 1 MiB\nInstalling:\n extra x86_64 1-1 updates 1 KiB\nTransaction Summary:\n".into();
        f.installed_qf = "openssl-libs\tx86_64\t1:3.5.1-1.fc44\nextra\tx86_64\t1-1\n".into();
        f.upgrades_qf = "openssl-libs\tx86_64\t1:3.5.1-3.fc44\tupdates\n".into();
        let list = list_pending(&f).unwrap();
        assert_eq!(list.count, 1);
        assert_eq!(list.packages[0].name, "openssl-libs");
        assert!(list.packages.iter().all(|p| p.action == "upgrade"));
    }
    #[test] fn over_two_hundred_rows_and_output_limit_fail_closed() {
        let mut f = fake(false);
        let mut table = String::from("Upgrading:\n");
        for i in 0..201 { table.push_str(&format!(" pkg{i} x86_64 1-1 updates 1 KiB\n")); }
        table.push_str("Transaction Summary:\n");
        f.table = table;
        assert!(list_pending(&f).is_err());
        let packages: Vec<_> = (0..200).map(|i| PendingPackage {
            name: format!("pkg{i:03}{}", "n".repeat(240)),
            arch: "x86_64".into(),
            installed_evr: "1:1.0-1".into(),
            available_evr: format!("1:1.0-{}", i + 2),
            repo: "updates".into(),
            action: "upgrade".into(),
        }).collect();
        assert!(matches!(finish_list(packages), Err(CoreError::OutputLimit)));
        short_failure(CoreError::OutputLimit);
        short_failure(CoreError::Timeout);
        struct Boom;
        impl Runner for Boom {
            fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
                Err(CoreError::OutputLimit)
            }
        }
        assert!(list_pending(&Boom).is_err());
        struct Slow;
        impl Runner for Slow {
            fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
                Err(CoreError::Timeout)
            }
        }
        assert!(list_pending(&Slow).is_err());
        struct BadUtf8;
        impl Runner for BadUtf8 {
            fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
                Ok(Output { status: ExitStatus::from_raw(0), stdout: vec![0xff, 0xfe], stderr: vec![] })
            }
        }
        assert!(list_pending(&BadUtf8).is_err());
        short_failure(CoreError::Invalid("invalid command output"));
    }
    #[test] fn flatpak_listing_is_not_part_of_rpm_list() {
        let mut f = fake(false);
        f.table = "Nothing to do.\n".into();
        f.fail_listing = true;
        assert!(list_pending(&f).is_ok());
    }
    #[test] fn dispatch_rejects_list_updates_verb() {
        let f = fake(false);
        assert_eq!(dispatch(&f, std::path::Path::new("/"), 0, "list-updates"), core::EXIT_INVALID);
    }
}
