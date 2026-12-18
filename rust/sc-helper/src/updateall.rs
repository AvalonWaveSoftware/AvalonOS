//! Resolve and apply the reviewed system update transaction.
// Included by both sc-update-all and sc-update-list. Each binary uses a
// different subset, the same way core.rs does.
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant};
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
fn origin_query(runner: &dyn Runner, argv: Vec<String>) -> Result<String, CoreError> {
    let out = runner.run(core::DNF5, &argv, None, TIMEOUT)?;
    if detect_repo_failure(&out.stdout, &out.stderr).is_some() {
        return Err(CoreError::Invalid("repository query failed"));
    }
    if !out.status.success() { return Err(CoreError::Invalid("repository query failed")); }
    String::from_utf8(out.stdout).map_err(|_| CoreError::Invalid("invalid command output"))
}
fn check_third_party_origins(runner: &dyn Runner, rpm: &[Rpm], cache_only: bool) -> Result<(), CoreError> {
    // Check both available built-in packages and the installed package's origin.
    for p in rpm.iter().filter(|p| p.repo.starts_with("avalonos-sc-")) {
        let mut available_args = dnf(&["repoquery", "--available", "--repo=fedora,updates,avalonos", "--queryformat=%{name}\\n", "--", &p.name]);
        if cache_only { available_args.insert(2, "--setopt=cacheonly=metadata".into()); available_args.insert(3, "--setopt=metadata_expire=never".into()); }
        let available = origin_query(runner, available_args)?;
        if available.lines().any(|s| s.trim() == p.name) { return Err(CoreError::Invalid("source would replace a system package")); }
        let mut installed_args = dnf(&["repoquery", "--installed", "--queryformat=%{from_repo}\\n", "--", &p.name]);
        if cache_only { installed_args.insert(2, "--setopt=cacheonly=metadata".into()); installed_args.insert(3, "--setopt=metadata_expire=never".into()); }
        let installed = origin_query(runner, installed_args)?;
        if installed.lines().any(|s| s.trim() != p.repo) { return Err(CoreError::Invalid("source would replace a system package")); }
    }
    Ok(())
}
fn resolve(runner: &dyn Runner) -> Result<Plan, CoreError> {
    let rpm = parse_rpm(&output(runner, core::DNF5, dnf(&["upgrade", "--assumeno", "--"]), true)?).map_err(CoreError::Invalid)?;
    check_third_party_origins(runner, &rpm, false)?;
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

fn verify_installed<'a>(runner: &dyn Runner, expected: &'a [Rpm], selected: bool) -> Result<(), (&'static str, &'a Rpm)> {
    for p in expected {
        let mut argv = dnf(&["repoquery", "--installed", VERIFY_QF, "--", &p.nevra]);
        if selected { argv.insert(2, "--setopt=cacheonly=metadata".into()); argv.insert(3, "--setopt=metadata_expire=never".into()); }
        let result = if selected { origin_query(runner, argv) } else { output(runner, core::DNF5, argv, false) };
        let out = match result {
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
#[derive(Debug, PartialEq, Eq)]
enum RpmTxStatus {
    Verified,
    RepoFailed(String),
    VerifyFailed,
    CommandFailed,
}
fn execute_rpm_transaction(runner: &dyn Runner, rpms: &[Rpm], sink: &dyn LogSink) -> Result<RpmTxStatus, CoreError> {
    // Removal and replacement transactions cannot be expressed safely as pinned upgrades.
    if rpms.iter().any(|p| p.action != "upgrade" && p.action != "install") { return Err(CoreError::Invalid("unsupported transaction action")); }
    let mut argv = dnf(&["--setopt=cacheonly=metadata", "upgrade", "--"]);
    argv.extend(rpms.iter().map(|p| p.nevra.clone()));
    let selection = sc_helper::repository_arguments(&argv).map_err(CoreError::Invalid)?;
    require_trusted(runner, &selection)?;
    let refresh = sc_helper::metadata_refresh_args(&selection);
    let out = runner.run(core::DNF5, &refresh, None, TIMEOUT)?;
    if !sc_helper::metadata_refresh_ok(&out) { return Err(CoreError::Invalid("repository metadata refresh refused")); }
    match runner.run(core::DNF5, &argv, None, TIMEOUT) {
        // Legacy update-all keeps its original contract: only an avalonos repo failure stops the transaction.
        Ok(out) if out.status.success() && sc_helper::avalonos_repo_failed(&out.stdout, &out.stderr) => {
            sink.log("sc-update-all: avalonos repository failed during transaction");
            Ok(RpmTxStatus::RepoFailed("Repository avalonos failed during transaction.".to_owned()))
        }
        Ok(out) if out.status.success() => match verify_installed(runner, rpms, false) {
            Ok(()) => Ok(RpmTxStatus::Verified),
            Err((reason, pkg)) => {
                sink.log(&format!(
                    "sc-update-all: post-transaction verification failed reason={reason} package={} expected_nevra={} expected_repo={}",
                    pkg.name, pkg.nevra, pkg.repo
                ));
                Ok(RpmTxStatus::VerifyFailed)
            }
        },
        _ => Ok(RpmTxStatus::CommandFailed),
    }
}
/// Medium accepted residual: two dnf5 invocations re-solve across processes;
/// concurrent writers or solver divergence can be detected only after changes.
/// Mitigated by: lock, refresh then cache-only re-resolve + plan_id compare,
/// pinned cacheonly -y, post-transaction action-table comparison and verify_installed.
fn execute_selected_transaction(runner: &dyn Runner, rpms: &[Rpm], selected_nevras: &[String], sink: &dyn LogSink) -> Result<RpmTxStatus, CoreError> {
    if rpms.iter().any(|p| p.action != "upgrade" && p.action != "install") {
        return Err(CoreError::Invalid("unsupported transaction action"));
    }
    let mut argv = dnf(&["--setopt=cacheonly=metadata", "upgrade", "--"]);
    argv.extend(selected_nevras.iter().cloned());
    let out = match runner.run(core::DNF5, &argv, None, TIMEOUT) {
        Ok(out) => out,
        Err(CoreError::OutputLimit) => return Err(CoreError::OutputLimit),
        Err(_) => return Ok(RpmTxStatus::CommandFailed),
    };
    if let Some(reason) = detect_repo_failure(&out.stdout, &out.stderr) {
        sink.log("sc-update-all: repository failed during transaction");
        return Ok(RpmTxStatus::RepoFailed(reason));
    }
    if !out.status.success() { return Ok(RpmTxStatus::CommandFailed); }
    let actual = std::str::from_utf8(&out.stdout).ok().and_then(|s| {
        let end = s.split_inclusive('\n').scan(0usize, |offset, line| {
            *offset += line.len();
            Some((line, *offset))
        }).find(|(line, _)| line.trim() == "Transaction Summary:")
          .map(|(_, end)| end).unwrap_or(s.len());
        parse_rpm(&s[..end]).ok()
    });
    let mut expected = rpms.to_vec();
    expected.sort();
    if actual.as_ref() != Some(&expected) {
        sink.log("sc-update-all: post-transaction action verification failed");
        return Ok(RpmTxStatus::VerifyFailed);
    }
    match verify_installed(runner, rpms, true) {
        Ok(()) => Ok(RpmTxStatus::Verified),
        Err((reason, pkg)) => {
            sink.log(&format!("sc-update-all: post-transaction verification failed reason={reason} package={} expected_nevra={} expected_repo={}", pkg.name, pkg.nevra, pkg.repo));
            Ok(RpmTxStatus::VerifyFailed)
        }
    }
}
fn apply_with_log(runner: &dyn Runner, reviewed: &Plan, sink: &dyn LogSink) -> Result<Option<ApplyReport>, CoreError> {
    let scan = core::scan_gate(runner)?;
    let fresh = resolve(runner)?;
    if &fresh != reviewed { return Ok(None); }
    let mut result = Outcome { rpm: Counts { updated: 0, failed: 0 }, flatpak: Counts { updated: 0, failed: 0 }, scan };
    if !fresh.rpm.is_empty() {
        match execute_rpm_transaction(runner, &fresh.rpm, sink)? {
            RpmTxStatus::Verified => result.rpm.updated = fresh.rpm.len(),
            RpmTxStatus::RepoFailed(_) | RpmTxStatus::VerifyFailed => {
                result.rpm.failed = fresh.rpm.len();
                result.flatpak.failed = fresh.flatpak.len();
                return Ok(Some(ApplyReport { outcome: result, verified: false }));
            }
            RpmTxStatus::CommandFailed => result.rpm.failed = fresh.rpm.len(),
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
        "update-selected-plan" => {
            let req = match core::read_request::<SelectedPlanRequest>(SELECTED_REQUEST_MAX) {
                Ok(r) => r,
                Err(_) => return failure("invalid-input", "Invalid request", core::EXIT_INVALID),
            };
            let res = run_selected_plan(runner, root, req);
            core::result(res.ok, res.code, res.detail);
            res.exit
        }
        "update-selected" => {
            let req = match core::read_request::<SelectedApplyRequest>(SELECTED_REQUEST_MAX) {
                Ok(r) => r,
                Err(_) => return failure("invalid-input", "Invalid request", core::EXIT_INVALID),
            };
            let res = run_selected_apply(runner, root, uid, req, &SystemLog, true);
            core::result(res.ok, res.code, res.detail);
            res.exit
        }
        _ => failure("invalid-input", "Unknown verb", core::EXIT_INVALID),
    }
}

const SELECTED_REQUEST_MAX: usize = 64 * 1024;
const SELECTED_MAX_KEYS: usize = MAX_ITEMS;
const SELECTED_MAX_ITEMS: usize = MAX_ITEMS;
const SELECTED_MAX_PROBLEMS: usize = 20;
const SELECTED_MAX_STRING_BYTES: usize = 256;
const SELECTED_REPLY_MAX: usize = 512 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedPlanRequest {
    #[serde(default)]
    pub keys: Option<Vec<String>>,
    #[serde(default)]
    pub all: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedApplyRequest {
    pub keys: Vec<String>,
    pub plan_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct SelectedItem {
    pub object_type: String,
    pub action: String,
    pub name: String,
    pub evr: String,
    pub arch: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SelectedPlanResponse {
    pub keys: Vec<String>,
    pub items: Vec<SelectedItem>,
    pub problems: Vec<String>,
    pub plan_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SelectedOutcome {
    pub updated: usize,
    pub failed: usize,
    pub upgraded: Vec<String>,
    pub message: String,
}

#[derive(Debug, PartialEq, Eq)]
struct DispatchOutcome {
    ok: bool,
    code: &'static str,
    detail: serde_json::Value,
    exit: i32,
}

impl DispatchOutcome {
    fn err(code: &'static str, message: &str, exit: i32) -> Self {
        Self { ok: false, code, detail: serde_json::json!(sanitize_short(message)), exit }
    }
    fn ok_bounded<T: Serialize>(value: &T) -> Self {
        let bytes = match serde_json::to_vec(&serde_json::json!({"type":"result", "ok":true, "code":"ok", "detail":value})) {
            Ok(b) => b,
            Err(_) => return Self::err("resolve-failed", "Unable to encode response", core::EXIT_FAIL),
        };
        if bytes.len() > SELECTED_REPLY_MAX {
            return Self::err("output-limit", "Output limit exceeded", core::EXIT_FAIL);
        }
        match serde_json::to_value(value) {
            Ok(detail) => Self { ok: true, code: "ok", detail, exit: core::EXIT_OK },
            Err(_) => Self::err("resolve-failed", "Unable to encode response", core::EXIT_FAIL),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SelectedSelection {
    All,
    Keys(Vec<String>),
}

#[derive(Debug)]
enum SelectedError {
    InvalidInput(&'static str),
    RepoFailed(String),
    OutputLimit,
    TooLarge,
    Untrusted(String),
    Core(CoreError),
}

fn is_forbidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c as u32,
            0x061c | 0x200e..=0x200f | 0x2028..=0x202e | 0x2066..=0x206f
        )
}

fn sanitize_short(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let next = if is_forbidden_char(c) { '?' } else { c };
        let Some(new_len) = out.len().checked_add(next.len_utf8()) else { break };
        if new_len > SELECTED_MAX_STRING_BYTES { break; }
        out.push(next);
    }
    out
}

fn valid_selected_key(key: &str) -> bool {
    if key.is_empty() || key.len() > SELECTED_MAX_STRING_BYTES || !key.is_ascii() {
        return false;
    }
    if key.chars().any(is_forbidden_char) || key.to_ascii_lowercase().ends_with(".rpm") {
        return false;
    }
    let Some((name, arch)) = key.rsplit_once('.') else { return false };
    sc_helper::updatelist::valid_pkg_name(name) && sc_helper::updatelist::valid_arch(arch)
}

fn validate_key_list(raw: &[String]) -> Result<Vec<String>, &'static str> {
    if raw.is_empty() || raw.len() > SELECTED_MAX_KEYS {
        return Err("invalid key count");
    }
    let mut seen = BTreeSet::new();
    for key in raw {
        if !valid_selected_key(key) {
            return Err("invalid package key");
        }
        if !seen.insert(key.clone()) {
            return Err("duplicate package key");
        }
    }
    Ok(seen.into_iter().collect())
}

fn valid_plan_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// Local FIPS 180-4 SHA-256 (matching src/source.rs and src/source_add.rs; no new crypto crates).
fn sha256_hex(data: &[u8]) -> Result<String, CoreError> {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let bit_len = u64::try_from(data.len())
        .ok()
        .and_then(|n| n.checked_mul(8))
        .ok_or(CoreError::Invalid("hash input too large"))?;
    let mut h = [
        0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 { padded.push(0); }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, b) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..64 {
            let a = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let b = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(a).wrapping_add(w[i - 7]).wrapping_add(b);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut z] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let t1 = z.wrapping_add(s1).wrapping_add((e & f) ^ (!e & g)).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            z = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, z]) {
            *x = x.wrapping_add(y);
        }
    }
    Ok(h.iter().map(|v| format!("{v:08x}")).collect())
}

fn parse_selected_plan_request(bytes: &[u8]) -> Result<SelectedPlanRequest, CoreError> {
    if bytes.len() > SELECTED_REQUEST_MAX {
        return Err(CoreError::Invalid("request too large"));
    }
    Ok(serde_json::from_slice(bytes)?)
}

fn parse_selected_apply_request(bytes: &[u8]) -> Result<SelectedApplyRequest, CoreError> {
    if bytes.len() > SELECTED_REQUEST_MAX {
        return Err(CoreError::Invalid("request too large"));
    }
    Ok(serde_json::from_slice(bytes)?)
}

fn validate_selected_plan_request(req: SelectedPlanRequest) -> Result<SelectedSelection, &'static str> {
    match (req.keys, req.all) {
        (None, Some(true)) => Ok(SelectedSelection::All),
        (Some(keys), None) => Ok(SelectedSelection::Keys(validate_key_list(&keys)?)),
        _ => Err("invalid selection request"),
    }
}

fn detect_repo_failure(stdout: &[u8], stderr: &[u8]) -> Option<String> {
    sc_helper::updatelist::detect_repo_failure(stdout, stderr, false, sc_helper::updatelist::StdoutMode::Structured, false)
}

fn selected_runner_error(err: CoreError) -> sc_helper::updatelist::ListError {
    use sc_helper::updatelist::ListError;
    match err {
        CoreError::OutputLimit => ListError::OutputLimit,
        CoreError::Timeout => ListError::Timeout,
        CoreError::Unauthorized => ListError::Unauthorized,
        _ => ListError::ResolveFailed("Unable to resolve updates safely"),
    }
}

fn verify_required_repo(runner: &dyn Runner, timeout: Duration) -> Result<(), sc_helper::updatelist::ListError> {
    use sc_helper::updatelist::{self, ListError};
    let out = runner.run(core::DNF5, &updatelist::readonly_repo_list_args(), None, timeout)
        .map_err(selected_runner_error)?;
    if let Some(reason) = updatelist::detect_repo_failure(&out.stdout, &out.stderr, false, updatelist::StdoutMode::Structured, out.status.success()) {
        return Err(ListError::RepoFailed(reason));
    }
    if !out.status.success() {
        return Err(ListError::RepoFailed("Required repository query failed".to_owned()));
    }
    if !updatelist::repo_list_has_required_repo(&out.stdout)? {
        return Err(ListError::RepoFailed("required repository \"avalonos\" is disabled or missing".to_owned()));
    }
    Ok(())
}

fn refresh_for_selected_plan(runner: &dyn Runner, timeout: Duration) -> Result<(), sc_helper::updatelist::ListError> {
    use sc_helper::updatelist::{self, ListError};
    let deadline = Instant::now().checked_add(timeout).ok_or(ListError::Timeout)?;
    let remaining = || deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or(ListError::Timeout);
    let out = runner.run(core::DNF5, &updatelist::readonly_refresh_args(), None, remaining()?)
        .map_err(selected_runner_error)?;
    if let Some(reason) = updatelist::detect_repo_failure(&out.stdout, &out.stderr, false, updatelist::StdoutMode::Structured, out.status.success()) {
        return Err(ListError::RepoFailed(reason));
    }
    if !sc_helper::metadata_refresh_ok(&out) {
        return Err(ListError::RepoFailed("Repository metadata refresh failed".to_owned()));
    }
    verify_required_repo(runner, remaining()?)
}

fn run_dnf_selected_readonly(
    runner: &dyn Runner,
    argv: Vec<String>,
    allow_exit_1: bool,
) -> Result<(String, Option<i32>), SelectedError> {
    let out = runner.run(core::DNF5, &argv, None, TIMEOUT).map_err(|e| match e {
        CoreError::OutputLimit => SelectedError::OutputLimit,
        other => SelectedError::Core(other),
    })?;
    let succeeded = out.status.success();
    if let Some(reason) = sc_helper::updatelist::detect_repo_failure(
        &out.stdout,
        &out.stderr,
        allow_exit_1,
        if argv.iter().any(|arg| arg == "repoquery") { sc_helper::updatelist::StdoutMode::TabDelimited } else { sc_helper::updatelist::StdoutMode::Structured },
        succeeded,
    ) {
        return Err(SelectedError::RepoFailed(reason));
    }
    if !succeeded && !(allow_exit_1 && out.status.code() == Some(1)) {
        return Err(SelectedError::Core(CoreError::Invalid("command failed")));
    }
    let rc = out.status.code();
    let text = String::from_utf8(out.stdout).map_err(|_| SelectedError::Core(CoreError::Invalid("invalid command output")))?;
    Ok((text, rc))
}

fn wire_action(action: &str) -> Result<&'static str, CoreError> {
    match action {
        "upgrade" => Ok("Upgrade"),
        "install" => Ok("Install"),
        "remove" => Ok("Remove"),
        "downgrade" => Ok("Downgrade"),
        "reinstall" => Ok("Reinstall"),
        "replace" => Ok("Replaced"),
        _ => Err(CoreError::Invalid("unknown transaction action")),
    }
}

fn rpm_evr(p: &Rpm) -> Result<&str, CoreError> {
    p.nevra
        .strip_prefix(&p.name)
        .and_then(|s| s.strip_prefix('-'))
        .and_then(|s| s.strip_suffix(&p.arch))
        .and_then(|s| s.strip_suffix('.'))
        .filter(|evr| !evr.is_empty() && evr.len() <= SELECTED_MAX_STRING_BYTES)
        .ok_or(CoreError::Invalid("invalid nevra"))
}

fn rpm_to_selected_item(p: &Rpm) -> Result<SelectedItem, CoreError> {
    let evr = rpm_evr(p)?;
    if p.name.len() > SELECTED_MAX_STRING_BYTES || p.arch.len() > SELECTED_MAX_STRING_BYTES {
        return Err(CoreError::Invalid("package field too long"));
    }
    if p.name.chars().any(is_forbidden_char) || p.arch.chars().any(is_forbidden_char) || evr.chars().any(is_forbidden_char) {
        return Err(CoreError::Invalid("forbidden character in package"));
    }
    Ok(SelectedItem {
        object_type: "Package".into(),
        action: wire_action(&p.action)?.into(),
        name: p.name.clone(),
        evr: evr.to_owned(),
        arch: p.arch.clone(),
    })
}

#[derive(Serialize)]
struct CanonicalHashItem<'a> {
    object_type: &'a str,
    action: &'a str,
    name: &'a str,
    evr: &'a str,
    arch: &'a str,
    repo: &'a str,
}

#[derive(Serialize)]
struct CanonicalPlanHash<'a> {
    version: u32,
    keys: &'a [String],
    items: Vec<CanonicalHashItem<'a>>,
}

/// Opaque helper-internal binding: SHA-256 over canonical keys and items,
/// including repository origin and a version tag. Clients must echo it verbatim
/// and must never recompute it.
fn compute_selected_plan_id(sorted_keys: &[String], resolved_rpm: &[Rpm]) -> Result<String, CoreError> {
    let mut rows: Vec<(&str, &str, &str, &str, &str, &str)> = Vec::with_capacity(resolved_rpm.len());
    for p in resolved_rpm {
        let action = wire_action(&p.action)?;
        let evr = rpm_evr(p)?;
        rows.push(("Package", action, p.name.as_str(), evr, p.arch.as_str(), p.repo.as_str()));
    }
    rows.sort_unstable();
    let items = rows
        .into_iter()
        .map(|(object_type, action, name, evr, arch, repo)| CanonicalHashItem {
            object_type, action, name, evr, arch, repo,
        })
        .collect();
    let canonical = CanonicalPlanHash { version: 1, keys: sorted_keys, items };
    let bytes = serde_json::to_vec(&canonical)?;
    sha256_hex(&bytes)
}

struct ResolvedSelection {
    sorted_keys: Vec<String>,
    selected_nevras: Vec<String>,
    rpm: Vec<Rpm>,
    items: Vec<SelectedItem>,
    problems: Vec<String>,
    plan_id: String,
}

fn resolve_selected(runner: &dyn Runner, selection: &SelectedSelection, cache_only: bool) -> Result<ResolvedSelection, SelectedError> {
    let mut pending_args = dnf(&["upgrade", "--assumeno", "--"]);
    if cache_only { pending_args.insert(2, "--setopt=cacheonly=metadata".into()); pending_args.insert(3, "--setopt=metadata_expire=never".into()); }
    let (pending_text, pending_rc) = run_dnf_selected_readonly(runner, pending_args, true)?;
    let full_rpm = parse_rpm(&pending_text).map_err(|e| if e == "too many packages" { SelectedError::TooLarge } else { SelectedError::Core(CoreError::Invalid(e)) })?;
    if full_rpm.is_empty() && pending_rc != Some(0) {
        return Err(SelectedError::RepoFailed("Unable to query repositories; metadata or signature check failed".to_owned()));
    }
    let (installed_map, upgrades_map) = if full_rpm.iter().any(|p| p.action == "install") {
        let mut inst_args = dnf(&["repoquery", "--installed", sc_helper::updatelist::INSTALLED_QF]);
        inst_args.insert(2, "--setopt=cacheonly=metadata".into());
        inst_args.insert(3, "--setopt=metadata_expire=never".into());
        let (inst_text, _) = run_dnf_selected_readonly(runner, inst_args, false)?;
        let installed = sc_helper::updatelist::parse_installed(&inst_text)
            .map_err(|e| SelectedError::Core(CoreError::Invalid(e)))?;

        let mut upg_args = dnf(&[
            "repoquery",
            "--upgrades",
            "--latest-limit=1",
            sc_helper::updatelist::UPGRADES_ENRICHED_QF,
        ]);
        upg_args.insert(2, "--setopt=cacheonly=metadata".into());
        upg_args.insert(3, "--setopt=metadata_expire=never".into());
        let (upg_text, _) = run_dnf_selected_readonly(runner, upg_args, false)?;
        let upgrades = sc_helper::updatelist::parse_upgrades_enriched(&upg_text)
            .map_err(|e| SelectedError::Core(CoreError::Invalid(e)))?;
        (installed, upgrades)
    } else {
        (BTreeMap::new(), BTreeMap::new())
    };
    let mut pending: BTreeMap<String, Rpm> = BTreeMap::new();
    for p in &full_rpm {
        let include = if p.action == "upgrade" {
            true
        } else {
            sc_helper::updatelist::classify_installonly_upgrade(p, &installed_map, &upgrades_map)
                .map_err(|e| SelectedError::Core(CoreError::Invalid(e)))?
        };
        if !include {
            continue;
        }
        let key = format!("{}.{}", p.name, p.arch);
        if !valid_selected_key(&key) {
            return Err(SelectedError::Core(CoreError::Invalid("invalid pending key")));
        }
        if pending.insert(key, p.clone()).is_some() {
            return Err(SelectedError::Core(CoreError::Invalid("duplicate pending upgrade")));
        }
    }

    if pending.is_empty() && !full_rpm.is_empty() {
        return Err(SelectedError::Core(CoreError::Invalid("unexpected non-upgrade rows")));
    }

    let (sorted_keys, selected_nevras): (Vec<String>, Vec<String>) = match selection {
        SelectedSelection::All => pending.into_iter().map(|(k, p)| (k, p.nevra)).unzip(),
        SelectedSelection::Keys(keys) => {
            let mut out_keys = Vec::with_capacity(keys.len());
            let mut out_nevras = Vec::with_capacity(keys.len());
            for key in keys {
                let Some(pkg) = pending.get(key) else {
                    return Err(SelectedError::InvalidInput("Unknown package key"));
                };
                out_keys.push(key.clone());
                out_nevras.push(pkg.nevra.clone());
            }
            (out_keys, out_nevras)
        }
    };

    if sorted_keys.len() > SELECTED_MAX_KEYS {
        return Err(SelectedError::Core(CoreError::Invalid("too many keys")));
    }

    let resolved_rpm = if selected_nevras.is_empty() {
        Vec::new()
    } else {
        let mut argv = dnf(&["upgrade", "--assumeno", "--"]);
        if cache_only { argv.insert(2, "--setopt=cacheonly=metadata".into()); argv.insert(3, "--setopt=metadata_expire=never".into()); }
        argv.extend(selected_nevras.iter().cloned());
        let (text, _) = run_dnf_selected_readonly(runner, argv, true)?;
        let rpm = parse_rpm(&text).map_err(|e| if e == "too many packages" { SelectedError::TooLarge } else { SelectedError::Core(CoreError::Invalid(e)) })?;
        check_third_party_origins(runner, &rpm, cache_only).map_err(|e| match e {
            CoreError::Invalid("repository query failed") => {
                SelectedError::RepoFailed("Repository query failed".to_owned())
            }
            CoreError::OutputLimit => SelectedError::OutputLimit,
            other => SelectedError::Core(other),
        })?;
        rpm
    };

    if resolved_rpm.len() > SELECTED_MAX_ITEMS {
        return Err(SelectedError::TooLarge);
    }
    let mut items = Vec::with_capacity(resolved_rpm.len());
    for p in &resolved_rpm {
        items.push(rpm_to_selected_item(p).map_err(SelectedError::Core)?);
    }
    items.sort();
    let problems: Vec<String> = Vec::new();
    if problems.len() > SELECTED_MAX_PROBLEMS {
        return Err(SelectedError::Core(CoreError::Invalid("too many problems")));
    }
    let plan_id = compute_selected_plan_id(&sorted_keys, &resolved_rpm).map_err(SelectedError::Core)?;
    Ok(ResolvedSelection { sorted_keys, selected_nevras, rpm: resolved_rpm, items, problems, plan_id })
}

fn selected_list_error(err: sc_helper::updatelist::ListError) -> DispatchOutcome {
    use sc_helper::updatelist::ListError;
    match err {
        ListError::RepoFailed(msg) => DispatchOutcome::err("repo-failed", &msg, core::EXIT_FAIL),
        ListError::OutputLimit => DispatchOutcome::err("output-limit", "Output limit exceeded", core::EXIT_FAIL),
        ListError::Timeout => DispatchOutcome::err("resolve-failed", "Timed out", core::EXIT_FAIL),
        ListError::Unauthorized => DispatchOutcome::err("unauthorized", "Caller authorization failed", core::EXIT_FAIL),
        ListError::ResolveFailed(msg) => DispatchOutcome::err("resolve-failed", msg, core::EXIT_FAIL),
        ListError::InvalidInput(msg) => DispatchOutcome::err("invalid-input", msg, core::EXIT_INVALID),
        ListError::NoUpdate(msg) => DispatchOutcome::err("no-update", &msg, core::EXIT_FAIL),
    }
}

fn run_selected_plan(runner: &dyn Runner, root: &Path, req: SelectedPlanRequest) -> DispatchOutcome {
    let selection = match validate_selected_plan_request(req) {
        Ok(s) => s,
        Err(_) => return DispatchOutcome::err("invalid-input", "Invalid request", core::EXIT_INVALID),
    };
    let _lock = match core::HelperLock::acquire(root) {
        Ok(lock) => lock,
        Err(_) => return DispatchOutcome::err("lock-failed", "Unable to acquire lock", core::EXIT_FAIL),
    };
    if core::scan_gate(runner).is_err() {
        return DispatchOutcome::err("resolve-failed", "Unable to resolve updates safely", core::EXIT_FAIL);
    }
    if let Err(err) = refresh_for_selected_plan(runner, TIMEOUT) {
        return selected_list_error(err);
    }
    match resolve_selected(runner, &selection, true) {
        Ok(resolved) => {
            let response = SelectedPlanResponse {
                keys: resolved.sorted_keys,
                items: resolved.items,
                problems: resolved.problems,
                plan_id: resolved.plan_id,
            };
            DispatchOutcome::ok_bounded(&response)
        }
        Err(SelectedError::InvalidInput(msg)) => DispatchOutcome::err("invalid-input", msg, core::EXIT_INVALID),
        Err(SelectedError::RepoFailed(msg)) => DispatchOutcome::err("repo-failed", &msg, core::EXIT_FAIL),
        Err(SelectedError::OutputLimit) => DispatchOutcome::err("output-limit", "Output limit exceeded", core::EXIT_FAIL),
        Err(SelectedError::TooLarge) => DispatchOutcome::err("too-large", "Selection needs more than 200 package changes; select fewer packages", core::EXIT_FAIL),
        Err(SelectedError::Untrusted(msg)) => DispatchOutcome::err("untrusted-key", &msg, core::EXIT_FAIL),
        Err(SelectedError::Core(_)) => DispatchOutcome::err("resolve-failed", "Unable to resolve updates safely", core::EXIT_FAIL),
    }
}

fn run_selected_apply(
    runner: &dyn Runner,
    root: &Path,
    uid: u32,
    req: SelectedApplyRequest,
    sink: &dyn LogSink,
    emit_progress: bool,
) -> DispatchOutcome {
    let sorted_keys = match if req.keys.is_empty() { Ok(Vec::new()) } else { validate_key_list(&req.keys) } {
        Ok(keys) => keys,
        Err(_) => return DispatchOutcome::err("invalid-input", "Invalid request", core::EXIT_INVALID),
    };
    if !valid_plan_id(&req.plan_id) {
        return DispatchOutcome::err("invalid-input", "Invalid plan_id", core::EXIT_INVALID);
    }
    let _lock = match core::HelperLock::acquire(root) {
        Ok(lock) => lock,
        Err(_) => return DispatchOutcome::err("lock-failed", "Unable to acquire lock", core::EXIT_FAIL),
    };
    if emit_progress {
        core::progress("Checking the reviewed updates");
    }
    let scan = match core::scan_gate(runner) {
        Ok(verdict) => verdict,
        Err(_) => return DispatchOutcome::err("update-failed", "Unable to verify updates safely", core::EXIT_FAIL),
    };
    // Establish trust and refresh before resolving against the frozen metadata cache.
    let selection = match sc_helper::repository_arguments(&dnf(&["--setopt=cacheonly=metadata", "upgrade", "--"])) {
        Ok(s) => s,
        Err(_) => return DispatchOutcome::err("update-failed", "Unable to verify updates safely", core::EXIT_FAIL),
    };
    if let Err(err) = require_trusted(runner, &selection) {
        return match err {
            CoreError::Untrusted(message) => DispatchOutcome::err("untrusted-key", &message, core::EXIT_FAIL),
            _ => DispatchOutcome::err("update-failed", "Unable to verify updates safely", core::EXIT_FAIL),
        };
    }
    let refresh = sc_helper::metadata_refresh_args(&selection);
    match runner.run(core::DNF5, &refresh, None, TIMEOUT) {
        Ok(out) => {
            if let Some(reason) = detect_repo_failure(&out.stdout, &out.stderr) {
                return DispatchOutcome::err("repo-failed", &reason, core::EXIT_FAIL);
            }
            if !sc_helper::metadata_refresh_ok(&out) {
                return DispatchOutcome::err("repo-failed", "Repository metadata refresh refused", core::EXIT_FAIL);
            }
        },
        Err(err) => return selected_list_error(selected_runner_error(err)),
    }
    if let Err(err) = verify_required_repo(runner, TIMEOUT) {
        return selected_list_error(err);
    }
    let selection = if sorted_keys.is_empty() { SelectedSelection::All } else { SelectedSelection::Keys(sorted_keys) };
    let resolved = match resolve_selected(runner, &selection, true) {
        Ok(r) => r,
        Err(SelectedError::InvalidInput(_)) => return DispatchOutcome::err("plan-drift", "Updates changed; review them again", core::EXIT_DRIFT),
        Err(SelectedError::RepoFailed(msg)) => return DispatchOutcome::err("repo-failed", &msg, core::EXIT_FAIL),
        Err(SelectedError::OutputLimit) => return DispatchOutcome::err("output-limit", "Output limit exceeded", core::EXIT_FAIL),
        Err(SelectedError::TooLarge) => return DispatchOutcome::err("too-large", "Selection needs more than 200 package changes; select fewer packages", core::EXIT_FAIL),
        Err(SelectedError::Untrusted(msg)) => return DispatchOutcome::err("untrusted-key", &msg, core::EXIT_FAIL),
        Err(SelectedError::Core(_)) => return DispatchOutcome::err("update-failed", "Unable to verify updates safely", core::EXIT_FAIL),
    };
    if !constant_time_eq(resolved.plan_id.as_bytes(), req.plan_id.as_bytes()) {
        return DispatchOutcome::err("plan-drift", "Updates changed; review them again", core::EXIT_DRIFT);
    }
    if resolved.sorted_keys.is_empty() && resolved.rpm.is_empty() {
        return DispatchOutcome::ok_bounded(&SelectedOutcome { updated: 0, failed: 0, upgraded: Vec::new(), message: "No updates to apply.".into() });
    }
    if matches!(selection, SelectedSelection::All) {
        return DispatchOutcome::err("plan-drift", "Updates changed; review them again", core::EXIT_DRIFT);
    }
    if resolved.rpm.is_empty() || resolved.rpm.len() > MAX_ITEMS {
        return DispatchOutcome::err("update-failed", "Unable to verify updates safely", core::EXIT_FAIL);
    }

    let tx_status = match execute_selected_transaction(runner, &resolved.rpm, &resolved.selected_nevras, sink) {
        Ok(status) => status,
        Err(CoreError::OutputLimit) => return DispatchOutcome::err("output-limit", "Output limit exceeded", core::EXIT_FAIL),
        Err(_) => return DispatchOutcome::err("update-failed", "Unable to verify updates safely", core::EXIT_FAIL),
    };

    let (ok, status_label, fail_code, outcome) = match tx_status {
        RpmTxStatus::Verified => {
            let count = resolved.rpm.len();
            let message = if count == 1 {
                "Updated 1 package.".to_owned()
            } else {
                format!("Updated {count} packages.")
            };
            let upgraded: Vec<String> = resolved.rpm.iter().map(|p| p.nevra.clone()).collect();
            (true, "ok", "ok", SelectedOutcome { updated: count, failed: 0, upgraded, message })
        }
        RpmTxStatus::RepoFailed(message) => (
            false,
            "failed",
            "repo-failed",
            SelectedOutcome {
                updated: 0,
                failed: resolved.rpm.len(),
                upgraded: Vec::new(),
                message,
            },
        ),
        RpmTxStatus::VerifyFailed => (
            false,
            "failed",
            "failed",
            SelectedOutcome {
                updated: 0,
                failed: resolved.rpm.len(),
                upgraded: Vec::new(),
                message: "Post-transaction verification failed.".to_owned(),
            },
        ),
        RpmTxStatus::CommandFailed => (
            false,
            "failed",
            "failed",
            SelectedOutcome {
                updated: 0,
                failed: resolved.rpm.len(),
                upgraded: Vec::new(),
                message: "Package update transaction failed.".to_owned(),
            },
        ),
    };

    let history = serde_json::json!({
        "verb": "update-selected",
        "uid": uid,
        "keys": resolved.sorted_keys,
        "plan_id": resolved.plan_id,
        "scan": scan,
        "result": status_label,
        "outcome": outcome,
    });
    let logged = core::history_append(root, &history).is_ok();
    if !logged {
        return DispatchOutcome::err("history-failed", "Unable to record update history", core::EXIT_FAIL);
    }
    if ok {
        DispatchOutcome::ok_bounded(&outcome)
    } else {
        DispatchOutcome::err(fail_code, &outcome.message, core::EXIT_FAIL)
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
        CoreError::Invalid("repository failed") | CoreError::Invalid("command failed") => ("resolve-failed", "Unable to query updates; check the avalonos repository", core::EXIT_FAIL),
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
        assert!(matches!(err, CoreError::Untrusted(message) if message == format!("{}: fedora key-file-untrusted", sc_helper::repo_keys::CHECK_FAILED)));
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

#[cfg(test)]
mod selected_tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};

    const PENDING_TABLE: &str = "Package                 Arch       Version           Repository        Size\nUpgrading:\n bash                    x86_64     5.2.32-1.fc41    updates           2.0 MiB\n nano                    x86_64     8.1-1.fc41       fedora            800 KiB\n\nTransaction Summary:\n Upgrading: 2 packages\n";
    const BASH_ONLY_TABLE: &str = "Package                 Arch       Version           Repository        Size\nUpgrading:\n bash                    x86_64     5.2.32-1.fc41    updates           2.0 MiB\n\nTransaction Summary:\n Upgrading: 1 package\n";

    struct CaptureLog(RefCell<Vec<String>>);
    impl CaptureLog { fn new() -> Self { Self(RefCell::new(Vec::new())) } }
    impl LogSink for CaptureLog { fn log(&self, message: &str) { self.0.borrow_mut().push(message.to_owned()); } }

    #[derive(Clone, Copy)]
    enum VerifyMode { Match, NevraMismatch, RepoMismatch, Empty, QueryFail }

    struct MockRunner {
        calls: RefCell<Vec<(String, Vec<String>)>>,
        repo_list: String,
        repo_list_rc: i32,
        repo_list_stderr: String,
        makecache_stdout: String,
        pending_table: String,
        selected_table: Option<String>,
        after_refresh_table: Option<String>,
        refreshed: Cell<bool>,
        pending_stderr: String,
        pending_rc: i32,
        selected_stderr: String,
        selected_rc: i32,
        scan_rc: i32,
        hostile_dump: bool,
        refuse_makecache: bool,
        unloaded_repo: bool,
        tx_rc: i32,
        tx_stderr: String,
        verify: VerifyMode,
        third_party_available: String,
        third_party_installed: String,
        origin_available_stderr: String,
        origin_installed_stderr: String,
        tx_table: Option<String>,
        installed_qf: String,
        upgrades_qf: String,
        output_limit: bool,
        tx_output_limit: bool,
    }

    impl MockRunner {
        fn new() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                repo_list: "repo id   repo name\navalonos  AvalonOS\nfedora Fedora\n".to_owned(),
                repo_list_rc: 0,
                repo_list_stderr: String::new(),
                makecache_stdout: String::new(),
                pending_table: PENDING_TABLE.to_owned(),
                selected_table: None,
                after_refresh_table: None,
                refreshed: Cell::new(false),
                pending_stderr: String::new(),
                pending_rc: 1,
                selected_stderr: String::new(),
                selected_rc: 1,
                scan_rc: 0,
                hostile_dump: false,
                refuse_makecache: false,
                unloaded_repo: false,
                tx_rc: 0,
                tx_stderr: String::new(),
                verify: VerifyMode::Match,
                third_party_available: String::new(),
                third_party_installed: String::new(),
                origin_available_stderr: String::new(),
                origin_installed_stderr: String::new(),
                tx_table: None,
                installed_qf: String::new(),
                upgrades_qf: String::new(),
                output_limit: false,
                tx_output_limit: false,
            }
        }
    }

    impl Runner for MockRunner {
        fn run(&self, prog: &'static str, argv: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
            self.calls.borrow_mut().push((prog.into(), argv.to_vec()));
            if (self.output_limit || (self.tx_output_limit && argv.iter().any(|a| a == "-y"))) && prog == core::DNF5 {
                return Err(CoreError::OutputLimit);
            }
            if prog == core::SCAN {
                return Ok(Output { status: ExitStatus::from_raw(self.scan_rc << 8), stdout: vec![], stderr: vec![] });
            }
            if prog == core::DNF5 {
                assert!(argv.iter().any(|a| a == "--setopt=avalonos.skip_if_unavailable=0"), "missing skip_if_unavailable=0: {argv:?}");
                assert!(argv.iter().any(|a| a == "--setopt=sslverify=1"), "missing sslverify=1: {argv:?}");
            }
            if argv.iter().any(|a| a == sc_helper::repo_keys::DUMP_ARG) {
                let stdout = if self.hostile_dump {
                    b"======== \"fedora\" repository configuration: ========\nenabled = 1\ngpgkey = https://example.invalid/key\n".to_vec()
                } else {
                    sc_helper::repo_keys::BENIGN_DUMP.as_bytes().to_vec()
                };
                return Ok(Output { status: ExitStatus::from_raw(0), stdout, stderr: vec![] });
            }
            if argv.iter().any(|a| a == "--enabled") {
                return Ok(Output { status: ExitStatus::from_raw(self.repo_list_rc << 8), stdout: self.repo_list.as_bytes().to_vec(), stderr: self.repo_list_stderr.as_bytes().to_vec() });
            }
            if argv.iter().any(|a| a == "makecache") {
                self.refreshed.set(true);
                let stderr = if self.refuse_makecache { b"Importing OpenPGP key 1234\n".to_vec() } else if self.unloaded_repo { b"Error loading repo \"avalonos\"\n".to_vec() } else { vec![] };
                return Ok(Output { status: ExitStatus::from_raw(0), stdout: self.makecache_stdout.as_bytes().to_vec(), stderr });
            }
            if prog == core::DNF5 && argv.iter().any(|a| a == VERIFY_QF) {
                if matches!(self.verify, VerifyMode::QueryFail) {
                    return Ok(Output { status: ExitStatus::from_raw(1 << 8), stdout: vec![], stderr: vec![] });
                }
                let target = argv.last().map(String::as_str).unwrap_or("");
                let stdout = match self.verify {
                    VerifyMode::Match => match target {
                        "bash-5.2.32-1.fc41.x86_64" => "bash-0:5.2.32-1.fc41.x86_64\tbash-5.2.32-1.fc41.x86_64\tupdates\n",
                        "nano-8.1-1.fc41.x86_64" => "nano-0:8.1-1.fc41.x86_64\tnano-8.1-1.fc41.x86_64\tfedora\n",
                        "libdep-1.0-1.fc41.x86_64" => "libdep-0:1.0-1.fc41.x86_64\tlibdep-1.0-1.fc41.x86_64\tupdates\n",
                        _ => "",
                    },
                    VerifyMode::NevraMismatch => "bash-0:5.2.99-1.fc41.x86_64\tbash-5.2.99-1.fc41.x86_64\tupdates\n",
                    VerifyMode::RepoMismatch => "bash-0:5.2.32-1.fc41.x86_64\tbash-5.2.32-1.fc41.x86_64\tavalonos-sc-other\n",
                    VerifyMode::Empty | VerifyMode::QueryFail => "",
                };
                return Ok(Output { status: ExitStatus::from_raw(0), stdout: stdout.as_bytes().to_vec(), stderr: vec![] });
            }
            if prog == core::DNF5 && argv.iter().any(|a| a == sc_helper::updatelist::INSTALLED_QF) {
                return Ok(Output { status: ExitStatus::from_raw(0), stdout: self.installed_qf.as_bytes().to_vec(), stderr: vec![] });
            }
            if prog == core::DNF5 && argv.iter().any(|a| a == sc_helper::updatelist::UPGRADES_ENRICHED_QF) {
                return Ok(Output { status: ExitStatus::from_raw(0), stdout: self.upgrades_qf.as_bytes().to_vec(), stderr: vec![] });
            }
            if prog == core::DNF5 && argv.iter().any(|a| a == "--queryformat=%{name}\\n") {
                return Ok(Output { status: ExitStatus::from_raw(0), stdout: self.third_party_available.as_bytes().to_vec(), stderr: self.origin_available_stderr.as_bytes().to_vec() });
            }
            if prog == core::DNF5 && argv.iter().any(|a| a == "--queryformat=%{from_repo}\\n") {
                return Ok(Output { status: ExitStatus::from_raw(0), stdout: self.third_party_installed.as_bytes().to_vec(), stderr: self.origin_installed_stderr.as_bytes().to_vec() });
            }
            if prog == core::DNF5 && argv.iter().any(|a| a == "upgrade") && argv.iter().any(|a| a == "--assumeno") {
                let sep = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
                let targets = &argv[sep + 1..];
                if targets.is_empty() {
                    return Ok(Output {
                        status: ExitStatus::from_raw(self.pending_rc << 8),
                        stdout: self.pending_table.as_bytes().to_vec(),
                        stderr: self.pending_stderr.as_bytes().to_vec(),
                    });
                }
                let table = (if self.refreshed.get() { self.after_refresh_table.clone() } else { None }).or_else(|| self.selected_table.clone()).unwrap_or_else(|| {
                    if targets == ["bash-5.2.32-1.fc41.x86_64"] {
                        BASH_ONLY_TABLE.to_owned()
                    } else {
                        self.pending_table.clone()
                    }
                });
                return Ok(Output {
                    status: ExitStatus::from_raw(self.selected_rc << 8),
                    stdout: table.as_bytes().to_vec(),
                    stderr: self.selected_stderr.as_bytes().to_vec(),
                });
            }
            if prog == core::DNF5 && argv.iter().any(|a| a == "upgrade") && argv.iter().any(|a| a == "-y") {
                return Ok(Output {
                    status: ExitStatus::from_raw(self.tx_rc << 8),
                    stdout: self.tx_table.clone().unwrap_or_else(|| {
                        self.selected_table.clone().unwrap_or_else(|| {
                            if argv.iter().any(|a| a.starts_with("nano-")) { self.pending_table.clone() } else { BASH_ONLY_TABLE.to_owned() }
                        })
                    }).into_bytes(),
                    stderr: self.tx_stderr.as_bytes().to_vec(),
                });
            }
            Ok(Output { status: ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] })
        }
    }

    fn test_root() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("run")).unwrap();
        fs::create_dir_all(d.path().join("var/lib/avalonos")).unwrap();
        fs::set_permissions(d.path().join("var/lib/avalonos"), fs::Permissions::from_mode(0o755)).unwrap();
        d
    }

    fn has_affirmative_dnf(calls: &[(String, Vec<String>)]) -> bool {
        calls.iter().any(|(p, a)| p == core::DNF5 && a.iter().any(|x| x == "-y"))
    }

    #[test]
    fn selected_paths_reject_missing_or_unloaded_required_repo() {
        let root = test_root();
        let good = MockRunner::new();
        let plan: SelectedPlanResponse = serde_json::from_value(run_selected_plan(&good, root.path(), SelectedPlanRequest { keys: Some(vec!["bash.x86_64".into()]), all: None }).detail).unwrap();
        for repos in ["fedora Fedora\n", "fedora Fedora\navalonos-disabled Disabled\n", "updates Updates\n"] {
            let mut r = MockRunner::new();
            r.repo_list = repos.into();
            r.pending_table = "Nothing to do.\n".into();
            r.pending_rc = 0;
            let result = run_selected_plan(&r, root.path(), SelectedPlanRequest { keys: None, all: Some(true) });
            assert_eq!(result.code, "repo-failed");
            let result = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false);
            assert_eq!(result.code, "repo-failed");
            assert!(!has_affirmative_dnf(&r.calls.borrow()));
        }
        let mut unloaded = MockRunner::new();
        unloaded.unloaded_repo = true;
        assert_eq!(run_selected_plan(&unloaded, root.path(), SelectedPlanRequest { keys: None, all: Some(true) }).code, "repo-failed");
        assert_eq!(run_selected_apply(&unloaded, root.path(), 1000, SelectedApplyRequest { keys: plan.keys, plan_id: plan.plan_id }, &CaptureLog::new(), false).code, "repo-failed");
        assert!(!has_affirmative_dnf(&unloaded.calls.borrow()));
    }

    #[test]
    fn selected_plan_rejects_stdout_failures_throughout_table() {
        let root = test_root();
        let good = MockRunner::new();
        let plan: SelectedPlanResponse = serde_json::from_value(run_selected_plan(&good, root.path(), SelectedPlanRequest { keys: Some(vec!["bash.x86_64".into()]), all: None }).detail).unwrap();
        for diag in ["Failed to download metadata for repository \"avalonos\"", "GPG check FAILED", "Importing OpenPGP key 1234", "Is this ok [y/N]", "Failed to download metadata 404", "Failed to download metadata 404 error", "GPG check FAILED code 1", "Public key import failed 1", "SSL certificate verify failed 1", "GPG check FAILED\tcode 1"] {
            for rc in [0, 1] {
                for pos in 0..5 {
                    let mut r = MockRunner::new();
                    let parts = ["Upgrading:\n", " bash x86_64 5.2.32-1.fc41 updates 2 MiB\n", " nano x86_64 8.1-1.fc41 fedora 1 MiB\n", "Transaction Summary:\n"];
                    let mut table = String::new();
                    for (i, part) in parts.iter().enumerate() {
                        if i == pos { table.push_str(diag); table.push('\n'); }
                        table.push_str(part);
                    }
                    if pos == 4 { table.push_str(diag); table.push('\n'); }
                    r.pending_table = table; r.pending_rc = rc;
                    assert_eq!(run_selected_plan(&r, root.path(), SelectedPlanRequest { keys: None, all: Some(true) }).code, "repo-failed");
                    assert_eq!(run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false).code, "repo-failed");
                    assert!(!has_affirmative_dnf(&r.calls.borrow()));
                }
            }
        }
    }

    #[test]
    fn selected_rejects_invalid_repo_list_and_preserves_reasons() {
        let root = test_root();
        let good = MockRunner::new();
        let plan: SelectedPlanResponse = serde_json::from_value(run_selected_plan(&good, root.path(), SelectedPlanRequest { keys: Some(vec!["bash.x86_64".into()]), all: None }).detail).unwrap();
        for repos in ["avalonos AvalonOS\n", "repo id repo name\nfedora Fedora\n  avalonos mirror\n", "repo id repo name\navalonos AvalonOS\0\n", "repo id repo name\navalonos AvalonOS\x01\n"] {
            let mut r = MockRunner::new(); r.repo_list = repos.into();
            assert_eq!(run_selected_plan(&r, root.path(), SelectedPlanRequest { keys: None, all: Some(true) }).code, "repo-failed");
            assert_eq!(run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false).code, "repo-failed");
        }
        for (rc, stderr) in [(1, ""), (0, "Failed to download metadata for repository avalonos\n")] {
            let mut r = MockRunner::new(); r.repo_list_rc = rc; r.repo_list_stderr = stderr.into();
            assert_eq!(run_selected_plan(&r, root.path(), SelectedPlanRequest { keys: None, all: Some(true) }).code, "repo-failed");
            assert_eq!(run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false).code, "repo-failed");
        }
        let mut r = MockRunner::new();
        r.repo_list_stderr = "Failed to download metadata for repository \"avalonos\"\n".into();
        let plan_failure = run_selected_plan(&r, root.path(), SelectedPlanRequest { keys: None, all: Some(true) });
        assert_eq!(plan_failure.detail, serde_json::json!("Repository \"avalonos\" metadata or signature check failed"));
        let apply_failure = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false);
        assert_eq!(apply_failure.detail, plan_failure.detail);
        let mut r = MockRunner::new(); r.makecache_stdout = "Operation aborted by the user.\n".into();
        let result = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: plan.keys, plan_id: plan.plan_id }, &CaptureLog::new(), false);
        assert_eq!(result.code, "repo-failed");
        assert_eq!(result.detail, serde_json::json!("Repository key import refused"));
        assert!(!has_affirmative_dnf(&r.calls.borrow()));
    }

    #[test]
    fn selected_empty_table_with_nonzero_exit_fails_closed() {
        let root = test_root();
        let mut r = MockRunner::new(); r.pending_table = "Nothing to do.\n".into(); r.pending_rc = 1;
        assert_eq!(run_selected_plan(&r, root.path(), SelectedPlanRequest { keys: None, all: Some(true) }).code, "repo-failed");
    }

    #[test]
    fn resolved_item_bound_includes_dependencies() {
        let root = test_root();
        for count in [200usize, 201] {
            let mut runner = MockRunner::new();
            let mut table = "Upgrading:\n bash x86_64 5.2.32-1.fc41 updates 1 KiB\nInstalling dependencies:\n".to_owned();
            for i in 1..count { table.push_str(&format!(" dep{i} x86_64 1-1 updates 1 KiB\n")); }
            table.push_str("Transaction Summary:\n");
            runner.selected_table = Some(table);
            let out = run_selected_plan(&runner, root.path(), parse_selected_plan_request(br#"{"keys":["bash.x86_64"]}"#).unwrap());
            if count == 200 { assert!(out.ok); assert_eq!(out.detail["items"].as_array().unwrap().len(), 200); }
            else { assert_eq!(out.code, "too-large"); assert_eq!(out.detail, "Selection needs more than 200 package changes; select fewer packages"); }
        }
    }

    #[test]
    fn transaction_scriptlets_argv_output_limit_and_repo_identity() {
        let root = test_root();
        let mut r = MockRunner::new();
        let table = "Upgrading:\n bash x86_64 5.2.32-1.fc41 updates 1 KiB\nInstalling dependencies:\n libdep x86_64 1.0-1.fc41 updates 1 KiB\nTransaction Summary:\n";
        r.selected_table = Some(table.into());
        r.tx_table = Some(format!("{table}\x1b[31m\nNothing to do.\n"));
        let plan: SelectedPlanResponse = serde_json::from_value(run_selected_plan(&r, root.path(), parse_selected_plan_request(br#"{"keys":["bash.x86_64"]}"#).unwrap()).detail).unwrap();
        let request = || SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() };
        assert!(run_selected_apply(&r, root.path(), 1000, request(), &CaptureLog::new(), false).ok);
        let calls = r.calls.borrow();
        let tx = calls.iter().find(|(_, a)| a.iter().any(|a| a == "-y")).unwrap();
        assert!(tx.1.ends_with(&["--".into(), "bash-5.2.32-1.fc41.x86_64".into()]));
        drop(calls);
        r.tx_output_limit = true;
        assert_eq!(run_selected_apply(&r, root.path(), 1000, request(), &CaptureLog::new(), false).code, "output-limit");
        r.tx_output_limit = false;
        r.tx_stderr = "2026-12-13T22:42:16+0000 WARNING Skipping repositories: fedora\n".into();
        let out = run_selected_apply(&r, root.path(), 1000, request(), &CaptureLog::new(), false);
        assert_eq!(out.code, "repo-failed");
        assert!(out.detail.as_str().unwrap().contains("fedora"));
        let history = fs::read_to_string(root.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
        assert!(history.lines().last().unwrap().contains("fedora"));
        assert!(!history.lines().last().unwrap().contains("WARNING"));
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(compute_selected_plan_id(&[], &[]).unwrap(), "9177544e8fb819317b54670abbaa81fddff32ed53da2447fa3946291ef78d658");
        assert_eq!(sha256_hex(b"").unwrap(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_hex(b"abc").unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").unwrap(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn selected_plan_positive_keys_all_and_canonical_plan_id() {
        let root = test_root();
        let r = MockRunner::new();

        // Unsorted keys -> sorted output keys and canonical plan_id.
        let req1 = parse_selected_plan_request(br#"{"keys":["nano.x86_64","bash.x86_64"]}"#).unwrap();
        let res1 = run_selected_plan(&r, root.path(), req1);
        assert!(res1.ok);
        assert_eq!(res1.code, "ok");
        assert_eq!(res1.exit, core::EXIT_OK);
        let plan1: SelectedPlanResponse = serde_json::from_value(res1.detail).unwrap();
        assert_eq!(plan1.keys, vec!["bash.x86_64", "nano.x86_64"]);
        assert_eq!(plan1.problems, Vec::<String>::new());
        assert!(valid_plan_id(&plan1.plan_id));
        assert_eq!(plan1.items, vec![
            SelectedItem { object_type: "Package".into(), action: "Upgrade".into(), name: "bash".into(), evr: "5.2.32-1.fc41".into(), arch: "x86_64".into() },
            SelectedItem { object_type: "Package".into(), action: "Upgrade".into(), name: "nano".into(), evr: "8.1-1.fc41".into(), arch: "x86_64".into() },
        ]);
        assert!(!has_affirmative_dnf(&r.calls.borrow()));

        // {"all": true} yields identical sorted keys, items, and plan_id.
        let req_all = parse_selected_plan_request(br#"{"all":true}"#).unwrap();
        let res_all = run_selected_plan(&r, root.path(), req_all);
        assert!(res_all.ok);
        let plan_all: SelectedPlanResponse = serde_json::from_value(res_all.detail).unwrap();
        assert_eq!(plan_all, plan1);

        // Subset selection passes ONLY bash's NEVRA to dnf5 upgrade --assumeno.
        r.calls.borrow_mut().clear();
        let req_sub = parse_selected_plan_request(br#"{"keys":["bash.x86_64"]}"#).unwrap();
        let res_sub = run_selected_plan(&r, root.path(), req_sub);
        assert!(res_sub.ok);
        let plan_sub: SelectedPlanResponse = serde_json::from_value(res_sub.detail).unwrap();
        assert_eq!(plan_sub.keys, vec!["bash.x86_64"]);
        assert_eq!(plan_sub.items.len(), 1);
        assert_ne!(plan_sub.plan_id, plan1.plan_id);
        let calls = r.calls.borrow();
        assert!(!has_affirmative_dnf(&calls));
        assert!(calls.iter().any(|(p, a)| p == core::DNF5 && a.ends_with(&["--".into(), "bash-5.2.32-1.fc41.x86_64".into()])));
        assert!(!calls.iter().any(|(_, a)| a.iter().any(|x| x.contains("nano"))));

        // {"all": true} on Nothing to do returns empty keys/items cleanly.
        let mut empty = MockRunner::new();
        empty.pending_table = "Nothing to do.\n".into();
        empty.pending_rc = 0;
        let res_empty = run_selected_plan(&empty, root.path(), parse_selected_plan_request(br#"{"all":true}"#).unwrap());
        assert!(res_empty.ok);
        let plan_empty: SelectedPlanResponse = serde_json::from_value(res_empty.detail).unwrap();
        assert!(plan_empty.keys.is_empty());
        assert!(plan_empty.items.is_empty());
        assert!(plan_empty.problems.is_empty());
        assert!(valid_plan_id(&plan_empty.plan_id));
    }

    #[test]
    fn selected_plan_maps_all_rpm_actions_for_classify_preview() {
        let root = test_root();
        let mut r = MockRunner::new();
        r.selected_table = Some(
            "Upgrading:\n bash x86_64 5.2.32-1.fc41 updates 2.0 MiB\n replacing oldbash x86_64 5.1-1.fc41 @System 1.0 MiB\nInstalling dependencies:\n libdep x86_64 1.0-1.fc41 updates 100 KiB\nRemoving:\n conflict x86_64 0.1-1.fc41 updates 50 KiB\nDowngrading:\n helper x86_64 1.0-1.fc41 updates 20 KiB\nReinstalling:\n same x86_64 2.0-1.fc41 updates 10 KiB\nTransaction Summary:\n".into()
        );
        let req = parse_selected_plan_request(br#"{"keys":["bash.x86_64"]}"#).unwrap();
        let res = run_selected_plan(&r, root.path(), req);
        assert!(res.ok);
        let plan: SelectedPlanResponse = serde_json::from_value(res.detail).unwrap();
        let actions: BTreeSet<(&str, &str)> = plan.items.iter().map(|i| (i.name.as_str(), i.action.as_str())).collect();
        assert!(actions.contains(&("bash", "Upgrade")));
        assert!(actions.contains(&("oldbash", "Replaced")));
        assert!(actions.contains(&("libdep", "Install")));
        assert!(actions.contains(&("conflict", "Remove")));
        assert!(actions.contains(&("helper", "Downgrade")));
        assert!(actions.contains(&("same", "Reinstall")));
        assert!(plan.items.iter().all(|i| i.object_type == "Package"));
    }

    #[test]
    fn selected_plan_negative_and_repo_failures() {
        let root = test_root();
        let r = MockRunner::new();

        // Schema / combination rejections.
        for raw in [
            br#"{}"#.as_slice(),
            br#"{"all":false}"#,
            br#"{"keys":["bash.x86_64"],"all":true}"#,
            br#"{"keys":["bash.x86_64"],"all":false}"#,
            br#"{"keys":[]}"#,
        ] {
            let req = parse_selected_plan_request(raw).unwrap();
            let res = run_selected_plan(&r, root.path(), req);
            assert!(!res.ok, "accepted {}", String::from_utf8_lossy(raw));
            assert_eq!(res.code, "invalid-input");
            assert_eq!(res.exit, core::EXIT_INVALID);
            assert!(res.detail.is_string());
        }
        // Unknown fields rejected by serde(deny_unknown_fields).
        assert!(parse_selected_plan_request(br#"{"keys":["bash.x86_64"],"extra":1}"#).is_err());
        assert!(parse_selected_plan_request(br#"{"all":true,"extra":1}"#).is_err());

        // Unknown key (not in pending list) and duplicate keys -> invalid-input.
        let unknown = run_selected_plan(&r, root.path(), parse_selected_plan_request(br#"{"keys":["notpending.x86_64"]}"#).unwrap());
        assert!(!unknown.ok);
        assert_eq!(unknown.code, "invalid-input");
        assert_eq!(unknown.exit, core::EXIT_INVALID);

        let dup = run_selected_plan(&r, root.path(), parse_selected_plan_request(br#"{"keys":["bash.x86_64","bash.x86_64"]}"#).unwrap());
        assert!(!dup.ok);
        assert_eq!(dup.code, "invalid-input");
        assert_eq!(dup.exit, core::EXIT_INVALID);

        // avalonos repo failure -> repo-failed (never an empty/zero plan).
        let mut repo_fail = MockRunner::new();
        repo_fail.pending_table = "Nothing to do.\n".into();
        repo_fail.pending_stderr = "Error loading repo \"avalonos\" (skipping due to \"skip_if_unavailable=true\"):\n".into();
        let res = run_selected_plan(&repo_fail, root.path(), parse_selected_plan_request(br#"{"all":true}"#).unwrap());
        assert!(!res.ok);
        assert_eq!(res.code, "repo-failed");
        assert_eq!(res.exit, core::EXIT_FAIL);
        assert!(res.detail.as_str().unwrap().contains("avalonos"));

        // Metadata GPG signature failure -> repo-failed.
        let mut sig_fail = MockRunner::new();
        sig_fail.pending_table.clear();
        sig_fail.pending_stderr = "Failed to download metadata (baseurl: \"https://example.invalid\") for repository \"updates\": repomd.xml GPG signature verification error\n".into();
        let res = run_selected_plan(&sig_fail, root.path(), parse_selected_plan_request(br#"{"all":true}"#).unwrap());
        assert!(!res.ok);
        assert_eq!(res.code, "repo-failed");
        assert!(res.detail.as_str().unwrap().contains("updates"));

        // Key import prompt during plan -> repo-failed.
        let mut key_prompt = MockRunner::new();
        key_prompt.pending_table.clear();
        key_prompt.pending_stderr = "Importing OpenPGP key 0x12345678\n".into();
        let res = run_selected_plan(&key_prompt, root.path(), parse_selected_plan_request(br#"{"all":true}"#).unwrap());
        assert!(!res.ok);
        assert_eq!(res.code, "repo-failed");

        // Fatal scan stops before dnf5.
        let mut bad_scan = MockRunner::new();
        bad_scan.scan_rc = 2;
        let res = run_selected_plan(&bad_scan, root.path(), parse_selected_plan_request(br#"{"all":true}"#).unwrap());
        assert!(!res.ok);
        assert_eq!(res.code, "resolve-failed");
        assert!(bad_scan.calls.borrow().iter().all(|(p, _)| p != core::DNF5));

        // Output limit surfaces cleanly.
        let mut oom = MockRunner::new();
        oom.output_limit = true;
        let res = run_selected_plan(&oom, root.path(), parse_selected_plan_request(br#"{"all":true}"#).unwrap());
        assert!(!res.ok);
        assert_eq!(res.code, "output-limit");

        // Third-party repo attempting to replace a system package fails closed.
        let mut third = MockRunner::new();
        third.pending_table = "Upgrading:\n curl x86_64 1-1 avalonos-sc-extra 1 KiB\nTransaction Summary:\n".into();
        third.selected_table = Some(third.pending_table.clone());
        third.third_party_available = "curl\n".into();
        let res = run_selected_plan(&third, root.path(), parse_selected_plan_request(br#"{"keys":["curl.x86_64"]}"#).unwrap());
        assert!(!res.ok);
        assert_eq!(res.code, "resolve-failed");
    }

    #[test]
    fn key_validation_and_request_bounds() {
        for good in ["bash.x86_64", "python3.14-libs.x86_64", "libstdc++.x86_64", "tzdata.noarch", "pkg_1.aarch64"] {
            assert!(valid_selected_key(good), "rejected valid key {good:?}");
        }
        let long_name = format!("{}.x86_64", "a".repeat(129));
        let long_arch = format!("bash.{}", "a".repeat(17));
        let long_key = format!("{}.{}", "a".repeat(250), "x86_64");
        for bad in [
            "", "bash", ".x86_64", "bash.", "-bash.x86_64", "bash*.x86_64", "bash?.x86_64",
            "../bash.x86_64", "/tmp/bash.x86_64", "bash x.x86_64", "bash.rpm", "bash.RPM",
            "bash.src", "bash.SRC", "bash.nosrc", "bash.NOSRC",
            "evil.rpm.x86_64", "bash\0.x86_64", "bash\n.x86_64", "bash\x1b.x86_64",
            "bash\u{202e}.x86_64", "bash\u{2066}.x86_64", "bash\u{061c}.x86_64",
            "bash\u{200e}.x86_64", "bash.x86-64", "café.x86_64",
            &long_name, &long_arch, &long_key,
        ] {
            assert!(!valid_selected_key(bad), "accepted invalid key {bad:?}");
        }

        // >200 keys rejected.
        let too_many: Vec<String> = (0..201).map(|i| format!("pkg{i}.x86_64")).collect();
        assert!(validate_key_list(&too_many).is_err());
        assert!(validate_key_list(&too_many[..200]).is_ok());

        // Request > 64 KiB rejected; <= 64 KiB accepted.
        let oversized = vec![b' '; SELECTED_REQUEST_MAX + 1];
        assert!(parse_selected_plan_request(&oversized).is_err());
        assert!(parse_selected_apply_request(&oversized).is_err());
        let mut padded = br#"{"all":true}"#.to_vec();
        padded.resize(SELECTED_REQUEST_MAX, b' ');
        assert!(parse_selected_plan_request(&padded).is_ok());

        // Apply request schema and plan_id validation.
        assert!(parse_selected_apply_request(br#"{"keys":["bash.x86_64"],"plan_id":"a","extra":1}"#).is_err());
        let root = test_root();
        let r = MockRunner::new();
        for bad_id in ["", &"a".repeat(63), &"a".repeat(65), &"A".repeat(64), &"g".repeat(64), &format!("{}\n", "a".repeat(63))] {
            let req = SelectedApplyRequest { keys: vec!["bash.x86_64".into()], plan_id: bad_id.into() };
            let res = run_selected_apply(&r, root.path(), 1000, req, &CaptureLog::new(), false);
            assert!(!res.ok);
            assert_eq!(res.code, "invalid-input");
            assert_eq!(res.exit, core::EXIT_INVALID);
        }
        assert!(r.calls.borrow().is_empty());
    }

    #[test]
    fn selected_apply_uses_same_argv_gates_no_y_before_gate_and_records_history() {
        let root = test_root();
        let r = MockRunner::new();
        let plan_res = run_selected_plan(&r, root.path(), parse_selected_plan_request(br#"{"keys":["bash.x86_64"]}"#).unwrap());
        assert!(plan_res.ok);
        let plan: SelectedPlanResponse = serde_json::from_value(plan_res.detail).unwrap();

        r.calls.borrow_mut().clear();
        let log = CaptureLog::new();
        let apply_req = SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() };
        let apply_res = run_selected_apply(&r, root.path(), 1000, apply_req, &log, false);
        assert!(apply_res.ok);
        assert_eq!(apply_res.code, "ok");
        assert_eq!(apply_res.exit, core::EXIT_OK);
        assert!(log.0.borrow().is_empty());

        let outcome: SelectedOutcome = serde_json::from_value(apply_res.detail).unwrap();
        assert_eq!(outcome, SelectedOutcome {
            updated: 1,
            failed: 0,
            upgraded: vec!["bash-5.2.32-1.fc41.x86_64".into()],
            message: "Updated 1 package.".into(),
        });

        let calls = r.calls.borrow();
        assert_eq!(calls[0].0, core::SCAN);
        let dump_idx = calls.iter().position(|(p, a)| p == core::DNF5 && a.iter().any(|x| x == sc_helper::repo_keys::DUMP_ARG)).unwrap();
        let refresh_idx = calls.iter().position(|(p, a)| p == core::DNF5 && a.iter().any(|x| x == "makecache")).unwrap();
        let tx_idx = calls.iter().position(|(p, a)| p == core::DNF5 && a.iter().any(|x| x == "-y")).unwrap();
        let verify_idx = calls.iter().position(|(p, a)| p == core::DNF5 && a.iter().any(|x| x == VERIFY_QF)).unwrap();

        // Gates strictly precede -y; no -y appears anywhere before the transaction.
        assert!(dump_idx < refresh_idx && refresh_idx < tx_idx && tx_idx < verify_idx);
        let resolves: Vec<_> = calls.iter().enumerate().filter(|(_, (_, a))| a.iter().any(|x| x == "upgrade") && a.iter().any(|x| x == "--assumeno")).collect();
        assert_eq!(resolves.len(), 2);
        assert!(resolves.iter().all(|(i, (_, a))| *i > refresh_idx && *i < tx_idx && a.iter().any(|x| x == "--setopt=cacheonly=metadata") && a.iter().any(|x| x == "--setopt=metadata_expire=never")));
        assert!(!has_affirmative_dnf(&calls[..tx_idx]));
        assert_eq!(calls[refresh_idx].1, args(sc_helper::METADATA_REFRESH));
        assert_eq!(calls[tx_idx].1, vec![
            "--setopt=avalonos.skip_if_unavailable=0",
            "--setopt=sslverify=1",
            "--setopt=metadata_expire=never",
            "-y",
            "--setopt=cacheonly=metadata",
            "upgrade",
            "--",
            "bash-5.2.32-1.fc41.x86_64",
        ]);
        assert!(!calls[tx_idx].1.iter().any(|x| x.contains("nano")));
        assert_eq!(calls[verify_idx].1.last().map(String::as_str), Some("bash-5.2.32-1.fc41.x86_64"));

        // History entry recorded accurately.
        let history_text = fs::read_to_string(root.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
        let entry: serde_json::Value = serde_json::from_str(history_text.trim()).unwrap();
        assert_eq!(entry["verb"], "update-selected");
        assert_eq!(entry["uid"], 1000);
        assert_eq!(entry["keys"], serde_json::json!(["bash.x86_64"]));
        assert_eq!(entry["plan_id"], plan.plan_id);
        assert_eq!(entry["result"], "ok");
        assert_eq!(entry["outcome"]["updated"], 1);
        assert_eq!(entry["outcome"]["failed"], 0);
        assert_eq!(entry["outcome"]["upgraded"], serde_json::json!(["bash-5.2.32-1.fc41.x86_64"]));
    }

    #[test]
    fn selected_apply_drift_after_refresh_applies_nothing() {
        let root = test_root();
        let mut r = MockRunner::new();
        let plan_res = run_selected_plan(&r, root.path(), parse_selected_plan_request(br#"{"keys":["bash.x86_64"]}"#).unwrap());
        let plan: SelectedPlanResponse = serde_json::from_value(plan_res.detail).unwrap();

        // Drift 1: resolved version changes between plan and apply.
        r.selected_table = Some("Upgrading:\n bash x86_64 5.2.33-1.fc41 updates 2.0 MiB\nTransaction Summary:\n".into());
        r.calls.borrow_mut().clear();
        let drift_evr = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false);
        assert!(!drift_evr.ok);
        assert_eq!(drift_evr.code, "plan-drift");
        assert_eq!(drift_evr.exit, core::EXIT_DRIFT);
        assert!(!has_affirmative_dnf(&r.calls.borrow()));
        assert!(r.calls.borrow().iter().any(|(_, a)| a.iter().any(|x| x == "makecache")));

        // Drift 2: repository changes for the same NEVRA.
        r.selected_table = Some("Upgrading:\n bash x86_64 5.2.32-1.fc41 fedora 2.0 MiB\nTransaction Summary:\n".into());
        r.calls.borrow_mut().clear();
        let drift_repo = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false);
        assert_eq!(drift_repo.code, "plan-drift");
        assert_eq!(drift_repo.exit, core::EXIT_DRIFT);
        assert!(!has_affirmative_dnf(&r.calls.borrow()));

        // Drift 3: extra dependency appears in resolved transaction.
        r.selected_table = Some("Upgrading:\n bash x86_64 5.2.32-1.fc41 updates 2.0 MiB\nInstalling dependencies:\n libdep x86_64 1.0-1.fc41 updates 100 KiB\nTransaction Summary:\n".into());
        r.calls.borrow_mut().clear();
        let drift_dep = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false);
        assert_eq!(drift_dep.code, "plan-drift");
        assert_eq!(drift_dep.exit, core::EXIT_DRIFT);
        assert!(!has_affirmative_dnf(&r.calls.borrow()));

        // No history file written on drift.
        assert!(!root.path().join("var/lib/avalonos/software-center/history.jsonl").exists());
    }

    #[test]
    fn selected_apply_failures_leave_nothing_applied_and_fail_closed() {
        let root = test_root();
        let r = MockRunner::new();
        let plan_res = run_selected_plan(&r, root.path(), parse_selected_plan_request(br#"{"keys":["bash.x86_64"]}"#).unwrap());
        let plan: SelectedPlanResponse = serde_json::from_value(plan_res.detail).unwrap();

        // 1. Unknown key at apply time -> drift, no -y.
        let unknown = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: vec!["bogus.x86_64".into()], plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false);
        assert_eq!(unknown.code, "plan-drift");
        assert_eq!(unknown.exit, core::EXIT_DRIFT);
        assert!(!has_affirmative_dnf(&r.calls.borrow()));

        // 2. Fatal scan stops before dnf5.
        let mut bad_scan = MockRunner::new();
        bad_scan.scan_rc = 2;
        let res = run_selected_apply(&bad_scan, root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false);
        assert_eq!(res.code, "update-failed");
        assert_eq!(res.exit, core::EXIT_FAIL);
        assert!(bad_scan.calls.borrow().iter().all(|(p, _)| p != core::DNF5));

        // 3. Untrusted key stops before makecache and -y.
        let mut untrusted = MockRunner::new();
        untrusted.hostile_dump = true;
        let res = run_selected_apply(&untrusted, root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false);
        assert_eq!(res.code, "untrusted-key");
        assert_eq!(res.exit, core::EXIT_FAIL);
        assert!(!has_affirmative_dnf(&untrusted.calls.borrow()));
        assert!(!untrusted.calls.borrow().iter().any(|(p, _)| p == sc_helper::repo_keys::GPG));

        // 4. Metadata refresh key-import refusal stops before -y.
        let mut refused = MockRunner::new();
        refused.refuse_makecache = true;
        let res = run_selected_apply(&refused, root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false);
        assert_eq!(res.code, "repo-failed");
        assert_eq!(res.exit, core::EXIT_FAIL);
        assert!(!has_affirmative_dnf(&refused.calls.borrow()));

        // 5. Unsupported transaction action (Remove) stops before -y after the key gate and refresh.
        let mut removal = MockRunner::new();
        removal.selected_table = Some("Upgrading:\n bash x86_64 5.2.32-1.fc41 updates 2.0 MiB\nRemoving:\n conflict x86_64 0.1-1.fc41 updates 50 KiB\nTransaction Summary:\n".into());
        let rm_plan: SelectedPlanResponse = serde_json::from_value(run_selected_plan(&removal, root.path(), parse_selected_plan_request(br#"{"keys":["bash.x86_64"]}"#).unwrap()).detail).unwrap();
        removal.calls.borrow_mut().clear();
        let res = run_selected_apply(&removal, root.path(), 1000, SelectedApplyRequest { keys: rm_plan.keys, plan_id: rm_plan.plan_id }, &CaptureLog::new(), false);
        assert_eq!(res.code, "update-failed");
        assert_eq!(res.exit, core::EXIT_FAIL);
        assert!(!has_affirmative_dnf(&removal.calls.borrow()));

        // 6. Lock failure (unsafe lock directory) stops before scan and dnf5.
        let bad_root = tempfile::tempdir().unwrap();
        fs::create_dir_all(bad_root.path().join("run/avalonos")).unwrap();
        fs::set_permissions(bad_root.path().join("run/avalonos"), fs::Permissions::from_mode(0o777)).unwrap();
        let lock_runner = MockRunner::new();
        let res = run_selected_apply(&lock_runner, bad_root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false);
        assert_eq!(res.code, "lock-failed");
        assert_eq!(res.exit, core::EXIT_FAIL);
        assert!(lock_runner.calls.borrow().is_empty());

        // 7. avalonos repo failure during transaction -> repo-failed, logged, recorded in history.
        let r_av_root = test_root();
        let mut r_av = MockRunner::new();
        r_av.tx_stderr = "Error loading repo \"avalonos\" (skipping due to \"skip_if_unavailable=true\"):\n".into();
        let log = CaptureLog::new();
        let res = run_selected_apply(&r_av, r_av_root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &log, false);
        assert!(!res.ok);
        assert_eq!(res.code, "repo-failed");
        assert_eq!(res.exit, core::EXIT_FAIL);
        assert!(res.detail.is_string());
        assert_eq!(log.0.borrow().len(), 1);
        let hist: serde_json::Value = serde_json::from_str(fs::read_to_string(r_av_root.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap().trim()).unwrap();
        assert_eq!(hist["result"], "failed");
        assert_eq!(hist["outcome"]["failed"], 1);
        assert_eq!(hist["outcome"]["updated"], 0);

        // 8. Post-transaction verification mismatches fail closed, log, and record history.
        for (mode, expected_reason) in [
            (VerifyMode::NevraMismatch, "nevra-mismatch"),
            (VerifyMode::RepoMismatch, "repo-mismatch"),
            (VerifyMode::Empty, "unexpected-row-count"),
            (VerifyMode::QueryFail, "query-failed"),
        ] {
            let v_root = test_root();
            let mut vr = MockRunner::new();
            vr.verify = mode;
            let vlog = CaptureLog::new();
            let res = run_selected_apply(&vr, v_root.path(), 1000, SelectedApplyRequest { keys: plan.keys.clone(), plan_id: plan.plan_id.clone() }, &vlog, false);
            assert!(!res.ok);
            assert_eq!(res.code, "failed");
            assert_eq!(res.exit, core::EXIT_FAIL);
            assert!(res.detail.is_string());
            assert!(vlog.0.borrow()[0].contains(expected_reason));
            let hist: serde_json::Value = serde_json::from_str(fs::read_to_string(v_root.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap().trim()).unwrap();
            assert_eq!(hist["result"], "failed");
            assert_eq!(hist["outcome"]["failed"], 1);
        }

        // 9. Non-zero dnf5 transaction failure -> failed, recorded in history.
        let f_root = test_root();
        let mut fr = MockRunner::new();
        fr.tx_rc = 1;
        let res = run_selected_apply(&fr, f_root.path(), 1000, SelectedApplyRequest { keys: plan.keys, plan_id: plan.plan_id }, &CaptureLog::new(), false);
        assert!(!res.ok);
        assert_eq!(res.code, "failed");
        assert_eq!(res.exit, core::EXIT_FAIL);
        let hist: serde_json::Value = serde_json::from_str(fs::read_to_string(f_root.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap().trim()).unwrap();
        assert_eq!(hist["result"], "failed");
    }

    #[test]
    fn refresh_changes_resolved_dependencies_before_commit() {
        let root = test_root();
        let mut r = MockRunner::new();
        let plan: SelectedPlanResponse = serde_json::from_value(run_selected_plan(&r, root.path(), SelectedPlanRequest { keys: Some(vec!["bash.x86_64".into()]), all: None }).detail).unwrap();
        r.refreshed.set(false);
        r.after_refresh_table = Some("Upgrading:\n bash x86_64 5.2.32-1.fc41 updates 2 MiB\nInstalling dependencies:\n extra x86_64 1-1 updates 1 KiB\nTransaction Summary:\n".into());
        let result = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: plan.keys, plan_id: plan.plan_id }, &CaptureLog::new(), false);
        assert_eq!((result.code, result.exit), ("plan-drift", core::EXIT_DRIFT));
        assert!(r.refreshed.get());
        assert!(!has_affirmative_dnf(&r.calls.borrow()));
    }

    #[test]
    fn empty_all_commit_and_vanished_key_are_drift_safe() {
        let root = test_root();
        let mut r = MockRunner::new();
        r.pending_table = "Nothing to do.\n".into();
        r.pending_rc = 0;
        let plan: SelectedPlanResponse = serde_json::from_value(run_selected_plan(&r, root.path(), SelectedPlanRequest { keys: None, all: Some(true) }).detail).unwrap();
        assert!(plan.keys.is_empty() && plan.items.is_empty() && plan.problems.is_empty());
        let result = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: vec![], plan_id: plan.plan_id.clone() }, &CaptureLog::new(), false);
        assert_eq!(result.detail, serde_json::json!({"updated":0,"failed":0,"upgraded":[],"message":"No updates to apply."}));
        assert!(!has_affirmative_dnf(&r.calls.borrow()));
        let wrong = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: vec![], plan_id: "0".repeat(64) }, &CaptureLog::new(), false);
        assert_eq!((wrong.code, wrong.exit), ("plan-drift", core::EXIT_DRIFT));
        r.pending_table = PENDING_TABLE.into();
        let changed = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: vec![], plan_id: plan.plan_id }, &CaptureLog::new(), false);
        assert_eq!((changed.code, changed.exit), ("plan-drift", core::EXIT_DRIFT));
        r.pending_table = "Nothing to do.\n".into();
        let vanished = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: vec!["bash.x86_64".into()], plan_id: "0".repeat(64) }, &CaptureLog::new(), false);
        assert_eq!((vanished.code, vanished.exit), ("plan-drift", core::EXIT_DRIFT));
    }

    #[test]
    fn origin_queries_reject_success_with_repository_or_key_warnings() {
        let rpm = parse_rpm("Upgrading:\n curl x86_64 1-1 avalonos-sc-example 1 KiB\nTransaction Summary:\n").unwrap();
        for warning in ["Skipping repositories: fedora, updates\n", "Failed to download metadata for repository updates\n", "Importing OpenPGP key\n", "GPG check FAILED\n", "Signature verification failed\n"] {
            for installed in [false, true] {
                let mut r = MockRunner::new();
                r.third_party_installed = "avalonos-sc-example\n".into();
                if installed { r.origin_installed_stderr = warning.into(); } else { r.origin_available_stderr = warning.into(); }
                assert!(check_third_party_origins(&r, &rpm, true).is_err(), "{warning}");
            }
        }
    }

    #[test]
    fn transaction_output_must_match_complete_reviewed_actions() {
        let root = test_root();
        let mut r = MockRunner::new();
        let plan: SelectedPlanResponse = serde_json::from_value(run_selected_plan(&r, root.path(), SelectedPlanRequest { keys: Some(vec!["bash.x86_64".into()]), all: None }).detail).unwrap();
        r.tx_table = Some("Upgrading:\n bash x86_64 5.2.32-1.fc41 updates 2 MiB\nInstalling dependencies:\n extra x86_64 1-1 updates 1 KiB\nTransaction Summary:\n".into());
        let result = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: plan.keys, plan_id: plan.plan_id }, &CaptureLog::new(), false);
        assert_eq!((result.code, result.exit), ("failed", core::EXIT_FAIL));
    }

    #[test]
    fn update_all_behavior_remains_unchanged() {
        let root = test_root();
        let r = MockRunner::new();
        // Existing update-all resolve + apply_and_record still works identically.
        let plan = resolve(&r).unwrap();
        assert_eq!(plan.rpm.len(), 2);
        assert!(plan.flatpak.is_empty());
        let log = CaptureLog::new();
        let exit = apply_and_record(&r, root.path(), 1000, &plan, &log);
        assert_eq!(exit, core::EXIT_OK);
        assert!(log.0.borrow().is_empty());
        let hist: serde_json::Value = serde_json::from_str(fs::read_to_string(root.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap().trim()).unwrap();
        assert_eq!(hist["verb"], "update-all");
        assert_eq!(hist["result"], "ok");
        assert_eq!(hist["outcome"]["rpm"]["updated"], 2);
        assert_eq!(hist["outcome"]["rpm"]["failed"], 0);

        // Drift still returns EXIT_DRIFT on update-all.
        let mut drifted = plan.clone();
        drifted.rpm[0].nevra.push('x');
        assert_eq!(apply_and_record(&r, root.path(), 1000, &drifted, &CaptureLog::new()), core::EXIT_DRIFT);

        // Unknown verbs still return EXIT_INVALID.
        assert_eq!(dispatch(&r, root.path(), 1000, "unknown-verb"), core::EXIT_INVALID);
        assert_eq!(dispatch(&r, root.path(), 1000, "list-updates"), core::EXIT_INVALID);
    }

    #[test]
    fn selected_scan_warn_multi_pkg_sanitize_and_reply_cap() {
        let root = test_root();
        let mut r = MockRunner::new();
        r.scan_rc = 1;
        let plan_res = run_selected_plan(&r, root.path(), parse_selected_plan_request(br#"{"all":true}"#).unwrap());
        assert!(plan_res.ok);
        let plan: SelectedPlanResponse = serde_json::from_value(plan_res.detail).unwrap();
        assert_eq!(plan.keys, vec!["bash.x86_64", "nano.x86_64"]);

        let apply_res = run_selected_apply(&r, root.path(), 1000, SelectedApplyRequest { keys: plan.keys, plan_id: plan.plan_id }, &CaptureLog::new(), false);
        assert!(apply_res.ok);
        let outcome: SelectedOutcome = serde_json::from_value(apply_res.detail).unwrap();
        assert_eq!(outcome.updated, 2);
        assert_eq!(outcome.failed, 0);
        assert_eq!(outcome.message, "Updated 2 packages.");
        assert_eq!(outcome.upgraded, vec!["bash-5.2.32-1.fc41.x86_64", "nano-8.1-1.fc41.x86_64"]);

        // Sanitization strips control and bidi chars and respects byte limit on UTF-8 boundary.
        let dirty = format!("ok\x00\n\x1b\u{202e}\u{2066}\u{061c}{}", "é".repeat(200));
        let clean = sanitize_short(&dirty);
        assert!(clean.len() <= SELECTED_MAX_STRING_BYTES);
        assert!(!clean.chars().any(is_forbidden_char));
        assert!(clean.starts_with("ok??????"));

        // Include the result envelope when enforcing the reply cap.
        let almost = "x".repeat(SELECTED_REPLY_MAX - 2);
        assert_eq!(DispatchOutcome::ok_bounded(&almost).code, "output-limit");
        let huge = vec!["x".repeat(1024); 600];
        let capped = DispatchOutcome::ok_bounded(&huge);
        assert!(!capped.ok);
        assert_eq!(capped.code, "output-limit");
        assert_eq!(capped.exit, core::EXIT_FAIL);
    }

    #[test]
    fn selected_plan_supports_installonly_kernel_and_preserves_install_action() {
        let root = test_root();
        let mut r = MockRunner::new();
        let kernel_table = "\
Package      Arch   Version          Repository Size
Installing:
 kernel-core x86_64 0:7.3.9-200.fc44 updates    136.2 MiB
Installing dependencies:
 newdep      x86_64 0:1.0-1.fc44     updates     10.0 KiB

Transaction Summary:
 Installing: 2 packages
";
        r.pending_table = kernel_table.to_owned();
        r.selected_table = Some(
            "Package Arch Version Repository Size\nInstalling:\n kernel-core x86_64 0:7.3.9-200.fc44 updates 136.2 MiB\nTransaction Summary:\n".to_owned(),
        );
        r.installed_qf = "kernel-core\tx86_64\t7.3.8-200.fc44\n".to_owned();
        r.upgrades_qf =
            "kernel-core\tx86_64\t7.3.9-200.fc44\tupdates\t18432000\tThe Linux kernel\n".to_owned();

        // Explicit key for installonly kernel-core succeeds and keeps wire action "Install".
        let req = parse_selected_plan_request(br#"{"keys":["kernel-core.x86_64"]}"#).unwrap();
        let res = run_selected_plan(&r, root.path(), req);
        assert!(res.ok, "installonly kernel plan failed: {res:?}");
        let plan: SelectedPlanResponse = serde_json::from_value(res.detail).unwrap();
        assert_eq!(plan.keys, vec!["kernel-core.x86_64"]);
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].name, "kernel-core");
        assert_eq!(plan.items[0].action, "Install");

        // {"all": true} also includes kernel-core.x86_64 and excludes brand-new dependency newdep.
        let res_all = run_selected_plan(&r, root.path(), parse_selected_plan_request(br#"{"all":true}"#).unwrap());
        assert!(res_all.ok);
        let plan_all: SelectedPlanResponse = serde_json::from_value(res_all.detail).unwrap();
        assert_eq!(plan_all.keys, vec!["kernel-core.x86_64"]);

        // Brand-new dependency is NOT accepted as a pending update key.
        let res_dep = run_selected_plan(&r, root.path(), parse_selected_plan_request(br#"{"keys":["newdep.x86_64"]}"#).unwrap());
        assert!(!res_dep.ok && res_dep.code == "invalid-input");
    }
}
