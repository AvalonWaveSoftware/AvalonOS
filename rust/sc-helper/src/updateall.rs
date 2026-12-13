//! Resolve and apply the reviewed system update transaction.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;
use serde::{Deserialize, Serialize};
use crate::core::{self, CoreError, Runner};

const TIMEOUT: Duration = Duration::from_secs(600);
const MAX_ITEMS: usize = 200;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rpm { pub(crate) name: String, nevra: String, arch: String, pub(crate) repo: String, pub(crate) action: String }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Flatpak { #[serde(rename = "ref")] reference: String, remote: String, current_commit: String, new_commit: String, more_access: Vec<String> }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Plan { rpm: Vec<Rpm>, flatpak: Vec<Flatpak>, sources: BTreeMap<String, usize>, third_party: Vec<String>, components: usize }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

fn token(s: &str, extra: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b) || extra.as_bytes().contains(&b)) && !s.starts_with('-')
}
fn size(s: &str) -> bool {
    if s.len() > 64 || s.is_empty() { return false; }
    let mut number = true; let mut digits = 0; let mut dots = 0;
    for b in s.bytes() {
        if number && b.is_ascii_digit() { digits += 1; }
        else if number && b == b'.' { dots += 1; }
        else if b.is_ascii_alphabetic() { number = false; }
        else { return false; }
    }
    digits > 0 && dots <= 1
}
fn package(s: &str) -> bool { sc_helper::valid_names(&[s.to_owned()]) }
fn repo(s: &str) -> bool { token(s, "", 255) }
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

// DNF 5.4 renders sizes as one or two fields and may include replacing sub-rows.
pub(crate) fn parse_rpm(text: &str) -> Result<Vec<Rpm>, CoreError> {
    if text.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) { return Err(CoreError::Invalid("invalid control character")); }
    let mut section = ""; let mut rows = Vec::new(); let mut saw_summary = false; let mut in_transaction = false; let mut can_replace = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "Transaction Summary:" { saw_summary = true; break; }
        if let Some(title) = line.strip_suffix(':') {
            let next = match title { "Upgrading" => "upgrade", "Installing" | "Installing dependencies" | "Installing weak dependencies" => "install", "Removing" | "Removing dependent packages" | "Removing unused dependencies" => "remove", "Downgrading" => "downgrade", "Reinstalling" => "reinstall", "Replacing" => "replace", _ => "" };
            if next.is_empty() && (in_transaction || title.starts_with("Installing") || title.starts_with("Removing") || title.starts_with("Upgrading")) { return Err(CoreError::Invalid("unknown transaction section")); }
            if !next.is_empty() { in_transaction = true; }
            section = next; can_replace = false;
            continue;
        }
        if section.is_empty() {
            if line.split_ascii_whitespace().next() == Some("replacing") { return Err(CoreError::Invalid("unexpected replacing row")); }
            continue;
        }
        if line.is_empty() || line.starts_with("Package ") || line.bytes().all(|b| b == b'-' || b == b' ') { can_replace = false; continue; }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let replacing = fields.first() == Some(&"replacing");
        if replacing && (!can_replace || !["upgrade", "downgrade", "reinstall", "replace"].contains(&section)) { return Err(CoreError::Invalid("unexpected replacing row")); }
        let offset = usize::from(replacing);
        if !(fields.len() == 5 + offset || fields.len() == 6 + offset) { return Err(CoreError::Invalid("unrecognized transaction row")); }
        let (name, arch, evr, source) = (fields[offset], fields[offset + 1], fields[offset + 2], fields[offset + 3]);
        let source_valid = if replacing { source.strip_prefix('@').map_or_else(|| repo(source), repo) } else { repo(source) };
        if !package(name) || !token(arch, "", 64) || !token(evr, ":~^", 255) || !source_valid || !size(fields[offset + 4]) || (fields.len() == 6 + offset && (fields[offset + 5].len() > 16 || !fields[offset + 5].bytes().all(|b| b.is_ascii_alphabetic()))) { return Err(CoreError::Invalid("invalid transaction row")); }
        if replacing { can_replace = false; continue; }
        can_replace = true;
        let nevra = format!("{name}-{evr}.{arch}");
        if !package(&nevra) { return Err(CoreError::Invalid("invalid nevra")); }
        rows.push(Rpm { name: name.into(), nevra, arch: arch.into(), repo: source.into(), action: section.into() });
        if rows.len() > MAX_ITEMS { return Err(CoreError::Invalid("too many packages")); }
    }
    if saw_summary && rows.is_empty() { return Err(CoreError::Invalid("empty transaction summary")); }
    if !saw_summary && !text.contains("Nothing to do") { return Err(CoreError::Invalid("missing transaction summary")); }
    rows.sort();
    if rows.windows(2).any(|w| w[0] == w[1]) { return Err(CoreError::Invalid("duplicate package")); }
    Ok(rows)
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
    let rpm = parse_rpm(&output(runner, core::DNF5, dnf(&["upgrade", "--assumeno", "--"]), true)?)?;
    // Check both available built-in packages and the installed package's origin.
    for p in rpm.iter().filter(|p| p.repo.starts_with("avalonos-sc-")) {
        let available = output(runner, core::DNF5, dnf(&["repoquery", "--available", "--repo=fedora,updates,avalonos", "--queryformat=%{name}", "--", &p.name]), false)?;
        if available.lines().any(|s| s.trim() == p.name) { return Err(CoreError::Invalid("source would replace a system package")); }
        let installed = output(runner, core::DNF5, dnf(&["repoquery", "--installed", "--queryformat=%{from_repo}", "--", &p.name]), false)?;
        if installed.lines().any(|s| ["fedora", "updates", "avalonos"].contains(&s.trim())) { return Err(CoreError::Invalid("source would replace a system package")); }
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

#[derive(Debug, Serialize, PartialEq, Eq)]
struct Counts { updated: usize, failed: usize }
#[derive(Debug, Serialize, PartialEq, Eq)]
struct Outcome { rpm: Counts, flatpak: Counts, scan: core::ScanVerdict }
fn apply(runner: &dyn Runner, reviewed: &Plan) -> Result<Option<Outcome>, CoreError> {
    let scan = core::scan_gate(runner)?;
    let fresh = resolve(runner)?;
    if &fresh != reviewed { return Ok(None); }
    let mut result = Outcome { rpm: Counts { updated: 0, failed: 0 }, flatpak: Counts { updated: 0, failed: 0 }, scan };
    if !fresh.rpm.is_empty() {
        // Removal and replacement transactions cannot be expressed safely as pinned upgrades.
        if fresh.rpm.iter().any(|p| p.action != "upgrade" && p.action != "install") { return Err(CoreError::Invalid("unsupported transaction action")); }
        let mut argv = dnf(&["upgrade", "--"]);
        argv.extend(fresh.rpm.iter().map(|p| p.nevra.clone()));
        match runner.run(core::DNF5, &argv, None, TIMEOUT) {
            Ok(out) if out.status.success() => result.rpm.updated = fresh.rpm.len(),
            _ => result.rpm.failed = fresh.rpm.len(),
        }
    }
    for p in &fresh.flatpak {
        let argv = vec!["update".into(), "--system".into(), "--noninteractive".into(), format!("--commit={}", p.new_commit), p.reference.clone()];
        match runner.run(core::FLATPAK, &argv, None, TIMEOUT) {
            Ok(out) if out.status.success() => result.flatpak.updated += 1,
            _ => result.flatpak.failed += 1,
        }
    }
    Ok(Some(result))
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
            match apply(runner, &plan) {
                Ok(None) => failure("plan-drift", "Updates changed; review them again", core::EXIT_DRIFT),
                Err(_) => failure("update-failed", "Unable to verify updates safely", core::EXIT_FAIL),
                Ok(Some(outcome)) => {
                    let ok = outcome.rpm.failed == 0 && outcome.flatpak.failed == 0;
                    let history = serde_json::json!({"verb":"update-all", "uid":uid, "plan":plan, "result":if ok { "ok" } else { "partial" }, "outcome":outcome});
                    let logged = core::history_append(root, &history).is_ok();
                    core::result(ok && logged, if !logged { "history-failed" } else if ok { "ok" } else { "partial" }, serde_json::json!(outcome));
                    if ok && logged { core::EXIT_OK } else { core::EXIT_FAIL }
                }
            }
        }
        _ => failure("invalid-input", "Unknown verb", core::EXIT_INVALID),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};
    const TABLE: &str = "Package                 Arch       Version           Repository        Size\nUpgrading:\n bash                    x86_64     5.2.32-1.fc41    updates           2.0 MiB\n nano                    x86_64     8.1-1.fc41       fedora            800 KiB\n\nTransaction Summary:\n Upgrading: 2 packages\n";
    struct Fake { calls: RefCell<Vec<(String, Vec<String>)>>, fail_update: bool, scan_rc: i32 }
    impl Runner for Fake {
        fn run(&self, prog: &'static str, argv: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
            self.calls.borrow_mut().push((prog.into(), argv.to_vec()));
            let is_update = prog == core::FLATPAK && argv.first().map(String::as_str) == Some("update");
            let text = if prog == core::DNF5 && argv.iter().any(|x| x == "--assumeno") { TABLE.to_owned() }
                else if prog == core::FLATPAK && argv.first().map(String::as_str) == Some("remote-ls") { format!("app/org.example.App/x86_64/stable\tflathub\t{}\n", "b".repeat(64)) }
                else if argv.iter().any(|x| x == "--show-commit") { "a".repeat(64) }
                else if argv.iter().any(|x| x == "-m") { "[Context]\nshared=network;\n".into() }
                else { String::new() };
            Ok(Output { status: ExitStatus::from_raw(if prog == core::SCAN { self.scan_rc << 8 } else if is_update && self.fail_update { 1 << 8 } else { 0 }), stdout: text.into_bytes(), stderr: vec![] })
        }
    }
    fn fake(fail_update: bool) -> Fake { Fake { calls: RefCell::new(Vec::new()), fail_update, scan_rc: 0 } }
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
