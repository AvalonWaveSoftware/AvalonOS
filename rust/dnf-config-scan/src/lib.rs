//! Parsing and conservative policy checks for effective dnf5 configuration.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

mod inventory;

pub type Config = BTreeMap<String, String>;
pub type Repos = BTreeMap<String, Config>;
const FEDORA_RELEASE: u32 = 44;
const MAX_LINES: usize = 100_000;
const MAX_LINE: usize = 65_536;
const MANAGED_EXCLUDES: &str = "avalonos-*,kernel,kernel-*,glibc,glibc-*,systemd,systemd-*,sudo,openssl,openssl-*,polkit,polkit-*,pam,rpm,rpm-*,dnf,dnf5,dnf5-*,libdnf5,libdnf5-*,shim-*,grub2-*,selinux-policy,selinux-policy-*,flatpak,flatpak-*,greetd,bash,coreutils,filesystem,setup";

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.:".contains(&c))
}
fn assignment(line: &str, map: &mut Config) -> Result<(), &'static str> {
    let (key, value) = line.split_once('=').unwrap_or((line, ""));
    let key = key.trim();
    if key.is_empty() || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') { return Err("invalid key"); }
    if map.insert(key.to_owned(), value.trim().to_owned()).is_some() { return Err("duplicate key"); }
    Ok(())
}
pub fn parse_main(text: &str) -> Result<Config, &'static str> {
    let mut result = Config::new();
    let mut started = false;
    for (n, line) in text.lines().enumerate() {
        if n >= MAX_LINES || line.len() > MAX_LINE { return Err("dump limit"); }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        if !started && line == "======== Main configuration: ========" {
            started = true;
            continue;
        }
        started = true;
        assignment(line, &mut result)?;
    }
    if result.is_empty() { return Err("empty dump"); }
    Ok(result)
}
pub fn parse_repos(text: &str) -> Result<Repos, &'static str> {
    let mut result = Repos::new();
    let mut current: Option<String> = None;
    for (n, line) in text.lines().enumerate() {
        if n >= MAX_LINES || line.len() > MAX_LINE { return Err("dump limit"); }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        if line.starts_with("======== ") {
            let id = line.strip_prefix("======== \"").and_then(|s| s.split_once("\" repository configuration:")).map(|x| x.0).ok_or("bad repo header")?;
            if !valid_id(id) || result.insert(id.to_owned(), Config::new()).is_some() { return Err("duplicate or invalid repo"); }
            current = Some(id.to_owned());
        } else {
            let id = current.as_ref().ok_or("assignment before repo")?;
            assignment(line, result.get_mut(id).ok_or("missing repo")?)?;
        }
    }
    Ok(result)
}
/// Accept the dnf JSON list or a single object containing the list.
pub fn parse_inventory(text: &str) -> Result<BTreeMap<String, bool>, &'static str> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| "invalid inventory JSON")?;
    let list = v.as_array().or_else(|| v.as_object().and_then(|m| m.get("repos")).and_then(|v| v.as_array())).ok_or("invalid inventory shape")?;
    if list.len() > MAX_LINES { return Err("inventory limit"); }
    let mut result = BTreeMap::new();
    for item in list {
        let id = item.get("id").and_then(|v| v.as_str()).filter(|s| valid_id(s)).ok_or("invalid inventory id")?;
        let enabled = item.get("is_enabled").and_then(|v| v.as_bool()).ok_or("invalid inventory enabled")?;
        if result.insert(id.to_owned(), enabled).is_some() { return Err("duplicate inventory id"); }
    }
    Ok(result)
}
fn flag(v: Option<&String>) -> Option<bool> {
    match v?.as_str() { "1" | "true" | "True" => Some(true), "0" | "false" | "False" => Some(false), _ => None }
}
fn tokens(s: &str) -> BTreeSet<&str> { s.split(|c: char| c == ',' || c.is_ascii_whitespace()).filter(|s| !s.is_empty()).collect() }
fn https(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') || authority.contains('\\') || authority.bytes().any(|c| c.is_ascii_control() || c.is_ascii_whitespace()) { return false; }
    if let Some(ipv6) = authority.strip_prefix('[') {
        let Some((host, suffix)) = ipv6.split_once(']') else { return false };
        return host.parse::<std::net::Ipv6Addr>().is_ok() && (suffix.is_empty() || valid_port(suffix));
    }
    let (host, port) = match authority.split_once(':') { Some((host, port)) => (host, Some(port)), None => (authority, None) };
    !host.is_empty() && host.split('.').all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-') && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
        && port.is_none_or(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0))
}
fn valid_port(s: &str) -> bool {
    s.strip_prefix(':').is_some_and(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0))
}
fn key_path(s: &str) -> bool {
    let Some(name) = s.strip_prefix("file:///etc/pki/rpm-gpg/") else { return false };
    !name.is_empty() && name != "." && name != ".." && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}
#[derive(Debug)]
pub struct Finding { pub id: String, pub severity: &'static str, pub file: String, pub key: String, pub expected: String, pub actual: String }
fn finding(out: &mut Vec<Finding>, id: &str, severity: &'static str, key: &str, expected: &str, actual: &str) {
    // Never echo untrusted values: URLs and arbitrary configuration can contain secrets.
    out.push(Finding { id: id.into(), severity, file: String::new(), key: key.into(), expected: expected.into(), actual: actual.into() });
}
pub fn check(main: &Config, repos: &Repos, inventory: &BTreeMap<String, bool>, policy: &Repos) -> Vec<Finding> {
    let mut out = Vec::new();
    for (key, wanted) in [("gpgcheck", true), ("install_weak_deps", false)] {
        if flag(main.get(key)) != Some(wanted) { finding(&mut out, "main", "FAIL", key, if wanted {"1"} else {"0"}, "invalid or missing"); }
    }
    if main.get("tsflags").map(|v| tokens(v).iter().all(|t| *t == "nodocs")) != Some(true) { finding(&mut out, "main", "FAIL", "tsflags", "empty or nodocs", "invalid or missing"); }
    finding(&mut out, "main", "OK", "localpkg_gpgcheck", "reported", match flag(main.get("localpkg_gpgcheck")) { Some(true) => "1", Some(false) => "0", None => "invalid or missing" });
    if main.get("proxy").is_some_and(|v| !v.is_empty() && v != "_none_") { finding(&mut out, "main", "WARN", "proxy", "unset", "[redacted]"); }
    if !main.get("proxy").is_some_and(|v| !v.is_empty() && v != "_none_") { finding(&mut out, "main", "OK", "proxy", "unset", "unset"); }
    if repos.keys().ne(inventory.keys()) { finding(&mut out, "inventory", "FAIL", "ids", "matching inventories", "mismatch"); }
    for (id, repo) in repos {
        let enabled = flag(repo.get("enabled"));
        if enabled != inventory.get(id).copied() || enabled.is_none() { finding(&mut out, id, "FAIL", "enabled", "matching boolean", "invalid or mismatch"); }
        if enabled != Some(true) { continue; }
        for key in ["gpgcheck", "sslverify"] { if flag(repo.get(key)) != Some(true) { finding(&mut out, id, "FAIL", key, "1", "invalid or missing"); } }
        for key in ["baseurl", "metalink", "mirrorlist"] {
            match repo.get(key) { None if id == "fedora-cisco-openh264" && key == "mirrorlist" => (), Some(v) if v.split_ascii_whitespace().all(https) => (), _ => finding(&mut out, id, "FAIL", key, "empty or HTTPS without credentials", "invalid or missing") }
        }
        match repo.get("gpgkey") { Some(v) if !v.trim().is_empty() && v.split_ascii_whitespace().all(key_path) => (), _ => finding(&mut out, id, "FAIL", "gpgkey", "local RPM key path", "invalid or missing") }
        match flag(repo.get("repo_gpgcheck")) { Some(true) => finding(&mut out, id, "OK", "repo_gpgcheck", "1", "1"), Some(false) => finding(&mut out, id, "WARN", "repo_gpgcheck", "1", "0"), None => finding(&mut out, id, "FAIL", "repo_gpgcheck", "boolean", "invalid or missing") }
        if id == "fedora-cisco-openh264" {
            for key in ["baseurl", "mirrorlist"] {
                if repo.get(key).map_or(key == "baseurl", |v| !v.is_empty()) {
                    finding(&mut out, id, "FAIL", key, "empty", "invalid or missing");
                }
            }
            let metalink = format!("https://mirrors.fedoraproject.org/metalink?repo=fedora-cisco-openh264-{FEDORA_RELEASE}&arch=x86_64");
            let gpgkey = format!("file:///etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-{FEDORA_RELEASE}-x86_64");
            for (key, expected) in [("metalink", &metalink), ("gpgkey", &gpgkey)] {
                if repo.get(key) != Some(expected) {
                    finding(&mut out, id, "FAIL", key, "Fedora release value", "invalid or missing");
                }
            }
        }
        let builtin = matches!(id.as_str(), "fedora" | "updates" | "avalonos" | "fedora-cisco-openh264") || id.starts_with("rpmfusion-");
        if builtin {
            for key in ["excludepkgs", "includepkgs"] { if repo.get(key).is_none_or(|v| !v.is_empty()) { finding(&mut out, id, "FAIL", key, "empty", "invalid or missing"); } }
            for key in ["priority", "cost", "skip_if_unavailable"] { if repo.get(key).is_none() || repo.get(key) != policy.get(id).and_then(|p| p.get(key)) { finding(&mut out, id, "FAIL", key, "release policy", "invalid or missing"); } }
        } else if id.starts_with("avalonos-sc-") {
            if repo.get("priority").map(String::as_str) != Some("200") { finding(&mut out, id, "FAIL", "priority", "200", "invalid or missing"); }
            if repo.get("excludepkgs").is_none_or(|v| tokens(v) != tokens(MANAGED_EXCLUDES)) { finding(&mut out, id, "FAIL", "excludepkgs", "managed list", "invalid or missing"); }
            let key = format!("file:///etc/pki/rpm-gpg/RPM-GPG-KEY-{id}");
            if repo.get("gpgkey") != Some(&key) { finding(&mut out, id, "FAIL", "gpgkey", "managed key", "invalid or missing"); }
        } else { finding(&mut out, id, "FAIL", "id", "known or managed repo", "unrecognized"); }
    }
    out
}

const LIMIT: u64 = 8 * 1024 * 1024;
const POLICY: &str = "usr/share/avalonos/dnf-policy.v1";

/// An injectable command source. Implementations must return only successful stdout.
pub trait Runner { fn run(&self, args: &[&str]) -> Result<String, String>; }

pub struct DnfRunner;
impl Runner for DnfRunner {
    fn run(&self, args: &[&str]) -> Result<String, String> {
        // The caller selects only these fixed command lines; never pass configuration to dnf.
        if !matches!(args, ["--dump-main-config"] | ["--dump-repo-config=*"] | ["repo", "list", "--all", "--json"]) {
            return Err("invalid command".into());
        }
        let mut child = Command::new("/usr/bin/dnf5").args(args).env_clear()
            .env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().map_err(|_| "dnf spawn failed")?;
        let stdout = child.stdout.take().ok_or("stdout unavailable")?;
        let stderr = child.stderr.take().ok_or("stderr unavailable")?;
        let (tx, rx) = mpsc::channel();
        for (index, stream) in [(0, Box::new(stdout) as Box<dyn Read + Send>), (1, Box::new(stderr) as Box<dyn Read + Send>)] {
            let tx = tx.clone();
            thread::spawn(move || {
                let mut data = Vec::new();
                let result = stream.take(LIMIT + 1).read_to_end(&mut data)
                    .map_err(|_| "stream read failed").and_then(|_| if data.len() as u64 > LIMIT { Err("stream limit") } else { Ok(data) });
                let _ = tx.send((index, result));
            });
        }
        drop(tx);
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut streams: [Option<Vec<u8>>; 2] = [None, None];
        let mut status = None;
        let result = 'running: loop {
            while let Ok((index, result)) = rx.try_recv() {
                match result { Ok(data) => streams[index] = Some(data), Err(e) => break 'running Err(e) }
            }
            if status.is_none() {
                match child.try_wait() { Ok(s) => status = s, Err(_) => break Err("dnf wait failed") }
            }
            if let Some(s) = status {
                if !s.success() { break Err("dnf failed"); }
                if streams.iter().all(Option::is_some) { break Ok(()); }
            }
            if Instant::now() >= deadline { break Err("dnf timeout or stream failure"); }
            thread::sleep(Duration::from_millis(10));
        };
        if result.is_err() { let _ = child.kill(); let _ = child.wait(); }
        result.map_err(str::to_owned)?;
        String::from_utf8(streams[0].take().ok_or("missing stdout")?).map_err(|_| "invalid stdout encoding".into())
    }
}

fn read_policy(root: &Path) -> Result<Repos, &'static str> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(root.join(POLICY)).map_err(|_| "policy unavailable")?;
    if !file.metadata().map_err(|_| "policy metadata")?.is_file() { return Err("invalid policy file"); }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes).map_err(|_| "policy read failed")?;
    if bytes.len() as u64 > LIMIT { return Err("policy limit"); }
    let text = std::str::from_utf8(&bytes).map_err(|_| "invalid policy encoding")?;
    let mut policy = Repos::new();
    for (n, line) in text.lines().enumerate() {
        if n >= MAX_LINES || line.len() > MAX_LINE { return Err("policy limit"); }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        let (name, value) = line.split_once('=').ok_or("invalid policy")?;
        let (id, key) = name.trim().rsplit_once('.').ok_or("invalid policy")?;
        if !valid_id(id) || !matches!(key, "priority" | "cost" | "skip_if_unavailable") || value.trim().is_empty() { return Err("invalid policy"); }
        if policy.entry(id.to_owned()).or_default().insert(key.to_owned(), value.trim().to_owned()).is_some() { return Err("duplicate policy"); }
    }
    Ok(policy)
}

#[derive(Debug)]
pub struct Report { pub findings: Vec<Finding>, pub result: &'static str }
impl Report {
    fn from_findings(findings: Vec<Finding>) -> Self {
        let result = if findings.iter().any(|f| f.severity == "FAIL") { "FAIL" } else if findings.iter().any(|f| f.severity == "WARN") { "WARN" } else { "OK" };
        Self { findings, result }
    }
    pub fn exit_code(&self) -> i32 { match self.result { "OK" => 0, "WARN" => 1, _ => 2 } }
}

/// A diagnostic contains only fixed labels, never external error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Diag { pub step: &'static str, pub reason: &'static str }

fn error_class(error: &str) -> &'static str {
    match error {
        "dnf spawn failed" => "spawn",
        "dnf failed" => "nonzero_exit",
        "dnf timeout or stream failure" => "timeout",
        "stream limit" => "stream_limit",
        "invalid stdout encoding" | "invalid policy encoding" => "utf8",
        "invalid assignment" | "assignment before repo" | "invalid repository assignment" => "invalid_assignment",
        "invalid key" => "invalid_key",
        "duplicate key" | "duplicate inventory id" | "duplicate policy" => "duplicate_key",
        "bad repo header" | "duplicate or invalid repo" | "invalid repository section" | "missing section" => "bad_header",
        "empty dump" => "empty_dump",
        "dump limit" | "inventory limit" | "policy limit" | "file count limit" | "file size limit" => "limit",
        "invalid policy file" | "inventory entry is not a regular file" => "not_regular_file",
        "policy unavailable" => "open_failed",
        "invalid policy" => "invalid_policy",
        _ if error.starts_with("invalid UTF-8:") => "utf8",
        _ if error.starts_with("open inventory file:") => "open_failed",
        _ => "other",
    }
}
fn diagnostic(step: &'static str, error: &str) -> Diag {
    Diag { step, reason: error_class(error) }
}

fn scan_detailed(runner: &dyn Runner, root: &Path) -> Result<Vec<Finding>, Diag> {
    let policy = read_policy(root).map_err(|e| diagnostic("policy", e))?;
    for _ in 0..2 {
        let main = runner.run(&["--dump-main-config"]).map_err(|e| diagnostic("runner_main_dump", &e))?;
        let repos = runner.run(&["--dump-repo-config=*"]).map_err(|e| diagnostic("runner_repo_dump", &e))?;
        let ids = runner.run(&["repo", "list", "--all", "--json"]).map_err(|e| diagnostic("runner_repo_list", &e))?;
        let provenance = inventory::inventory(root).map_err(|e| diagnostic("inventory", &e.0))?;
        let main_after = runner.run(&["--dump-main-config"]).map_err(|e| diagnostic("runner_main_dump", &e))?;
        let repos_after = runner.run(&["--dump-repo-config=*"]).map_err(|e| diagnostic("runner_repo_dump", &e))?;
        if main == main_after && repos == repos_after {
            let main = parse_main(&main).map_err(|e| diagnostic("parse_main", e))?;
            let repos = parse_repos(&repos).map_err(|e| diagnostic("parse_repos", e))?;
            let ids = parse_inventory(&ids).map_err(|e| diagnostic("parse_inventory", e))?;
            let mut findings = check(&main, &repos, &ids, &policy);
            findings.extend(provenance.into_iter().map(|f| Finding {
                id: f.id,
                severity: match f.severity {
                    inventory::Severity::Ok => "OK",
                    inventory::Severity::Warn => "WARN",
                    inventory::Severity::Fail => "FAIL",
                },
                file: f.file, key: f.key, expected: f.expected, actual: f.actual,
            }));
            return Ok(findings);
        }
    }
    Err(Diag { step: "unstable", reason: "changed_twice" })
}

/// Run one scan and return its normal report and, on generic failure, its diagnostic.
pub fn scan_with_diagnosis(runner: &dyn Runner, root: &Path) -> (Report, Option<Diag>) {
    match scan_detailed(runner, root) {
        Ok(findings) => (Report::from_findings(findings), None),
        Err(diag) => {
            let mut findings = Vec::new();
            finding(&mut findings, "scan", "FAIL", "scan", "successful stable scan and release policy", "unavailable or invalid");
            (Report::from_findings(findings), Some(diag))
        }
    }
}

/// Read the effective configuration twice, retrying one changed snapshot.
/// The root parameter is for filesystem fixtures; production uses `/`.
pub fn scan_with(runner: &dyn Runner, root: &Path) -> Report {
    scan_with_diagnosis(runner, root).0
}

/// Diagnose a generic scan failure without exposing external error text.
pub fn diagnose(runner: &dyn Runner, root: &Path) -> Option<Diag> {
    scan_detailed(runner, root).err()
}
#[cfg(test)]
mod tests {
    use super::*;
    const MAIN: &str = include_str!("../tests/fixtures/main.txt");
    const REPOS: &str = include_str!("../tests/fixtures/repos.txt");
    const IDS: &str = include_str!("../tests/fixtures/inventory.json");
    fn sample() -> (Config, Repos, BTreeMap<String, bool>, Repos) {
        let main = parse_main(MAIN).expect("main");
        let repos = parse_repos(REPOS).expect("repos");
        let ids = parse_inventory(IDS).expect("ids");
        let policy = parse_repos(REPOS).expect("policy");
        (main, repos, ids, policy)
    }
    #[test] fn accepts_valid_dump_and_rejects_bad_values() {
        let (mut m, mut r, i, p) = sample();
        assert!(check(&m, &r, &i, &p).iter().all(|f| f.severity != "FAIL"));
        m.insert("tsflags".into(), "noscripts".into());
        assert!(check(&m, &r, &i, &p).iter().any(|f| f.key == "tsflags" && f.severity == "FAIL"));
        m.insert("tsflags".into(), "test".into());
        assert!(check(&m, &r, &i, &p).iter().any(|f| f.key == "tsflags"));
        let repo = r.get_mut("fedora").expect("repo");
        repo.insert("baseurl".into(), "http://user:secret@example.invalid/a?secret".into());
        repo.insert("gpgcheck".into(), "0".into());
        let findings = check(&m, &r, &i, &p);
        assert!(findings.iter().any(|f| f.key == "baseurl" && f.severity == "FAIL"));
        assert!(findings.iter().any(|f| f.key == "gpgcheck" && f.id == "fedora"));
        assert!(!format!("{findings:?}").contains("secret"));
    }
    #[test] fn parses_f44_dumps() {
        let main = parse_main(include_str!("../tests/fixtures/f44-main.txt")).expect("F44 main");
        let repos = parse_repos(include_str!("../tests/fixtures/f44-repos.txt")).expect("F44 repos");
        let ids = parse_inventory(include_str!("../tests/fixtures/f44-ids.json")).expect("F44 inventory");
        let policy = shipped_policy();
        let findings = check(&main, &repos, &ids, &policy);
        assert!(findings.iter().all(|f| f.severity != "FAIL"), "{findings:?}");
    }
    // Read the literal entries written by the spec, rather than maintaining a second copy.
    fn shipped_policy() -> Repos {
        let spec = include_str!("../../../packaging/rpm/avalonos.spec");
        let mut policy = Repos::new();
        // Fedora's defaults from the policy generator; AvalonOS overrides skip in its template.
        for (id, skip) in [("fedora", "0"), ("updates", "0"), ("avalonos", "1")] {
            policy.insert(id.into(), Config::from([
                ("priority".into(), "99".into()), ("cost".into(), "1000".into()),
                ("skip_if_unavailable".into(), skip.into()),
            ]));
        }
        for line in spec.lines().filter_map(|line| line.trim().strip_prefix("'fedora-cisco-openh264.")) {
            let line = line.split_once('\'').expect("quoted policy line").0;
            let line = format!("fedora-cisco-openh264.{line}");
            let (name, value) = line.split_once('=').expect("policy assignment");
            let (id, key) = name.rsplit_once('.').expect("policy key");
            policy.entry(id.into()).or_default().insert(key.into(), value.into());
        }
        policy
    }
    #[test] fn cisco_repo_is_narrowly_allowed() {
        let main = parse_main(include_str!("../tests/fixtures/f44-main.txt")).expect("main");
        let repos = parse_repos(include_str!("../tests/fixtures/f44-repos.txt")).expect("repos");
        let ids = parse_inventory(include_str!("../tests/fixtures/f44-ids.json")).expect("ids");
        let policy = shipped_policy();
        let id = "fedora-cisco-openh264";
        assert!(check(&main, &repos, &ids, &policy).iter().all(|f| f.severity != "FAIL"));
        assert!(check(&main, &repos, &ids, &policy).iter().any(|f| f.id == id && f.key == "repo_gpgcheck" && f.severity == "WARN"));
        for (key, value) in [
            ("gpgcheck", "0"), ("sslverify", "0"),
            ("metalink", "https://example.invalid/metalink?repo=fedora-cisco-openh264-44&arch=x86_64"),
            ("metalink", "https://mirrors.fedoraproject.org/metalink?repo=fedora-cisco-openh264-44&arch=x86_64&extra=secret"),
            ("baseurl", "https://example.invalid/secret"),
            ("mirrorlist", "https://example.invalid/secret"),
            ("gpgkey", "file:///etc/pki/rpm-gpg/other"), ("priority", "50"),
            ("cost", "1"), ("skip_if_unavailable", "0"),
            ("excludepkgs", "secret"), ("includepkgs", "secret"),
        ] {
            let mut changed = repos.clone();
            changed.get_mut(id).expect("repo").insert(key.into(), value.into());
            let findings = check(&main, &changed, &ids, &policy);
            assert!(findings.iter().any(|f| f.id == id && f.key == key && f.severity == "FAIL"), "{key}: {findings:?}");
            assert!(!format!("{findings:?}").contains("secret"));
        }
        for unknown in ["fedora-cisco-openh264-x", "fedora-cisco-openh264-source", "fedora-cisco-openh264-debuginfo"] {
            let mut changed = repos.clone();
            let mut inventory = ids.clone();
            changed.insert(unknown.into(), repos[id].clone());
            inventory.insert(unknown.into(), true);
            assert!(check(&main, &changed, &inventory, &policy).iter().any(|f| f.id == unknown && f.key == "id" && f.actual == "unrecognized" && f.severity == "FAIL"));
        }
    }
    struct RpmfusionRunner(&'static str);
    impl Runner for RpmfusionRunner {
        fn run(&self, args: &[&str]) -> Result<String, String> {
            if args[0] == "--dump-main-config" { return Ok(MAIN.into()); }
            if args[0] != "--dump-repo-config=*" {
                return Ok("[{\"id\":\"rpmfusion-free\",\"is_enabled\":true}]".into());
            }
            Ok(format!("======== \"rpmfusion-free\" repository configuration: ========\nbaseurl=\nmetalink=https://mirrors.rpmfusion.org/metalink?repo=free-fedora-44&arch=x86_64\nmirrorlist=\ngpgcheck=1\nsslverify=1\nrepo_gpgcheck=0\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-free-fedora-44\nenabled=1\nexcludepkgs=\nincludepkgs=\npriority=99\ncost=1000\nskip_if_unavailable={}\n", self.0))
        }
    }
    fn scan_rpmfusion(skip: &'static str) -> Report {
        let dir = std::env::temp_dir().join(format!("dnf-scan-rpmfusion-{}-{skip}", std::process::id()));
        std::fs::create_dir_all(dir.join("usr/share/avalonos")).expect("directory");
        std::fs::write(dir.join(POLICY), "rpmfusion-free.priority=99\nrpmfusion-free.cost=1000\nrpmfusion-free.skip_if_unavailable=1\n").expect("policy");
        let report = scan_with(&RpmfusionRunner(skip), &dir);
        std::fs::remove_dir_all(dir).expect("cleanup");
        report
    }
    #[test] fn rpmfusion_f44_defaults_match_policy() {
        let report = scan_rpmfusion("1");
        assert!(report.findings.iter().all(|f| f.severity != "FAIL"), "{:?}", report.findings);
    }
    #[test] fn rpmfusion_skip_mismatch_fails() {
        let report = scan_rpmfusion("0");
        assert!(report.findings.iter().any(|f| f.id == "rpmfusion-free" && f.key == "skip_if_unavailable" && f.severity == "FAIL"), "{:?}", report.findings);
    }
    #[test] fn bare_keys_and_main_header_are_validated() {
        let main = parse_main("# comment\n======== Main configuration: ========\ngpgcheck\nproxy\n").expect("main");
        assert_eq!(main.get("proxy").map(String::as_str), Some(""));
        let findings = check(&main, &Repos::new(), &BTreeMap::new(), &Repos::new());
        assert!(findings.iter().any(|f| f.key == "gpgcheck" && f.severity == "FAIL"));
        assert!(parse_main("======== Main configuration: ========\n======== Main configuration: ========\nkey=value\n").is_err());
        assert!(parse_main("key=value\n======== Main configuration: ========\n").is_err());
        assert!(parse_main("======== Other configuration: ========\nkey=value\n").is_err());
        assert!(parse_main("bad-key\n").is_err());
        assert!(parse_main("key\nkey\n").is_err());
        assert!(parse_main("key\nkey=value\n").is_err());
        let header = "======== \"fedora\" repository configuration: ========\n";
        let repos = parse_repos(&(header.to_owned() + "mirrorlist\n")).expect("bare repo key");
        assert_eq!(repos["fedora"].get("mirrorlist").map(String::as_str), Some(""));
        assert!(parse_repos(&(header.to_owned() + "bad-key\n")).is_err());
        assert!(parse_repos(&(header.to_owned() + "mirrorlist\nmirrorlist\n")).is_err());
        let (main, mut repos, ids, policy) = sample();
        repos.get_mut("fedora").expect("repo").insert("gpgkey".into(), String::new());
        assert!(check(&main, &repos, &ids, &policy).iter().any(|f| f.key == "gpgkey" && f.severity == "FAIL"));
    }
    #[test] fn rejects_duplicate_or_unparseable_dumps() {
        assert!(parse_main("gpgcheck=1\ngpgcheck=0\n").is_err());
        assert!(parse_repos(&(REPOS.to_owned() + REPOS)).is_err());
        assert!(parse_inventory("[{\"id\":\"x\",\"is_enabled\":1}]").is_err());
    }
    struct Fake { calls: std::cell::Cell<usize>, fail: bool }
    impl Runner for Fake { fn run(&self, args: &[&str]) -> Result<String, String> { self.calls.set(self.calls.get() + 1); if self.fail { return Err("secret".into()); } Ok(if args[0] == "--dump-main-config" { MAIN } else if args[0] == "--dump-repo-config=*" { REPOS } else { IDS }.into()) } }
    #[test] fn runner_is_injected_and_dumps_are_read_twice() {
        let dir = std::env::temp_dir().join(format!("dnf-scan-test-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("usr/share/avalonos")).expect("directory");
        std::fs::write(dir.join(POLICY), "fedora.priority=99\nfedora.cost=1000\nfedora.skip_if_unavailable=0\n").expect("policy");
        let fake = Fake { calls: std::cell::Cell::new(0), fail: false };
        assert_eq!(scan_with(&fake, &dir).result, "OK"); assert_eq!(fake.calls.get(), 5);
        let failed = Fake { calls: std::cell::Cell::new(0), fail: true };
        let report = scan_with(&failed, &dir); assert_eq!(report.exit_code(), 2); assert!(!format!("{report:?}").contains("secret"));
        std::fs::remove_dir_all(dir).expect("cleanup");
    }
    #[test] fn diagnostics_are_fixed_and_do_not_leak_runner_data() {
        let dir = std::env::temp_dir().join(format!("dnf-scan-diagnose-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("usr/share/avalonos")).expect("directory");
        std::fs::write(dir.join(POLICY), "fedora.priority=99\nfedora.cost=1000\nfedora.skip_if_unavailable=0\n").expect("policy");
        let failed = Fake { calls: std::cell::Cell::new(0), fail: true };
        let (report, diag) = scan_with_diagnosis(&failed, &dir);
        let diag = diag.expect("diagnostic");
        assert_eq!(diag, Diag { step: "runner_main_dump", reason: "other" });
        assert_eq!(report.exit_code(), 2);
        let line = serde_json::json!({"diagnose": {"step": diag.step, "reason": diag.reason}}).to_string();
        assert!(!line.contains("secret"));

        struct BadMain(&'static str);
        impl Runner for BadMain {
            fn run(&self, args: &[&str]) -> Result<String, String> {
                Ok(if args[0] == "--dump-main-config" { self.0 } else if args[0] == "--dump-repo-config=*" { REPOS } else { IDS }.into())
            }
        }
        let diag = diagnose(&BadMain("secret without assignment"), &dir).expect("parse diagnostic");
        assert_eq!(diag, Diag { step: "parse_main", reason: "invalid_key" });
        let line = serde_json::json!({"diagnose": {"step": diag.step, "reason": diag.reason}}).to_string();
        assert!(!line.contains("secret"));
        let second_header = BadMain("======== Main configuration: ========\n======== Main configuration: ========\n");
        assert_eq!(diagnose(&second_header, &dir), Some(Diag { step: "parse_main", reason: "invalid_key" }));
        let changing = Changing { calls: std::cell::Cell::new(0), always: true };
        assert_eq!(diagnose(&changing, &dir), Some(Diag { step: "unstable", reason: "changed_twice" }));
        std::fs::remove_dir_all(dir).expect("cleanup");
    }
    #[test] fn effective_value_fixtures_fail_closed() {
        let (main, repos, ids, policy) = sample();
        for (key, value) in [("tsflags", "noscripts,nodocs"), ("tsflags", "test,nodocs")] {
            let mut changed = main.clone(); changed.insert(key.into(), value.into());
            assert!(check(&changed, &repos, &ids, &policy).iter().any(|f| f.key == key && f.severity == "FAIL"));
        }
        // Both an override and a distro.repos.d source appear in the effective dump.
        for fixture in [include_str!("../tests/fixtures/override-gpgcheck.txt"), include_str!("../tests/fixtures/distro-gpgcheck.txt"), include_str!("../tests/fixtures/http-baseurl.txt"), include_str!("../tests/fixtures/override-baseurl.txt")] {
            let changed = parse_repos(fixture).expect("fixture");
            assert!(check(&main, &changed, &ids, &policy).iter().any(|f| f.severity == "FAIL"));
        }
        let managed = parse_repos(include_str!("../tests/fixtures/missing-sslverify.txt")).expect("managed fixture");
        let managed_ids = BTreeMap::from([("avalonos-sc-test".into(), true)]);
        assert!(check(&main, &managed, &managed_ids, &policy).iter().any(|f| f.key == "sslverify" && f.severity == "FAIL"));
        let mut changed = policy.clone(); changed.get_mut("fedora").expect("policy").insert("priority".into(), "50".into());
        assert!(check(&main, &repos, &ids, &changed).iter().any(|f| f.key == "priority" && f.severity == "FAIL"));
    }
    struct Changing { calls: std::cell::Cell<usize>, always: bool }
    impl Runner for Changing { fn run(&self, args: &[&str]) -> Result<String, String> {
        let n = self.calls.get(); self.calls.set(n + 1);
        let text = if args[0] == "--dump-main-config" { if n == 3 || (self.always && n == 8) { "gpgcheck=0" } else { MAIN } } else if args[0] == "--dump-repo-config=*" { REPOS } else { IDS }; Ok(text.into())
    } }
    #[test] fn retries_changed_dumps_and_rejects_persistent_change() {
        let dir = std::env::temp_dir().join(format!("dnf-scan-retry-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("usr/share/avalonos")).expect("directory");
        std::fs::write(dir.join(POLICY), "fedora.priority=99\nfedora.cost=1000\nfedora.skip_if_unavailable=0\n").expect("policy");
        let fake = Changing { calls: std::cell::Cell::new(0), always: false }; assert_eq!(scan_with(&fake, &dir).result, "OK"); assert_eq!(fake.calls.get(), 10);
        let fake = Changing { calls: std::cell::Cell::new(0), always: true }; assert_eq!(scan_with(&fake, &dir).result, "FAIL"); assert_eq!(fake.calls.get(), 10);
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test] fn inventory_findings_and_errors_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("dnf-scan-inventory-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("usr/share/avalonos")).expect("directory");
        std::fs::write(dir.join(POLICY), "fedora.priority=99\nfedora.cost=1000\nfedora.skip_if_unavailable=0\n").expect("policy");
        let repos = dir.join("etc/yum.repos.d");
        let overrides = dir.join("etc/dnf/repos.override.d");
        std::fs::create_dir_all(&repos).expect("repos directory");
        std::fs::create_dir_all(&overrides).expect("override directory");
        std::fs::write(repos.join("a.repo"), "[fedora]\n").expect("repo");
        std::fs::write(repos.join("b.repo"), "[fedora]\n").expect("duplicate");
        std::fs::write(overrides.join("other.repo"), "[missing]\ngpgcheck=0\n").expect("override");
        let fake = Fake { calls: std::cell::Cell::new(0), fail: false };
        let report = scan_with(&fake, &dir);
        assert_eq!(report.exit_code(), 2);
        assert!(report.findings.iter().any(|f| f.id == "fedora" && f.key == "id" && f.severity == "FAIL" && f.file.ends_with("b.repo")));
        assert!(report.findings.iter().any(|f| f.id == "missing" && f.key == "gpgcheck" && f.severity == "WARN"));
        std::fs::remove_file(repos.join("b.repo")).expect("remove duplicate");
        std::fs::set_permissions(repos.join("a.repo"), std::fs::Permissions::from_mode(0o666)).expect("chmod");
        let report = scan_with(&fake, &dir);
        assert!(report.findings.iter().any(|f| f.key == "mode" && f.severity == "FAIL"));
        std::fs::write(repos.join("a.repo"), "[invalid id]\n").expect("invalid repo");
        let failed = Fake { calls: std::cell::Cell::new(0), fail: false };
        let report = scan_with(&failed, &dir);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(failed.calls.get(), 3); // inventory failed before either after-dump
        assert!(report.findings.iter().any(|f| f.id == "scan" && f.severity == "FAIL"));
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

}
