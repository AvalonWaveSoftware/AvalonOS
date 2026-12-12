//! Parsing and conservative policy checks for effective dnf5 configuration.
use std::collections::{BTreeMap, BTreeSet};

pub type Config = BTreeMap<String, String>;
pub type Repos = BTreeMap<String, Config>;
const MAX_LINES: usize = 100_000;
const MAX_LINE: usize = 65_536;
const MANAGED_EXCLUDES: &str = "avalonos-*,kernel,kernel-*,glibc,glibc-*,systemd,systemd-*,sudo,openssl,openssl-*,polkit,polkit-*,pam,rpm,rpm-*,dnf,dnf5,dnf5-*,libdnf5,libdnf5-*,shim-*,grub2-*,selinux-policy,selinux-policy-*,flatpak,flatpak-*,greetd,bash,coreutils,filesystem,setup";

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.:".contains(&c))
}
fn assignment(line: &str, map: &mut Config) -> Result<(), &'static str> {
    let (key, value) = line.split_once('=').ok_or("invalid assignment")?;
    let key = key.trim();
    if key.is_empty() || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') { return Err("invalid key"); }
    if map.insert(key.to_owned(), value.trim().to_owned()).is_some() { return Err("duplicate key"); }
    Ok(())
}
pub fn parse_main(text: &str) -> Result<Config, &'static str> {
    let mut result = Config::new();
    for (n, line) in text.lines().enumerate() {
        if n >= MAX_LINES || line.len() > MAX_LINE { return Err("dump limit"); }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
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
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty() && !host.contains('@') && !host.contains('\\') && !host.chars().any(char::is_whitespace)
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
    if main.get("proxy").is_some_and(|v| !v.is_empty() && v != "_none_") { finding(&mut out, "main", "WARN", "proxy", "unset", "[redacted]"); }
    if repos.keys().ne(inventory.keys()) { finding(&mut out, "inventory", "FAIL", "ids", "matching inventories", "mismatch"); }
    for (id, repo) in repos {
        let enabled = flag(repo.get("enabled"));
        if enabled != inventory.get(id).copied() || enabled.is_none() { finding(&mut out, id, "FAIL", "enabled", "matching boolean", "invalid or mismatch"); }
        if enabled != Some(true) { continue; }
        for key in ["gpgcheck", "sslverify"] { if flag(repo.get(key)) != Some(true) { finding(&mut out, id, "FAIL", key, "1", "invalid or missing"); } }
        for key in ["baseurl", "metalink", "mirrorlist"] {
            match repo.get(key) { Some(v) if v.split_ascii_whitespace().all(https) => (), _ => finding(&mut out, id, "FAIL", key, "empty or HTTPS without credentials", "invalid or missing") }
        }
        match repo.get("gpgkey") { Some(v) if !v.is_empty() && v.split_ascii_whitespace().all(key_path) => (), _ => finding(&mut out, id, "FAIL", "gpgkey", "local RPM key path", "invalid or missing") }
        match flag(repo.get("repo_gpgcheck")) { Some(false) => finding(&mut out, id, "WARN", "repo_gpgcheck", "1", "0"), None => finding(&mut out, id, "FAIL", "repo_gpgcheck", "boolean", "invalid or missing"), _ => () }
        let builtin = matches!(id.as_str(), "fedora" | "updates" | "avalonos") || id.starts_with("rpmfusion-");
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

/// The command source is injectable so parsing and stability can be tested without dnf.
pub trait Runner { fn run(&mut self, args: &[&str]) -> Result<String, String>; }
pub fn stable_dumps<R: Runner, F: FnMut() -> Result<(), String>>(runner: &mut R, mut inventory: F) -> Result<(String, String, String), String> {
    for _ in 0..2 {
        let main = runner.run(&["--dump-main-config"])?;
        let repos = runner.run(&["--dump-repo-config=*"])?;
        let ids = runner.run(&["repo", "list", "--all", "--json"])?;
        inventory()?;
        let main_after = runner.run(&["--dump-main-config"])?;
        let repos_after = runner.run(&["--dump-repo-config=*"])?;
        if main == main_after && repos == repos_after { return Ok((main, repos, ids)); }
    }
    Err("unstable configuration".into())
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
    #[test] fn rejects_duplicate_or_unparseable_dumps() {
        assert!(parse_main("gpgcheck=1\ngpgcheck=0\n").is_err());
        assert!(parse_repos(&(REPOS.to_owned() + REPOS)).is_err());
        assert!(parse_inventory("[{\"id\":\"x\",\"is_enabled\":1}]").is_err());
    }
    struct Fake { calls: usize }
    impl Runner for Fake { fn run(&mut self, args: &[&str]) -> Result<String, String> { self.calls += 1; Ok(if args[0] == "--dump-main-config" { MAIN } else if args[0] == "--dump-repo-config=*" { REPOS } else { IDS }.into()) } }
    #[test] fn runner_is_injected_and_dumps_are_read_twice() { let mut fake = Fake { calls: 0 }; assert!(stable_dumps(&mut fake, || Ok(())).is_ok()); assert_eq!(fake.calls, 5); }
}
