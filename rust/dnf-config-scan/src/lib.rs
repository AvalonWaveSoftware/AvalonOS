//! Parsing and conservative policy checks for effective dnf5 configuration.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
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
    // A comma joins another URL. Callers split on it; this still rejects an unsplit value.
    if s.is_empty() || s.contains(',') { return false; }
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
/// Every comma- or whitespace-separated URL must be HTTPS with a checked authority.
/// An empty value (no URL) stays allowed. An empty slot beside a comma does not.
fn every_https(value: &str) -> bool {
    if !value.contains(',') { return value.split_ascii_whitespace().all(https); }
    let mut saw = false;
    for slot in value.split(',') {
        let slot = slot.trim();
        if slot.is_empty() { return false; }
        for url in slot.split_ascii_whitespace() {
            if !https(url) { return false; }
            saw = true;
        }
    }
    saw
}
/// `all` drops every exclude. A token that names avalonos (or a glob of it) drops
/// the excludes that keep third-party repos off AvalonOS and system packages.
fn disable_excludes_blocked(value: &str) -> bool {
    value.split(|c: char| c == ',' || c.is_ascii_whitespace()).any(|token| {
        if token.is_empty() { return false; }
        token.eq_ignore_ascii_case("all") || token == "*" || token.to_ascii_lowercase().contains("avalonos")
    })
}
fn key_path(s: &str) -> bool {
    let Some(name) = s.strip_prefix("file:///etc/pki/rpm-gpg/") else { return false };
    !name.is_empty() && name != "." && name != ".." && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}
/// SHA-256 (FIPS 180-4). Compression additions wrap modulo 2^32 by definition.
/// `None` when the bit length does not fit in u64 or the buffer cannot be reserved.
fn sha256_hex(data: &[u8]) -> Option<String> {
    let bits = u64::try_from(data.len()).ok()?.checked_mul(8)?;
    const K: [u32; 64] = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let mut h = [0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut padded = Vec::new();
    padded.try_reserve(data.len().checked_add(72)?).ok()?;
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 { padded.push(0); }
    padded.extend_from_slice(&bits.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, b) in chunk.chunks_exact(4).enumerate() { w[i] = u32::from_be_bytes([b[0], b[1], b[2], b[3]]); }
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
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, z]) { *x = x.wrapping_add(y); }
    }
    Some(h.iter().map(|v| format!("{v:08x}")).collect())
}
/// Known repository ids from a dnf dump may be reported. Every other dump id is
/// `unrecognized-` plus the first 12 hex digits of SHA-256(id). Scanner labels
/// (`main`, `inventory`, `scan`, `provenance`) are not dump ids; `label` emits them.
fn known_report_id(id: &str) -> bool {
    matches!(id, "fedora" | "updates" | "updates-testing" | "fedora-cisco-openh264" | "flathub")
        || matches!(id, "rpmfusion-free" | "rpmfusion-free-updates" | "rpmfusion-nonfree" | "rpmfusion-nonfree-updates" | "avalonos")
}
fn reported_id(id: &str) -> String {
    if known_report_id(id) { return id.to_owned(); }
    match sha256_hex(id.as_bytes()).as_deref().and_then(|hex| hex.get(..12)) {
        Some(prefix) => format!("unrecognized-{prefix}"),
        None => "unrecognized-unavailable".to_owned(),
    }
}
#[derive(Debug)]
pub struct Finding { pub id: String, pub severity: &'static str, pub file: String, pub key: String, pub expected: String, pub actual: String }
fn push_finding(out: &mut Vec<Finding>, id: String, severity: &'static str, key: &str, expected: &str, actual: &str) {
    // Never echo untrusted values: URLs and arbitrary configuration can contain secrets.
    out.push(Finding { id, severity, file: String::new(), key: key.into(), expected: expected.into(), actual: actual.into() });
}
fn label(out: &mut Vec<Finding>, id: &'static str, severity: &'static str, key: &str, expected: &str, actual: &str) {
    push_finding(out, id.to_owned(), severity, key, expected, actual);
}
fn finding(out: &mut Vec<Finding>, id: &str, severity: &'static str, key: &str, expected: &str, actual: &str) {
    push_finding(out, reported_id(id), severity, key, expected, actual);
}
/// Exact Fedora 44 RPM Fusion metalink and signing-key path.
/// Metalinks are the installer pins in `installer/updates/.../avalonos-rpmfusion.repo`.
/// Key paths are the files `rpmfusion-*-release` writes and the kickstart checks
/// (`/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-{free,nonfree}-fedora-44`), not the
/// installer image's `/etc/pki/avalonos-installer/*-2020` names.
fn rpmfusion_pins(id: &str) -> Option<(String, String)> {
    let (query, kind) = match id {
        "rpmfusion-free" => (format!("free-fedora-{FEDORA_RELEASE}"), "free"),
        "rpmfusion-free-updates" => (format!("free-fedora-updates-released-{FEDORA_RELEASE}"), "free"),
        "rpmfusion-nonfree" => (format!("nonfree-fedora-{FEDORA_RELEASE}"), "nonfree"),
        "rpmfusion-nonfree-updates" => (format!("nonfree-fedora-updates-released-{FEDORA_RELEASE}"), "nonfree"),
        _ => return None,
    };
    Some((
        format!("https://mirrors.rpmfusion.org/metalink?repo={query}&arch=x86_64"),
        format!("file:///etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-{kind}-fedora-{FEDORA_RELEASE}"),
    ))
}
pub fn check(main: &Config, repos: &Repos, inventory: &BTreeMap<String, bool>, policy: &Repos) -> Vec<Finding> {
    let mut out = Vec::new();
    for (key, wanted) in [("gpgcheck", true), ("install_weak_deps", false)] {
        if flag(main.get(key)) != Some(wanted) { label(&mut out, "main", "FAIL", key, if wanted {"1"} else {"0"}, "invalid or missing"); }
    }
    if main.get("tsflags").map(|v| tokens(v).iter().all(|t| *t == "nodocs")) != Some(true) { label(&mut out, "main", "FAIL", "tsflags", "empty or nodocs", "invalid or missing"); }
    label(&mut out, "main", "OK", "localpkg_gpgcheck", "reported", match flag(main.get("localpkg_gpgcheck")) { Some(true) => "1", Some(false) => "0", None => "invalid or missing" });
    if main.get("proxy").is_some_and(|v| !v.is_empty() && v != "_none_") { label(&mut out, "main", "WARN", "proxy", "unset", "[redacted]"); }
    if !main.get("proxy").is_some_and(|v| !v.is_empty() && v != "_none_") { label(&mut out, "main", "OK", "proxy", "unset", "unset"); }
    // plugins=0 turns off libdnf5 actions (the guard and the boot-baseline hooks).
    if let Some(value) = main.get("plugins") {
        if !matches!(value.as_str(), "1" | "true" | "True" | "yes" | "Yes" | "on" | "ON") {
            label(&mut out, "main", "FAIL", "plugins", "1", "0");
        }
    }
    if main.get("disable_excludes").is_some_and(|v| disable_excludes_blocked(v)) {
        label(&mut out, "main", "FAIL", "disable_excludes", "unset", "all or avalonos");
    }
    if repos.keys().ne(inventory.keys()) { label(&mut out, "inventory", "FAIL", "ids", "matching inventories", "mismatch"); }
    for (id, repo) in repos {
        let enabled = flag(repo.get("enabled"));
        if enabled != inventory.get(id).copied() || enabled.is_none() { finding(&mut out, id, "FAIL", "enabled", "matching boolean", "invalid or mismatch"); }
        if enabled != Some(true) { continue; }
        for key in ["gpgcheck", "sslverify"] { if flag(repo.get(key)) != Some(true) { finding(&mut out, id, "FAIL", key, "1", "invalid or missing"); } }
        for key in ["baseurl", "metalink", "mirrorlist"] {
            match repo.get(key) { None if id == "fedora-cisco-openh264" && key == "mirrorlist" => (), Some(v) if every_https(v) => (), _ => finding(&mut out, id, "FAIL", key, "empty or HTTPS without credentials", "invalid or missing") }
        }
        match repo.get("gpgkey") { Some(v) if !v.trim().is_empty() && v.split_ascii_whitespace().all(key_path) => (), _ => finding(&mut out, id, "FAIL", "gpgkey", "local RPM key path", "invalid or missing") }
        match flag(repo.get("repo_gpgcheck")) {
            Some(true) => finding(&mut out, id, "OK", "repo_gpgcheck", "1", "1"),
            // The AvalonOS repo signs its metadata. Other repos stay WARN (rc 1 still proceeds).
            Some(false) if id == "avalonos" => finding(&mut out, id, "FAIL", "repo_gpgcheck", "1", "0"),
            Some(false) => finding(&mut out, id, "WARN", "repo_gpgcheck", "1", "0"),
            None => finding(&mut out, id, "FAIL", "repo_gpgcheck", "boolean", "invalid or missing"),
        }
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
        if let Some((metalink, gpgkey)) = rpmfusion_pins(id) {
            for key in ["baseurl", "mirrorlist"] {
                if repo.get(key).map_or(key == "baseurl", |v| !v.is_empty()) {
                    finding(&mut out, id, "FAIL", key, "empty", "invalid or missing");
                }
            }
            if repo.get("metalink") != Some(&metalink) {
                finding(&mut out, id, "FAIL", "metalink", "RPM Fusion release metalink", "invalid or missing");
            }
            if repo.get("gpgkey") != Some(&gpgkey) {
                finding(&mut out, id, "FAIL", "gpgkey", "RPM Fusion release key", "invalid or missing");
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

const ACTIONS_CONF: &str = "etc/dnf/libdnf5-plugins/actions.conf";

/// True when [main] enabled is an explicit off value or not a boolean.
/// A present file that does not set enabled leaves the plugin at its default (on).
fn actions_disables(text: &str) -> bool {
    let mut in_main = false;
    let mut disabled = false;
    for (n, line) in text.lines().enumerate() {
        if n >= MAX_LINES || line.len() > MAX_LINE { return true; }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') { continue; }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if name.trim().is_empty() { return true; }
            in_main = name.trim() == "main";
            continue;
        }
        if line.starts_with('[') || line.ends_with(']') { return true; }
        let Some((key, value)) = line.split_once('=') else { return true; };
        if key.trim().is_empty() { return true; }
        if !in_main { continue; }
        if key.trim() != "enabled" { continue; }
        match value.trim() {
            "1" | "true" | "True" | "yes" | "Yes" | "on" | "ON" => disabled = false,
            _ => disabled = true,
        }
    }
    disabled
}

enum ActionsStatus { Missing, Blocked, Enabled }

/// Only an absent path is a warning; O_NOFOLLOW prevents links hiding a disable.
fn actions_plugin_status(root: &Path) -> ActionsStatus {
    let path = root.join(ACTIONS_CONF);
    let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK).open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return match std::fs::symlink_metadata(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => ActionsStatus::Missing,
                _ => ActionsStatus::Blocked,
            };
        }
        Err(_) => return ActionsStatus::Blocked,
    };
    let meta = match file.metadata() { Ok(meta) => meta, Err(_) => return ActionsStatus::Blocked };
    if !meta.is_file() { return ActionsStatus::Blocked; }
    let mut bytes = Vec::new();
    if file.take(LIMIT + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > LIMIT { return ActionsStatus::Blocked; }
    let Ok(text) = std::str::from_utf8(&bytes) else { return ActionsStatus::Blocked };
    if actions_disables(text) { ActionsStatus::Blocked } else { ActionsStatus::Enabled }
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
            match actions_plugin_status(root) {
                ActionsStatus::Missing => label(&mut findings, "main", "WARN", "actions.conf", "present and not disabled", "missing"),
                ActionsStatus::Blocked => label(&mut findings, "main", "FAIL", "actions.conf", "present and not disabled", "disabled or invalid"),
                ActionsStatus::Enabled => {},
            }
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
            label(&mut findings, "scan", "FAIL", "scan", "successful stable scan and release policy", "unavailable or invalid");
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

/// Write scan stdout. `--diagnose` prints only the fixed diagnostic labels.
/// A successful diagnose run prints nothing. Normal mode prints findings and
/// `SCAN_RESULT`. Repository ids in findings are already sanitized.
pub fn write_scan_output(out: &mut impl Write, diagnose: bool, report: &Report, diagnostic: Option<Diag>) -> io::Result<()> {
    if diagnose {
        if let Some(diag) = diagnostic {
            let line = serde_json::json!({"diagnose": {"step": diag.step, "reason": diag.reason}});
            writeln!(out, "{line}")?;
        }
    } else {
        for f in &report.findings {
            let line = serde_json::json!({"id": f.id, "severity": f.severity, "file": f.file, "key": f.key, "expected": f.expected, "actual": f.actual});
            writeln!(out, "{line}")?;
        }
        writeln!(out, "{}", serde_json::json!({"SCAN_RESULT": report.result}))?;
    }
    out.flush()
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
    fn plant_actions(dir: &std::path::Path) {
        let path = dir.join("etc/dnf/libdnf5-plugins/actions.conf");
        std::fs::create_dir_all(path.parent().expect("actions parent")).expect("actions dir");
        std::fs::write(path, "[main]\nenabled=1\n").expect("actions");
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
            let findings = check(&main, &changed, &inventory, &policy);
            assert!(findings.iter().any(|f| f.id == reported_id(unknown) && f.key == "id" && f.actual == "unrecognized" && f.severity == "FAIL"), "{unknown}: {findings:?}");
            assert!(!format!("{findings:?}").contains(unknown), "{unknown}");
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
        plant_actions(&dir);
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
        assert!(findings.iter().any(|f| f.id == "main" && f.key == "gpgcheck" && f.severity == "FAIL"));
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
        plant_actions(&dir);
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
        plant_actions(&dir);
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
        plant_actions(&dir);
        let fake = Changing { calls: std::cell::Cell::new(0), always: false }; assert_eq!(scan_with(&fake, &dir).result, "OK"); assert_eq!(fake.calls.get(), 10);
        let fake = Changing { calls: std::cell::Cell::new(0), always: true }; assert_eq!(scan_with(&fake, &dir).result, "FAIL"); assert_eq!(fake.calls.get(), 10);
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test] fn inventory_findings_and_errors_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("dnf-scan-inventory-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("usr/share/avalonos")).expect("directory");
        std::fs::write(dir.join(POLICY), "fedora.priority=99\nfedora.cost=1000\nfedora.skip_if_unavailable=0\n").expect("policy");
        plant_actions(&dir);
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
        assert!(report.findings.iter().any(|f| f.id == reported_id("missing") && f.key == "gpgcheck" && f.severity == "WARN"));
        assert!(report.findings.iter().all(|f| !f.id.contains("missing")));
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

    #[test]
    fn sha256_and_repo_id_reporting() {
        assert_eq!(sha256_hex(b"").as_deref(), Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        assert_eq!(sha256_hex(b"abc").as_deref(), Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        assert_eq!(sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").as_deref(), Some("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
        assert_eq!(reported_id("CANARY_INJECTED_72"), "unrecognized-3c79d66e4e2f");
        for id in ["fedora", "updates", "updates-testing", "fedora-cisco-openh264", "flathub", "rpmfusion-free", "rpmfusion-free-updates", "rpmfusion-nonfree", "rpmfusion-nonfree-updates", "avalonos"] {
            assert_eq!(reported_id(id), id, "{id}");
        }
        assert!(reported_id("updates-testing-debuginfo").starts_with("unrecognized-"));
        assert!(reported_id("flathub-beta").starts_with("unrecognized-"));
        assert!(reported_id("avalonos-CANARY_SECRET").starts_with("unrecognized-"));
        assert!(reported_id("rpmfusion-CANARY_SECRET").starts_with("unrecognized-"));
        assert_ne!(reported_id("main"), "main");
        assert_ne!(reported_id("scan"), "scan");
    }

    #[test]
    fn canary_repo_id_and_values_are_not_echoed() {
        let (main, mut repos, mut ids, policy) = sample();
        let raw = "CANARY_INJECTED_72";
        let mut repo = repos.get("fedora").expect("fedora").clone();
        repo.insert("baseurl".into(), "https://user:CANARY_SECRET@example.invalid/a".into());
        repos.insert(raw.into(), repo);
        ids.insert(raw.into(), true);
        let findings = check(&main, &repos, &ids, &policy);
        let dumped = format!("{findings:?}");
        assert!(!dumped.contains(raw));
        assert!(!dumped.contains("CANARY_SECRET"));
        assert!(findings.iter().any(|f| f.id == "unrecognized-3c79d66e4e2f" && f.key == "baseurl" && f.severity == "FAIL"));
        let report = Report::from_findings(findings);
        let mut normal = Vec::new();
        write_scan_output(&mut normal, false, &report, None).expect("write");
        let text = String::from_utf8(normal).expect("utf8");
        assert!(text.contains("\"id\":\"unrecognized-3c79d66e4e2f\""));
        assert!(text.contains("\"SCAN_RESULT\":\"FAIL\""));
        assert!(!text.contains(raw));
        assert!(!text.contains("CANARY_SECRET"));
        let mut diag_out = Vec::new();
        write_scan_output(&mut diag_out, true, &report, Some(Diag { step: "parse_repos", reason: "bad_header" })).expect("write");
        let text = String::from_utf8(diag_out).expect("utf8");
        assert_eq!(text.lines().count(), 1);
        let parsed: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
        assert_eq!(parsed, serde_json::json!({"diagnose": {"step": "parse_repos", "reason": "bad_header"}}));
        assert!(!text.contains(raw));
        assert!(!text.contains("unrecognized-"));
        assert!(!text.contains("SCAN_RESULT"));
        let mut quiet = Vec::new();
        write_scan_output(&mut quiet, true, &report, None).expect("write");
        assert!(quiet.is_empty());
    }

    #[test]
    fn rpmfusion_f44_pins_match_stock_install() {
        let installer = include_str!("../../../installer/updates/etc/anaconda.repos.d/avalonos-rpmfusion.repo");
        let kickstart = include_str!("../../../kickstart/AvalonOS.ks");
        let main = parse_main(MAIN).expect("main");
        let mut repos = Repos::new();
        let mut ids = BTreeMap::new();
        let mut policy = Repos::new();
        for (id, kind) in [
            ("rpmfusion-free", "free"),
            ("rpmfusion-free-updates", "free"),
            ("rpmfusion-nonfree", "nonfree"),
            ("rpmfusion-nonfree-updates", "nonfree"),
        ] {
            let (metalink, gpgkey) = rpmfusion_pins(id).expect("pin");
            assert!(installer.contains(&metalink), "{metalink}");
            let host = metalink.strip_prefix("https://").expect("https").split(['/', '?', '#']).next().expect("host");
            assert_eq!(host, "mirrors.rpmfusion.org");
            let filename = gpgkey.rsplit('/').next().expect("filename");
            assert_eq!(filename, format!("RPM-GPG-KEY-rpmfusion-{kind}-fedora-{FEDORA_RELEASE}"));
            assert!(kickstart.contains(&format!("/etc/pki/rpm-gpg/{filename}")));
            assert!(!gpgkey.contains("2020"));
            assert!(!gpgkey.contains("avalonos-installer"));
            repos.insert(id.into(), Config::from([
                ("enabled".into(), "1".into()),
                ("gpgcheck".into(), "1".into()),
                ("sslverify".into(), "1".into()),
                ("repo_gpgcheck".into(), "0".into()),
                ("baseurl".into(), String::new()),
                ("metalink".into(), metalink),
                ("mirrorlist".into(), String::new()),
                ("gpgkey".into(), gpgkey),
                ("excludepkgs".into(), String::new()),
                ("includepkgs".into(), String::new()),
                ("priority".into(), "99".into()),
                ("cost".into(), "1000".into()),
                ("skip_if_unavailable".into(), "1".into()),
            ]));
            ids.insert(id.into(), true);
            policy.insert(id.into(), Config::from([
                ("priority".into(), "99".into()),
                ("cost".into(), "1000".into()),
                ("skip_if_unavailable".into(), "1".into()),
            ]));
        }
        let findings = check(&main, &repos, &ids, &policy);
        assert!(findings.iter().all(|f| f.severity != "FAIL"), "{findings:?}");
        let mut changed = repos.clone();
        changed.get_mut("rpmfusion-free").expect("repo").insert("metalink".into(), "https://evil.example/metalink?repo=free-fedora-44&arch=x86_64&secret=CANARY_SECRET".into());
        let findings = check(&main, &changed, &ids, &policy);
        assert!(findings.iter().any(|f| f.id == "rpmfusion-free" && f.key == "metalink" && f.severity == "FAIL"));
        assert!(!format!("{findings:?}").contains("CANARY_SECRET"));
        assert!(!format!("{findings:?}").contains("evil.example"));
        let mut changed = repos.clone();
        changed.get_mut("rpmfusion-free-updates").expect("repo").insert("metalink".into(), "https://mirrors.rpmfusion.org/metalink?repo=free-fedora-updates-released-44&arch=x86_64&extra=1".into());
        assert!(check(&main, &changed, &ids, &policy).iter().any(|f| f.id == "rpmfusion-free-updates" && f.key == "metalink" && f.severity == "FAIL"));
        let mut changed = repos.clone();
        changed.get_mut("rpmfusion-nonfree").expect("repo").insert("gpgkey".into(), "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-nonfree-fedora-2020".into());
        let findings = check(&main, &changed, &ids, &policy);
        assert!(findings.iter().any(|f| f.id == "rpmfusion-nonfree" && f.key == "gpgkey" && f.severity == "FAIL"));
        assert!(!format!("{findings:?}").contains("2020"));
        let mut changed = repos.clone();
        changed.get_mut("rpmfusion-nonfree-updates").expect("repo").insert("gpgkey".into(), "file:///usr/share/distribution-gpg-keys/rpmfusion/RPM-GPG-KEY-rpmfusion-nonfree-fedora-44".into());
        assert!(check(&main, &changed, &ids, &policy).iter().any(|f| f.id == "rpmfusion-nonfree-updates" && f.key == "gpgkey" && f.severity == "FAIL"));
        let mut changed = repos.clone();
        changed.get_mut("rpmfusion-free").expect("repo").insert("baseurl".into(), "https://evil.example/secret".into());
        let findings = check(&main, &changed, &ids, &policy);
        assert!(findings.iter().any(|f| f.id == "rpmfusion-free" && f.key == "baseurl" && f.severity == "FAIL"));
        assert!(!format!("{findings:?}").contains("secret"));
        let mut changed = repos.clone();
        changed.get_mut("rpmfusion-free").expect("repo").insert("mirrorlist".into(), "https://evil.example/mirrorlist".into());
        assert!(check(&main, &changed, &ids, &policy).iter().any(|f| f.id == "rpmfusion-free" && f.key == "mirrorlist" && f.severity == "FAIL"));
    }

    #[test]
    fn comma_joined_urls_fail_and_every_https_url_is_checked() {
        assert!(!https("https://a/x,http://b/y"));
        assert!(!https(",file:///x"));
        assert!(!every_https("https://a/x,http://b/y"));
        assert!(!every_https(",file:///x"));
        assert!(!every_https("https://a.example/x,file:///x"));
        assert!(every_https(""));
        assert!(every_https("https://a.example/x,https://b.example/y"));
        assert!(every_https("https://a.example/x https://b.example/y"));
        let (main, mut repos, ids, policy) = sample();
        for value in ["https://a/x,http://canary.invalid/y", ",file:///x", "https://a.example/x,file:///x", "https://a.example/x, http://canary.invalid/y"] {
            repos.get_mut("fedora").expect("repo").insert("baseurl".into(), value.into());
            let findings = check(&main, &repos, &ids, &policy);
            assert!(findings.iter().any(|f| f.id == "fedora" && f.key == "baseurl" && f.severity == "FAIL"), "{value}: {findings:?}");
            assert!(!format!("{findings:?}").contains("canary"), "{value}");
        }
        repos.get_mut("fedora").expect("repo").insert("baseurl".into(), "https://a.example/x,https://b.example/y".into());
        let findings = check(&main, &repos, &ids, &policy);
        assert!(findings.iter().all(|f| !(f.id == "fedora" && f.key == "baseurl" && f.severity == "FAIL")), "{findings:?}");
    }

    #[test]
    fn avalonos_repo_gpgcheck_plugins_and_disable_excludes() {
        let main = parse_main(include_str!("../tests/fixtures/f44-main.txt")).expect("main");
        let repos = parse_repos(include_str!("../tests/fixtures/f44-repos.txt")).expect("repos");
        let ids = parse_inventory(include_str!("../tests/fixtures/f44-ids.json")).expect("ids");
        let policy = shipped_policy();
        let clean = check(&main, &repos, &ids, &policy);
        assert!(clean.iter().all(|f| f.severity != "FAIL"), "{clean:?}");
        assert!(clean.iter().any(|f| f.id == "updates" && f.key == "repo_gpgcheck" && f.severity == "WARN"));
        assert!(clean.iter().all(|f| f.key != "plugins"));
        assert!(clean.iter().all(|f| f.key != "disable_excludes"));

        for value in ["0", "false", "False", "no", "off"] {
            let mut changed = main.clone();
            changed.insert("plugins".into(), value.into());
            assert!(check(&changed, &repos, &ids, &policy).iter().any(|f| f.id == "main" && f.key == "plugins" && f.severity == "FAIL"), "{value}");
        }
        let mut changed = main.clone();
        changed.insert("plugins".into(), "1".into());
        assert!(check(&changed, &repos, &ids, &policy).iter().all(|f| f.key != "plugins"));

        for value in ["all", "ALL", "avalonos", "avalonos-sc-example", "*", "fedora, avalonos", "AvalonOS*"] {
            let mut changed = main.clone();
            changed.insert("disable_excludes".into(), value.into());
            let findings = check(&changed, &repos, &ids, &policy);
            assert!(findings.iter().any(|f| f.id == "main" && f.key == "disable_excludes" && f.severity == "FAIL" && f.expected == "unset" && f.actual == "all or avalonos"), "{value}: {findings:?}");
            // "all" and "avalonos" are substrings of the fixed actual label.
            if !"all or avalonos".contains(value) {
                assert!(!format!("{findings:?}").contains(value), "{value}");
            }
        }
        for value in ["", "fedora", "updates", "main"] {
            let mut changed = main.clone();
            changed.insert("disable_excludes".into(), value.into());
            assert!(check(&changed, &repos, &ids, &policy).iter().all(|f| f.key != "disable_excludes"), "{value}");
        }

        let mut repos_bad = repos.clone();
        repos_bad.get_mut("avalonos").expect("avalonos").insert("repo_gpgcheck".into(), "0".into());
        let findings = check(&main, &repos_bad, &ids, &policy);
        assert!(findings.iter().any(|f| f.id == "avalonos" && f.key == "repo_gpgcheck" && f.severity == "FAIL"));
        let mut repos_warn = repos.clone();
        repos_warn.get_mut("fedora").expect("fedora").insert("repo_gpgcheck".into(), "0".into());
        let findings = check(&main, &repos_warn, &ids, &policy);
        assert!(findings.iter().any(|f| f.id == "fedora" && f.key == "repo_gpgcheck" && f.severity == "WARN"));
        assert!(findings.iter().all(|f| !(f.id == "fedora" && f.key == "repo_gpgcheck" && f.severity == "FAIL")));
    }

    #[test]
    fn actions_conf_missing_warns_and_invalid_fails() {
        let dir = std::env::temp_dir().join(format!("dnf-scan-actions-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("usr/share/avalonos")).expect("directory");
        std::fs::write(dir.join(POLICY), "fedora.priority=99\nfedora.cost=1000\nfedora.skip_if_unavailable=0\n").expect("policy");
        let fake = Fake { calls: std::cell::Cell::new(0), fail: false };
        let missing = scan_with(&fake, &dir);
        assert_eq!(missing.exit_code(), 1); // WARN is accepted by the update gate.
        assert!(missing.findings.iter().any(|f| f.id == "main" && f.key == "actions.conf" && f.severity == "WARN" && f.actual == "missing"), "{:?}", missing.findings);
        let path = dir.join("etc/dnf/libdnf5-plugins/actions.conf");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        for text in ["[main]\nenabled=0\n", "[main]\nenabled=false\n", "[main]\nenabled=no\n", "[main]\nenabled=maybe\n", "[main\nenabled=1\n", "[main]\ninvalid\n"] {
            std::fs::write(&path, text).expect("write");
            let report = scan_with(&fake, &dir);
            assert!(report.findings.iter().any(|f| f.key == "actions.conf" && f.severity == "FAIL"), "{text}: {:?}", report.findings);
            assert_eq!(report.exit_code(), 2);
        }
        for text in ["[main]\nenabled=1\n", "[main]\nenabled=true\n", "# plugin stays at the libdnf5 default\n"] {
            std::fs::write(&path, text).expect("write");
            let report = scan_with(&fake, &dir);
            assert!(report.findings.iter().all(|f| f.key != "actions.conf"), "{text}: {:?}", report.findings);
            assert_eq!(report.result, "OK", "{text}");
        }
        std::fs::remove_file(&path).expect("remove");
        std::os::unix::fs::symlink("nonexistent-target", &path).expect("symlink");
        let report = scan_with(&fake, &dir);
        assert!(report.findings.iter().any(|f| f.key == "actions.conf" && f.severity == "FAIL"), "{:?}", report.findings);
        assert!(!format!("{report:?}").contains("nonexistent-target"));
        std::fs::remove_file(&path).expect("remove symlink");
        std::fs::write(&path, vec![b'x'; LIMIT as usize + 1]).expect("oversized");
        assert_eq!(scan_with(&fake, &dir).exit_code(), 2);
        std::fs::write(&path, [0xff]).expect("invalid UTF-8");
        assert_eq!(scan_with(&fake, &dir).exit_code(), 2);
        std::fs::remove_file(&path).expect("remove file");
        std::fs::create_dir(&path).expect("directory in place of file");
        assert_eq!(scan_with(&fake, &dir).exit_code(), 2);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

}
